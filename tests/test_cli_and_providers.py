"""Behaviour coverage for CLI routing, AI provider selection and hardware.

These paths (demo/review/URL routing, models activate, update install,
provider choice, external-AI redaction) were the largest uncovered areas;
each test asserts what the user would observe, not just that lines ran.
"""

import json
import subprocess
from contextlib import contextmanager
from types import SimpleNamespace

import pytest

from codeguardian import ai, cli, models, update
from codeguardian import sandbox as sandbox_module
from codeguardian.ai import Assistant
from codeguardian.cli import main
from codeguardian.errors import GuardianError


@pytest.fixture(autouse=True)
def no_startup_network(monkeypatch):
    monkeypatch.setattr(cli.update, "cleanup_previous", lambda: False)
    monkeypatch.setattr(cli.update, "startup_update_notice", lambda: None)


def _capture_serve(monkeypatch):
    served = []
    monkeypatch.setattr(cli, "_serve",
                        lambda project, args: served.append(project))
    return served


def test_demo_command_serves_the_sample_project(monkeypatch, capsys):
    served = _capture_serve(monkeypatch)
    assert main(["demo", "--no-browser"]) == 0
    assert served and served[0].assistant.provider == "demo"
    assert "Demo project" in capsys.readouterr().out


def test_review_command_serves_a_folder(tmp_path, monkeypatch):
    (tmp_path / "a.py").write_text("x = eval(s)\n")
    served = _capture_serve(monkeypatch)
    monkeypatch.setattr(cli, "connect", lambda *a: Assistant("none"))
    assert main([str(tmp_path), "--no-browser"]) == 0
    assert served[0].root == tmp_path.resolve()


def test_review_command_clones_a_repository_url(tmp_path, monkeypatch, capsys):
    (tmp_path / "a.py").write_text("x = 1\n")
    served = _capture_serve(monkeypatch)
    monkeypatch.setattr(cli, "connect", lambda *a: Assistant("none"))

    @contextmanager
    def fake_clone(spec, keep=False):
        assert spec.host == "github.com" and spec.path == "owner/repo"
        yield SimpleNamespace(path=tmp_path)

    monkeypatch.setattr(cli, "clone_repo", fake_clone)
    assert main(["https://github.com/owner/repo", "--no-browser"]) == 0
    assert served[0].root == tmp_path.resolve()
    assert "Cloning github.com/owner/repo" in capsys.readouterr().out


def test_review_without_path_uses_folder_picker(tmp_path, monkeypatch, capsys):
    (tmp_path / "a.py").write_text("x = 1\n")
    served = _capture_serve(monkeypatch)
    monkeypatch.setattr(cli, "connect", lambda *a: Assistant("none"))
    monkeypatch.setattr(cli.sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(cli, "pick_folder", lambda: None)
    assert main(["--no-browser"]) == 0
    assert "Cancelled." in capsys.readouterr().out
    monkeypatch.setattr(cli, "pick_folder", lambda: tmp_path)
    assert main(["--no-browser"]) == 0
    assert served[0].root == tmp_path.resolve()


def test_models_activate_reports_progress(monkeypatch, capsys):
    def fake_activate(tier, progress):
        progress(tier.size // 2, tier.size)
        progress(tier.size, tier.size)
        return Assistant("local", tier.ollama_name, tier=tier)

    monkeypatch.setattr(cli, "activate", fake_activate)
    assert main(["models", "activate", "--model-tier", "lite"]) == 0
    out = capsys.readouterr().out
    assert "100%" in out and "Ready:" in out


def test_update_install_flow_and_declining(monkeypatch, capsys):
    release = update.ReleaseInfo(update.parse_version("9.9.9"), "v9.9.9", False, "")
    check = update.UpdateCheck("update_available", update.parse_version("2.0.0"),
                               update.parse_version("9.9.9"), release, "available")
    monkeypatch.setattr(cli.update, "check_for_update", lambda **kw: check)
    download = SimpleNamespace(signature_status="unavailable")
    monkeypatch.setattr(cli.update, "download_update", lambda *a, **kw: download)
    monkeypatch.setattr(cli.update, "apply_update",
                        lambda d: SimpleNamespace(applied=True, message="installed"))
    monkeypatch.setattr("builtins.input", lambda prompt: "n")
    assert main(["update"]) == 0
    assert "installed" not in capsys.readouterr().out
    assert main(["update", "--yes"]) == 0
    captured = capsys.readouterr()
    assert "installed" in captured.out and "signature unavailable" in captured.err


def test_scan_rejects_baseline_flags_together(tmp_path, capsys):
    assert main(["scan", str(tmp_path), "--baseline", "--write-baseline"]) == 2
    assert "cannot be used together" in capsys.readouterr().err


def test_serve_port_conflict_is_actionable(monkeypatch):
    def conflict(project, port):
        raise OSError(98, "Address already in use")

    monkeypatch.setattr(cli, "Server", conflict)
    args = cli.build_parser().parse_args(["review", ".", "--port", "8765"])
    with pytest.raises(GuardianError, match="another --port"):
        cli._serve(SimpleNamespace(), args)  # type: ignore[arg-type]


# -- provider selection ---------------------------------------------------------

def test_connect_none_and_cloud_key_requirement(monkeypatch):
    assert ai.connect("none").provider == "none"
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    with pytest.raises(GuardianError, match="ANTHROPIC_API_KEY"):
        ai.connect("anthropic")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-key")
    assistant = ai.connect("anthropic")
    assert assistant.provider == "anthropic" and assistant.external


def test_connect_auto_prefers_local_and_never_cloud(monkeypatch):
    monkeypatch.setattr(ai.models, "downloaded", lambda tier: False)
    monkeypatch.setattr(ai, "_runtime_ready", lambda name, endpoint=ai.OLLAMA_URL: True)
    assert ai.connect("auto").provider == "ollama"
    monkeypatch.setattr(ai, "_runtime_ready", lambda name, endpoint=ai.OLLAMA_URL: False)
    monkeypatch.setattr(ai, "_ollama_model", lambda: "")
    monkeypatch.delenv("CODEGUARDIAN_MODEL", raising=False)
    assert ai.connect("auto").provider == "none"


def test_external_ai_prompt_never_contains_the_secret(monkeypatch):
    secret = "abc123" + "secretvalue"
    data = f"API_KEY={secret}\nx = eval(s)\n".encode()
    finding = {"rule": "py/eval", "message": "eval", "line": 2}
    seen = {}

    def fake_anthropic(model, prompt, key):
        seen["prompt"] = prompt
        return json.dumps({"original": "x = eval(s)",
                           "replacement": "x = ast.literal_eval(s)",
                           "imports": ["import ast"], "explanation": "parse only"})

    monkeypatch.setattr(ai, "_anthropic", fake_anthropic)
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-key")
    fix = Assistant("anthropic", "m").propose("a.py", data, finding)
    assert secret not in seen["prompt"]
    assert fix.spans and "literal_eval" in fix.spans[0][2]


def test_provider_answer_parsing(monkeypatch):
    monkeypatch.setattr(ai, "_request", lambda *a, **k: {
        "message": {"content": "{}"}, "done_reason": "stop"})
    assert ai._ollama("m", "p") == "{}"
    monkeypatch.setattr(ai, "_request", lambda *a, **k: {
        "choices": [{"message": {"content": "{}"}, "finish_reason": "length"}]})
    with pytest.raises(GuardianError, match="did not finish"):
        ai._openai("m", "p", "k")
    monkeypatch.setattr(ai, "_request", lambda *a, **k: {
        "content": [{"type": "text", "text": "{}"}], "stop_reason": "end_turn"})
    assert ai._anthropic("m", "p", "k") == "{}"


def test_assistant_none_explains_activation():
    with pytest.raises(GuardianError, match="models activate"):
        Assistant("none", tier=models.TIERS["lite"]).propose(
            "a.py", b"x = 1\n", {"rule": "r", "message": "m", "line": 1})


# -- hardware / tiers --------------------------------------------------------------

@pytest.mark.parametrize("hardware,expected", [
    (models.Hardware(ram_gb=8, vram_gb=None, system="Linux"), "lite"),
    (models.Hardware(ram_gb=32, vram_gb=None, system="Linux"), "standard"),
    (models.Hardware(ram_gb=32, vram_gb=24, system="Linux"), "pro"),
    (models.Hardware(ram_gb=64, vram_gb=None, system="Darwin"), "pro"),
])
def test_recommend_tier(hardware, expected):
    assert models.recommend(hardware).name == expected
    assert "GB RAM" in hardware.summary


def test_vram_detection_parses_nvidia_smi(monkeypatch):
    monkeypatch.setattr(models.shutil, "which", lambda name: "/usr/bin/nvidia-smi")
    monkeypatch.setattr(models.subprocess, "run", lambda *a, **k: SimpleNamespace(
        stdout="8192\n16384\n"))
    assert models._vram_gb() == 16.0
    monkeypatch.setattr(models.shutil, "which", lambda name: None)
    assert models._vram_gb() is None


def test_cache_dir_env_override(monkeypatch, tmp_path):
    monkeypatch.setenv("CODEGUARDIAN_MODELS_DIR", str(tmp_path))
    assert models.cache_dir() == tmp_path
    assert models.model_path(models.TIERS["lite"]).parent == tmp_path
    assert not models.downloaded(models.TIERS["lite"])


# -- sandbox verdicts without Docker ------------------------------------------------

def test_sandbox_available_requires_local_docker(monkeypatch):
    monkeypatch.setattr(sandbox_module.shutil, "which", lambda name: None)
    assert not sandbox_module.Sandbox().available()
    monkeypatch.setattr(sandbox_module.shutil, "which", lambda name: "/usr/bin/docker")
    monkeypatch.setenv("DOCKER_HOST", "tcp://remote.example:2375")
    assert not sandbox_module.Sandbox().available()


def test_sandbox_run_timeout_removes_container(monkeypatch, tmp_path):
    calls = []

    def fake_run(args, **kwargs):
        calls.append(args)
        if args[1] == "run":
            raise subprocess.TimeoutExpired(args, kwargs.get("timeout"))
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(sandbox_module.subprocess, "run", fake_run)
    passed, ran = sandbox_module.Sandbox(timeout=1)._run(tmp_path)
    assert (passed, ran) == (False, 0)
    assert any(args[1:3] == ["rm", "-f"] for args in calls)


def test_sandbox_check_verdicts(monkeypatch, tmp_path):
    (tmp_path / "a.py").write_text("x = 1\n")
    box = sandbox_module.Sandbox()
    results = iter([(True, 3), (True, 3)])
    monkeypatch.setattr(box, "_run", lambda workspace: next(results))
    assert box.check(tmp_path, "a.py", b"x = 2\n")["ok"] is True
    results = iter([(True, 3), (False, 3)])
    assert box.check(tmp_path, "a.py", b"x = 2\n")["ok"] is False
    results = iter([(False, 0)])
    assert box.check(tmp_path, "a.py", b"x = 2\n")["ok"] is None
