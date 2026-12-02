"""Contract tests for the account-free scanner and hardware-aware onboarding."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess

import pytest

from codeguardian import cli, local_model, local_scan
from codeguardian.local_fixes import RULE, fix
from codeguardian.run_session import RunRequest, _snapshot_checkout
from codeguardian.service import GuardianError, safe_source


def git(repo: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True)


@pytest.fixture
def repository(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "logic.py").write_text(
        "def calculate(value):\n    result = value + 1    \n    return result\n",
        encoding="utf-8",
    )
    git(repo, "init", "-q")
    git(repo, "config", "user.email", "test@example.invalid")
    git(repo, "config", "user.name", "CodeGuardian")
    git(repo, "add", "logic.py")
    git(repo, "commit", "-q", "-m", "baseline")
    return repo


def test_local_request_requires_only_a_git_repo(repository):
    request = RunRequest.from_json({"repository": str(repository)})
    assert request.scanner == "opengrep"
    assert request.project == ""
    assert request.model == "auto"
    assert request.allow_model_download is False
    assert request.allow_scanner_download is False


def test_dirty_worktree_runs_against_separate_committed_checkout(repository, tmp_path):
    # Git may apply autocrlf in the original worktree; the isolated checkout
    # must match the committed blob, rather than those platform line endings.
    committed = subprocess.check_output(["git", "-C", str(repository), "show", "HEAD:logic.py"])
    (repository / "logic.py").write_text("def uncommitted():\n    return 99\n", encoding="utf-8")
    dirty = (repository / "logic.py").read_bytes()
    folder = tmp_path / "run"
    folder.mkdir()
    isolated = _snapshot_checkout(repository, folder)
    assert (isolated / "logic.py").read_bytes() == committed
    assert (repository / "logic.py").read_bytes() == dirty


def test_builtin_fixes_whitespace_and_never_rewrites_strings(repository):
    findings = local_scan._safe_whitespace_findings(repository)
    assert len(findings) == 1
    assert findings[0]["rule"] == RULE
    source = safe_source(repository, findings[0]["file"], findings[0]["line"])
    candidate = fix(findings[0], source)
    assert candidate["provider"] == "builtin"
    assert candidate["proposed_code"] != source["original"]
    (repository / "string.py").write_text('def multiline():\n    return """first  \nsecond"""\n', encoding="utf-8")
    git(repository, "add", "string.py")
    git(repository, "commit", "-q", "-m", "string")
    assert all(item["file"] != "string.py" for item in local_scan._safe_whitespace_findings(repository))


def test_opengrep_json_is_normalized_and_unsafe_paths_are_ignored(repository, monkeypatch):
    actual = local_scan.subprocess.run
    def run(argv, **kwargs):
        if argv[0] == "git":
            return actual(argv, **kwargs)
        assert "--config" in argv and "--project-root" in argv
        assert kwargs["cwd"] != repository
        items = [
            {"check_id": "cg.rule", "path": str(repository / "logic.py"),
             "start": {"line": 2}, "extra": {"message": "issue", "severity": "WARNING"}},
            {"check_id": "cg.rule", "path": "../escape.py",
             "start": {"line": 1}, "extra": {"message": "bad"}},
        ]
        return subprocess.CompletedProcess(argv, 0, json.dumps({"results": items}).encode(), b"")
    monkeypatch.setattr(local_scan.subprocess, "run", run)
    findings, digest = local_scan.scan_opengrep(repository, binary="opengrep-stub")
    assert len(findings) == 2  # one OpenGrep finding and one safe format finding
    assert findings[0]["file"] == "logic.py"
    assert findings[1]["rule"] == RULE
    assert len(digest) == 64


@pytest.mark.parametrize("ram,gpu,expected", [
    (8, 0, "qwen2.5-coder:1.5b"),
    (32, 0, "qwen2.5-coder:14b"),
    (64, 16, "qwen2.5-coder:14b"),
])
def test_hardware_model_fallback_is_bounded(monkeypatch, ram, gpu, expected):
    monkeypatch.setattr(local_model, "memory_gb", lambda: ram)
    monkeypatch.setattr(local_model, "gpu_gb", lambda: gpu)
    monkeypatch.setattr(local_model, "installed_models", lambda: set())
    assert local_model.suggest_model()["model"] == expected


def test_reuses_installed_ollama_model_without_download(monkeypatch):
    monkeypatch.setattr(local_model, "installed_models", lambda: {"qwen2.5-coder:7b"})
    assert local_model.ensure_model("qwen2.5-coder:7b") is None
    with pytest.raises(GuardianError, match="(?i)authorize"):
        local_model.ensure_model("qwen2.5-coder:14b")


def test_cli_deterministic_local_fix_never_calls_a_model(repository, tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "scan_opengrep", lambda repo, binary=None: (local_scan._safe_whitespace_findings(repo), "d" * 64))
    monkeypatch.setattr(cli, "ensure_opengrep", lambda **kwargs: "opengrep-stub")
    monkeypatch.setattr(cli, "generate", lambda **kwargs: pytest.fail("model must not run"))
    output = tmp_path / "review.json"
    args = cli.build_parser().parse_args(["--repository", str(repository), "--output", str(output)])
    report = cli.run(args)
    assert report["source"] == "local_opengrep_rules"
    assert report["summary"]["suggestions"] == 1
    assert report["suggestions"][0]["provider"] == "builtin"
    assert output.is_file()
    assert (repository / "logic.py").read_text().endswith("    return result\n")


@pytest.mark.skipif(local_scan.find_opengrep() is None, reason="OpenGrep is not installed")
def test_actual_local_scan_and_deterministic_review_without_cloud_or_model(repository, tmp_path):
    output = tmp_path / "actual-review.json"
    args = cli.build_parser().parse_args(["--repository", str(repository), "--output", str(output)])
    report = cli.run(args)
    assert report["source"] == "local_opengrep_rules"
    assert report["summary"]["suggestions"] == 1
    assert report["suggestions"][0]["rule"] == RULE
    assert report["suggestions"][0]["model"] == "deterministic"
    assert report["compilation_executed"] is False
    assert report["changes_applied"] is False
    assert output.is_file()
