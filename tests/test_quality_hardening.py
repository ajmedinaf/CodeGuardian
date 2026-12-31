"""Regression tests: typing/coverage/robustness/security hardening pass.

Each test pins a failure that was reproduced against the previous code:
unredacted unquoted secrets, crashes on malformed audit logs, symlink
redirection of report writes, unbounded listings/copies/clones, a quadratic
finding pairing, RecursionError on nested code, and CLI tracebacks.
"""

import http.client
import io
import json
import os
import signal
import subprocess
import tarfile
import threading
import time

import pytest
from conftest import open_findings

from codeguardian import ai, audit, cli, clone, files, models, reports, runtime, update
from codeguardian import project as project_module
from codeguardian import sandbox as sandbox_module
from codeguardian.ai import Assistant
from codeguardian.baseline import write_baseline
from codeguardian.cli import main
from codeguardian.errors import GuardianError
from codeguardian.files import redact
from codeguardian.project import Project
from codeguardian.report_html import load_audit_entries, write_html_report
from codeguardian.rules import analyze
from codeguardian.server import Server

SECRET = "abc123" + "secretvalue"  # built, not a literal, so self-scan stays clean


# -- secret redaction --------------------------------------------------------

@pytest.mark.parametrize("text", [
    "API_KEY=" + SECRET,
    "password: hunter2hunter",
    "aws_secret_access_key = wJalrXUtnFEMIK7MDENG",
    "Authorization: Basic " + "dXNlcjpwYXNzd29yZA==",
    "DATABASE_URL=postgres://user:" + SECRET + "@db.internal/app",
    "url = https://user:" + SECRET + "@example.com/x",
])
def test_unquoted_secrets_are_redacted(text):
    assert SECRET not in redact(text)
    assert "hunter2hunter" not in redact(text)
    assert "dXNlcjpwYXNzd29yZA==" not in redact(text)


@pytest.mark.parametrize("text", [
    "token = get_token()",
    "password = os.environ['PW']",
    "secret = ${MY_SECRET}",
    "api_key = process.env.API_KEY",
    "author = alejandro",
    "password: changeme",
])
def test_references_and_placeholders_stay_visible(text):
    assert redact(text) == text


def test_private_key_block_body_is_redacted():
    header = "-----BEGIN " + "PRIVATE KEY-----"
    footer = "-----END " + "PRIVATE KEY-----"
    text = header + "\nMIIB" + "A" * 100 + "\n" + footer + "\n"
    assert "MIIB" not in redact(text)


def test_redact_is_linear_on_hostile_text():
    hostile = "a" * 200_000 + " token" + "x" * 100_000
    start = time.monotonic()
    redact(hostile)
    assert time.monotonic() - start < 2


# -- audit log robustness ------------------------------------------------------

def test_audit_survives_non_utf8_and_non_object_lines(tmp_path):
    folder = tmp_path / ".codeguardian"
    folder.mkdir()
    (folder / "audit.jsonl").write_bytes(b"\xff\xfe not utf-8\n")
    ok, _count, problem = audit.verify(tmp_path)
    assert not ok and "not UTF-8" in problem
    assert load_audit_entries(tmp_path) == []
    # record() must stay best-effort even if the last line is not an object.
    (folder / "audit.jsonl").write_text("123\n", encoding="utf-8")
    audit.record(tmp_path, "accepted", {"rule": "r", "path": "a.py", "line": 1})


# -- output writes refuse planted symlinks ------------------------------------

def test_report_sarif_and_baseline_refuse_symlink_targets(tmp_path):
    victim = tmp_path / "victim.txt"
    victim.write_text("important\n")
    for name, write in [
        ("report.html", lambda p: write_html_report(p, [])),
        ("out.sarif", lambda p: reports.write_sarif([], p)),
        ("base.json", lambda p: write_baseline([], p)),
    ]:
        link = tmp_path / name
        try:
            link.symlink_to(victim)
        except (OSError, NotImplementedError):
            pytest.skip("symlinks unavailable")
        with pytest.raises(GuardianError, match="symlink"):
            write(link)
        assert victim.read_text() == "important\n"


# -- server hardening ------------------------------------------------------------

@pytest.fixture
def server(make_project):
    srv = Server(make_project({"a.py": "x = eval(s)\n"}))
    threading.Thread(target=srv.serve_forever, args=(0.05,), daemon=True).start()
    yield srv
    srv.shutdown()
    srv.server_close()


def _call(server, method, path, body=None, headers=None):
    connection = http.client.HTTPConnection("127.0.0.1", server.server_address[1],
                                            timeout=10)
    merged = {"X-Session": server.token, "Origin": server.origin,
              "Content-Type": "application/json"} | (headers or {})
    connection.request(method, path,
                       json.dumps(body) if body is not None else None, merged)
    response = connection.getresponse()
    data = response.read()
    connection.close()
    return response.status, data, response.getheader("Server")


def test_server_rejects_unsupported_methods_without_version_leak(server):
    status, _data, server_header = _call(server, "PUT", "/api/state", {})
    assert status == 405
    assert "Python" not in (server_header or "")


def test_server_rejects_chunked_bodies(server):
    connection = http.client.HTTPConnection("127.0.0.1", server.server_address[1],
                                            timeout=10)
    connection.putrequest("POST", "/api/scan")
    connection.putheader("X-Session", server.token)
    connection.putheader("Origin", server.origin)
    connection.putheader("Content-Type", "application/json")
    connection.putheader("Transfer-Encoding", "chunked")
    connection.endheaders(b"2\r\n{}\r\n0\r\n\r\n")
    assert connection.getresponse().status == 400
    connection.close()


def test_server_answers_500_instead_of_dropping_connection(server, monkeypatch):
    def boom():
        raise RuntimeError("bug")
    monkeypatch.setattr(server.project, "state", boom)
    status, data, _ = _call(server, "GET", "/api/state")
    assert status == 500 and b"internal error" in data


def test_server_caps_concurrent_connections(server):
    acquired = [server._slots.acquire(blocking=False)
                for _ in range(server._slots._value + 1)]
    try:
        assert not acquired[-1]  # the semaphore itself is bounded
        with pytest.raises((ConnectionResetError, http.client.RemoteDisconnected,
                            BrokenPipeError, OSError)):
            _call(server, "GET", "/")
    finally:
        for _ in range(sum(acquired)):
            server._slots.release()


# -- bounded listings -------------------------------------------------------------

def test_walk_records_unreadable_folders_and_caps_names(tmp_path, monkeypatch):
    skipped = {}

    def fake_walk(root, onerror=None):
        onerror(PermissionError(13, "Permission denied", str(root / "locked")))
        yield str(root), [], ["a.py"]

    monkeypatch.setattr(files.os, "walk", fake_walk)
    assert files._walk_names(tmp_path, skipped) == ["a.py"]
    assert "locked" in skipped and "could not be read" in skipped["locked"]

    monkeypatch.setattr(files, "MAX_LISTED_NAMES", 2)
    monkeypatch.setattr(files.os, "walk",
                        lambda root, onerror=None: iter([(str(root), [], ["a", "b", "c"])]))
    with pytest.raises(GuardianError, match="subfolder"):
        files._walk_names(tmp_path)


def test_git_listing_is_bounded(tmp_path, monkeypatch):
    class FakePopen:
        returncode = 0

        def __init__(self, args, **kwargs):
            self.stdout = io.BytesIO(b"x" * (files.MAX_LISTING_BYTES + 1))

        def wait(self, timeout=None):
            return 0

        def kill(self):
            pass

    monkeypatch.setattr(files.subprocess, "Popen", FakePopen)
    with pytest.raises(GuardianError, match="subfolder"):
        files._git_files(tmp_path)


def test_fifo_is_not_scanned(tmp_path):
    if not hasattr(os, "mkfifo"):
        pytest.skip("no mkfifo")
    (tmp_path / "a.py").write_text("x = 1\n")
    os.mkfifo(tmp_path / "pipe.py")
    assert files.source_files(tmp_path) == ["a.py"]


# -- sandbox copy -------------------------------------------------------------------

def test_sandbox_copy_skips_fifo_escaping_links_and_credentials(tmp_path):
    root = tmp_path / "proj"
    root.mkdir()
    (root / "a.py").write_text("x = 1\n")
    (root / "prod.env").write_text("API_KEY=" + SECRET + "\n")
    (root / "credentials.yml").write_text("password: hunter2hunter\n")
    if hasattr(os, "mkfifo"):
        os.mkfifo(root / "pipe.py")
    outside = tmp_path / "outside.txt"
    outside.write_text("secret\n")
    try:
        (root / "escape.txt").symlink_to(outside)
        (root / "inside.txt").symlink_to("a.py")
    except (OSError, NotImplementedError):
        pass
    workspace = tmp_path / "ws"
    workspace.mkdir()
    sandbox_module.Sandbox()._copy(root, workspace)
    names = sorted(p.name for p in workspace.iterdir())
    assert "a.py" in names and "inside.txt" in names
    assert "prod.env" not in names and "credentials.yml" not in names
    assert "pipe.py" not in names and "escape.txt" not in names


def test_sandbox_copy_is_capped(tmp_path, monkeypatch):
    (tmp_path / "a.py").write_text("x = 1\n")
    (tmp_path / "b.py").write_text("y = 2\n")
    monkeypatch.setattr(sandbox_module, "MAX_COPY_FILES", 1)
    workspace = tmp_path / "ws"
    workspace.mkdir()
    with pytest.raises(GuardianError, match="too large"):
        sandbox_module.Sandbox()._copy(tmp_path, workspace)


# -- runtime extraction / llama lifecycle ------------------------------------------

def test_runtime_extract_rejects_dotdot_symlink_and_oversize(tmp_path, monkeypatch):
    archive = tmp_path / "rt.tar.gz"
    with tarfile.open(archive, "w:gz") as bundle:
        info = tarfile.TarInfo("llama/evil")
        info.type = tarfile.SYMTYPE
        info.linkname = ".."
        bundle.addfile(info)
    with pytest.raises(GuardianError, match="unsafe link"):
        runtime._extract(archive, tmp_path / "out")

    big = tmp_path / "big.tar.gz"
    payload = b"x" * 4096
    with tarfile.open(big, "w:gz") as bundle:
        info = tarfile.TarInfo("llama/llama-server")
        info.size = len(payload)
        bundle.addfile(info, io.BytesIO(payload))
    monkeypatch.setattr(runtime, "_MAX_EXTRACT_BYTES", 1024)
    with pytest.raises(GuardianError, match="size limit"):
        runtime._extract(big, tmp_path / "out2")


def test_llama_chat_malformed_answer_is_guardian_error(tmp_path, monkeypatch):
    server = runtime.LlamaServer(tmp_path / "llama-server", tmp_path / "m.gguf")
    monkeypatch.setattr(server, "start", lambda: None)

    class FakeResponse:
        status = 200

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def read(self, _n=-1):
            return b'{"choices": []}'

    class FakeOpener:
        def open(self, request, timeout=None):
            return FakeResponse()

    monkeypatch.setattr(runtime.urllib.request, "build_opener",
                        lambda *a, **k: FakeOpener())
    with pytest.raises(GuardianError, match="unreadable"):
        server.chat("sys", "prompt", {})


def test_llama_stop_does_not_hang_on_unkillable_process(tmp_path):
    server = runtime.LlamaServer(tmp_path / "llama-server", tmp_path / "m.gguf")

    class Stubborn:
        def poll(self):
            return None

        def terminate(self):
            pass

        def kill(self):
            pass

        def wait(self, timeout=None):
            raise subprocess.TimeoutExpired("llama-server", timeout)

    server._process = Stubborn()  # type: ignore[assignment]
    server.stop()  # must return, not raise TimeoutExpired
    assert server._process is None


# -- model download resume ------------------------------------------------------------

def test_download_complete_partial_is_verified_not_resumed(tmp_path, monkeypatch):
    import hashlib
    payload = b"model-bytes"
    target = tmp_path / "m.gguf"
    partial = tmp_path / "m.part"
    partial.write_bytes(payload)
    digest = hashlib.sha256(payload).hexdigest()

    def no_network(*args, **kwargs):
        raise AssertionError("must not hit the network")

    monkeypatch.setattr(models.urllib.request, "urlopen", no_network)
    assert models.download_file("https://example.com/m", len(payload), digest,
                                target) == target
    assert target.read_bytes() == payload


def test_download_refuses_symlinked_partial(tmp_path):
    victim = tmp_path / "victim"
    victim.write_text("important")
    try:
        (tmp_path / "m.part").symlink_to(victim)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unavailable")
    with pytest.raises(GuardianError, match="symlink"):
        models.download_file("https://example.com/m", 10, "0" * 64,
                             tmp_path / "m.gguf")
    assert victim.read_text() == "important"


# -- AI surface -------------------------------------------------------------------------

def test_ai_request_rejects_non_object_json(monkeypatch):
    class FakeResponse:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def read(self, _n=-1):
            return b"[1, 2, 3]"

    class FakeOpener:
        def open(self, request, timeout=None):
            return FakeResponse()

    monkeypatch.setattr(ai, "_OPENER", FakeOpener())
    with pytest.raises(GuardianError, match="unreadable"):
        ai._request("http://127.0.0.1:11434/api/chat", {})


@pytest.mark.parametrize("endpoint", [
    "ftp://server:11434", "http://user:pass@server:11434",
    "http://server:11434?x=1", "server:11434",
])
def test_enterprise_endpoint_is_validated(endpoint):
    with pytest.raises(GuardianError, match="ai-endpoint"):
        ai.connect("enterprise", endpoint=endpoint)


def test_ai_imports_are_capped():
    answer = {"original": "x = eval(s)", "replacement": "x = 1",
              "imports": ["import os"] * 21, "explanation": "fix"}
    with pytest.raises(GuardianError, match="too many imports"):
        ai._to_fix("a.py", b"x = eval(s)\n", 1, answer)


# -- clone bounds -------------------------------------------------------------------------

def test_git_env_strips_config_injection():
    env = clone._git_env()
    for key in ("GIT_CONFIG_PARAMETERS", "GIT_CONFIG_COUNT", "GIT_DIR"):
        assert key not in env


def test_run_git_output_is_capped(tmp_path):
    import sys
    result = clone._run_git(
        [sys.executable, "-c", "print('x' * 10_000_000)"],
        timeout=30, env=dict(os.environ))
    assert len(result.stdout) <= clone._MAX_GIT_OUTPUT + 1


def test_clone_size_limit_stops_and_deletes(tmp_path):
    source = tmp_path / "src"
    source.mkdir()
    subprocess.run(["git", "init", "-q", str(source)], check=True)
    (source / "big.bin").write_bytes(os.urandom(300_000))
    subprocess.run(["git", "-C", str(source), "add", "."], check=True)
    subprocess.run(["git", "-C", str(source), "-c", "user.email=a@b.c",
                    "-c", "user.name=t", "commit", "-qm", "x"], check=True)
    spec = clone.RepoUrl(clone_url=str(source), host="local", path="src")
    with pytest.raises(GuardianError, match="size limit"):
        clone.clone_repo(spec, max_bytes=50_000, parent_dir=tmp_path)
    assert not list(tmp_path.glob("codeguardian-src-*"))


# -- project scale / cache / activation ---------------------------------------------------

def test_identical_findings_keep_stable_ids_without_quadratic_scan(tmp_path):
    (tmp_path / "a.py").write_text("eval(x)\n" * 3000)
    project = Project(tmp_path, Assistant("none"))
    before = [f["id"] for f in open_findings(project)]
    assert len(before) == 3000
    start = time.monotonic()
    project.scan()
    assert time.monotonic() - start < 5
    assert [f["id"] for f in open_findings(project)] == before


def test_cache_notices_rewrite_with_restored_mtime(tmp_path):
    target = tmp_path / "a.py"
    target.write_text("x = 1\n")
    project = Project(tmp_path, Assistant("none"))
    assert open_findings(project) == []
    stamp = target.stat()
    target.write_text("eval(x)\n")  # same length class, mtime restored below
    os.utime(target, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
    project.scan()
    assert [f["rule"] for f in open_findings(project)] == ["py/eval"]


def test_activation_failure_never_sticks_on_downloading(tmp_path, monkeypatch):
    (tmp_path / "a.py").write_text("x = 1\n")
    project = Project(tmp_path, Assistant("none"))

    def explode(tier, progress=None):
        raise OSError("disk full")

    monkeypatch.setattr(project_module, "activate", explode)
    project.activate_ai("lite")
    for _ in range(100):
        if project.state()["ai"]["activation"]["status"] == "error":
            break
        time.sleep(0.02)
    activation = project.state()["ai"]["activation"]
    assert activation["status"] == "error" and "disk full" not in activation["error"]


def test_deeply_nested_python_does_not_crash_scan():
    hits = analyze("x.py", ("x=" + "1+" * 100_000 + "1\n").encode())
    assert isinstance(hits, list)


# -- CLI behaviour / coverage --------------------------------------------------------------

def test_cli_scan_writes_sarif_report_and_baseline(tmp_path, capsys):
    (tmp_path / "a.py").write_text("x = eval(s)\n")
    sarif, report = tmp_path / "out.sarif", tmp_path / "report.html"
    assert main(["scan", str(tmp_path), "--sarif", str(sarif),
                 "--report", str(report)]) == 0
    assert json.loads(sarif.read_text())["version"] == "2.1.0"
    assert "py/eval" in report.read_text()
    assert main(["scan", str(tmp_path), "--write-baseline"]) == 0
    assert (tmp_path / ".codeguardian-baseline.json").is_file()
    assert main(["scan", str(tmp_path), "--baseline", "--fail"]) == 0
    assert "0 new" in capsys.readouterr().out


def test_cli_audit_verify_and_models(tmp_path, capsys, monkeypatch):
    (tmp_path / "a.py").write_text("x = 1\n")
    assert main(["audit", "verify", str(tmp_path)]) == 0
    assert "intact" in capsys.readouterr().out
    monkeypatch.setattr(cli.runtime, "select_asset",
                        lambda: (_ for _ in ()).throw(GuardianError("no runtime")))
    assert main(["models"]) == 0
    out = capsys.readouterr().out
    assert "Recommended tier" in out and "no runtime" in out


def test_cli_update_check_and_eof(tmp_path, capsys, monkeypatch):
    release = update.ReleaseInfo(update.parse_version("9.9.9"), "v9.9.9", False, "")
    check = update.UpdateCheck("update_available", update.parse_version("2.0.0"),
                               update.parse_version("9.9.9"), release, "available")
    monkeypatch.setattr(cli.update, "check_for_update", lambda **kw: check)
    monkeypatch.setattr(cli.update, "cleanup_previous", lambda: False)
    assert main(["update", "--check"]) == 0
    monkeypatch.setattr("builtins.input",
                        lambda prompt: (_ for _ in ()).throw(EOFError))
    assert main(["update"]) == 0
    assert "nothing installed" in capsys.readouterr().out


def test_cli_errors_are_actionable(tmp_path, capsys):
    target = tmp_path / "a.py"
    target.write_text("x = 1\n")
    assert main(["scan", str(target)]) == 2
    assert "is a file, not a folder" in capsys.readouterr().err
    assert main(["scan", str(tmp_path), "--findings",
                 str(tmp_path / "missing.sarif")]) == 2
    assert "not found" in capsys.readouterr().err


def test_cli_broken_pipe_and_keyboard_interrupt_are_quiet(monkeypatch):
    monkeypatch.setattr(cli, "_scan",
                        lambda args: (_ for _ in ()).throw(BrokenPipeError()))
    assert main(["scan", "."]) == 0
    monkeypatch.setattr(cli, "_scan",
                        lambda args: (_ for _ in ()).throw(KeyboardInterrupt()))
    assert main(["scan", "."]) == 130


def test_serve_shuts_down_cleanly_on_sigterm(tmp_path, monkeypatch):
    closed = []
    shutdown = threading.Event()

    class FakeAssistant:
        label = "none"
        external = False

        def close(self):
            closed.append(True)

    class FakeProject:
        assistant = FakeAssistant()

        def state(self):
            return {"findings": [], "files": 0, "skipped": []}

    class FakeServer:
        url = "http://127.0.0.1:1/?token=x"

        def __init__(self, project, port):
            pass

        def serve_forever(self, poll_interval=0.5):
            os.kill(os.getpid(), signal.SIGTERM)
            assert shutdown.wait(timeout=5)

        def shutdown(self):
            shutdown.set()

        def server_close(self):
            pass

    monkeypatch.setattr(cli, "Server", FakeServer)
    args = cli.build_parser().parse_args(["review", ".", "--no-browser"])
    cli._serve(FakeProject(), args)  # type: ignore[arg-type]
    assert closed == [True]


# -- update state cache -----------------------------------------------------------------------

def test_startup_notice_survives_implausible_state(tmp_path):
    state = tmp_path / "update-check.json"
    state.write_text('{"last_check": NaN}')
    assert update.startup_update_notice(state_path=state, env={},
                                        opener=lambda req, timeout: (_ for _ in ()).throw(
                                            OSError("offline"))) is None
    state.write_bytes(b"x" * 100_000)
    assert update.startup_update_notice(state_path=state, env={},
                                        opener=lambda req, timeout: (_ for _ in ()).throw(
                                            OSError("offline"))) is None
