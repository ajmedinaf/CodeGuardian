"""Security and orchestration contracts for the one-click local application.

The HTTP tests use a real loopback socket. Worker execution is mocked so no
SonarQube, model, Docker daemon, or network service is required.
"""

from __future__ import annotations

from http.client import HTTPConnection
import json
from pathlib import Path
import subprocess
import threading
import time

import pytest

from codeguardian import run_session
from codeguardian import local_app
from codeguardian.local_app import LocalServer
from codeguardian.run_session import RunRequest, RunSession
from codeguardian.service import GuardianError


def _git(repository: Path, *args: str) -> str:
    result = subprocess.run(
        ["git", "-C", str(repository), *args],
        capture_output=True, text=True, check=True,
    )
    return result.stdout.strip()


@pytest.fixture
def repository(tmp_path: Path) -> Path:
    root = tmp_path / "sample-project"
    root.mkdir()
    (root / "src").mkdir()
    (root / "tests").mkdir()
    (root / "src" / "calc.py").write_text(
        "def calculate(value):\n    return value + 1\n", encoding="utf-8",
    )
    (root / "tests" / "test_calc.py").write_text(
        "from src.calc import calculate\n\ndef test_calc():\n    assert calculate(1) == 2\n",
        encoding="utf-8",
    )
    _git(root, "init", "-q")
    _git(root, "config", "user.email", "test@example.test")
    _git(root, "config", "user.name", "Local App Test")
    _git(root, "add", "src/calc.py", "tests/test_calc.py")
    _git(root, "commit", "-q", "-m", "baseline")
    return root


def _request(repository: Path, **updates: object) -> dict:
    payload = {
        "repository": str(repository),
        "project": "local-review",
        "sonar_url": "http://127.0.0.1:9000",
        "sonar_token": "sonar-private-token",
        "provider": "ollama",
    }
    payload.update(updates)
    return payload


def _complete(session: RunSession) -> dict:
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        state = session.snapshot()
        if state["state"] != "running":
            return state
        time.sleep(0.01)
    pytest.fail(f"RunSession did not terminate: {session.snapshot()}")


def _review(commit: str, suggestions: list[dict] | None = None) -> dict:
    if suggestions is None:
        suggestions = [{
            "id": "S1", "sonar_key": "local-1", "file": "src/calc.py",
            "rule": "python:S0001", "message": "Fix calculation",
            "rationale": "Correct the result", "diff": "@@ -1 +1 @@",
            "patched_sha256": "a" * 64,
        }]
    return {
        "product": "CodeGuardian", "mode": "review_only", "commit": commit,
        "summary": {"attempted": 1, "suggestions": len(suggestions)},
        "changes_applied": False,
        "suggestions": suggestions,
    }


def test_run_request_uses_real_clean_git_checkout_and_does_not_modify_it(repository: Path):
    initial_commit = _git(repository, "rev-parse", "HEAD")
    initial_source = (repository / "src" / "calc.py").read_bytes()
    request = RunRequest.from_json(_request(repository))
    assert request.repository == repository.resolve()
    assert request.language == "python"
    assert request.max_issues == 1
    assert request.verify_requested is True
    assert request.sonar_hosts == "127.0.0.1"
    assert request.provider == "ollama"
    assert _git(repository, "status", "--porcelain") == ""
    assert _git(repository, "rev-parse", "HEAD") == initial_commit
    assert (repository / "src" / "calc.py").read_bytes() == initial_source


@pytest.mark.parametrize("updates", [
    {"unexpected": "option"},
    {"project": "bad key with spaces"},
    {"provider": "shell"},
    {"provider": "openai"},
    {"provider": "openai", "allow_external_code": "yes"},
    {"verify": "true"},
    {"max_issues": True},
    {"max_issues": 0},
    {"max_issues": 4},
    {"model": "model; echo leaked"},
    {"image": "image; echo leaked"},
    {"maven_cache_volume": "volume/unsafe"},
    {"sonar_url": "http://example.com:9000"},
])
def test_run_request_rejects_invalid_or_unsafe_options(repository: Path, updates: dict):
    with pytest.raises(GuardianError):
        RunRequest.from_json(_request(repository, **updates))


def test_run_request_accepts_dirty_checkout_without_changing_worktree(repository: Path, tmp_path: Path):
    with pytest.raises(GuardianError):
        RunRequest.from_json(_request(tmp_path / "missing"))
    (repository / "src" / "calc.py").write_text("def calculate():\n    return 10\n")
    original = (repository / "src" / "calc.py").read_bytes()
    request = RunRequest.from_json(_request(repository))
    assert request.repository == repository.resolve()
    assert (repository / "src" / "calc.py").read_bytes() == original
    assert _git(repository, "status", "--porcelain") != ""


def test_openai_requires_explicit_source_transfer_consent(repository: Path):
    request = RunRequest.from_json(_request(
        repository, provider="openai", allow_external_code=True,
    ))
    assert request.allow_external_code is True
    assert request.provider == "openai"


def test_review_then_isolated_verify_with_disposable_git_fixture(
    repository: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
):
    initial_commit = _git(repository, "rev-parse", "HEAD")
    initial_source = (repository / "src" / "calc.py").read_bytes()
    monkeypatch.setenv("OPENAI_API_KEY", "never-send-to-verifier")
    monkeypatch.setenv("SONAR_TOKEN", "inherited-sonar-token")
    monkeypatch.setenv("CUSTOM_REPOSITORY_SECRET", "inherited-private-value")
    stages = []

    def worker(argv, environment, timeout, cwd):
        module = argv[2]
        stages.append((module, list(argv), dict(environment), timeout, cwd))
        output = Path(argv[argv.index("--output") + 1])
        if module == "codeguardian.cli":
            assert environment["SONAR_TOKEN"] == "sonar-private-token"
            assert environment["OPENAI_API_KEY"] == "never-send-to-verifier"
            assert "--scope" in argv and argv[argv.index("--scope") + 1] == "auto"
            output.write_text(json.dumps(_review(initial_commit)))
        elif module == "codeguardian.verify":
            for secret in ("SONAR_TOKEN", "OPENAI_API_KEY", "CUSTOM_REPOSITORY_SECRET"):
                assert secret not in environment
            assert "sonar-private-token" not in repr(argv)
            assert "--language" in argv and argv[argv.index("--language") + 1] == "python"
            output.write_text(json.dumps({
                "product": "CodeGuardian", "mode": "isolated_verification",
                "commit": initial_commit, "status": "VALIDATED",
                "baseline": {"status": "PASSED"},
                "proposals": [{
                    "sonar_key": "local-1", "patched_sha256": "a" * 64,
                    "status": "VALIDATED", "test_counts": {"passed": 1},
                }],
            }))
        else:
            pytest.fail(f"unexpected child process: {argv}")
        return 0

    monkeypatch.setattr(run_session, "_run_process", worker)
    session = RunSession(runs_root=tmp_path / "runs")
    run_id = session.start(_request(repository))
    state = _complete(session)

    assert [entry[0] for entry in stages] == ["codeguardian.cli", "codeguardian.verify"]
    assert state["state"] == "finished" and state["stage"] == "done"
    assert state["id"] == run_id
    assert state["report_ready"] is True and state["proof_ready"] is True
    assert state["verification"]["status"] == "VALIDATED"
    assert state["candidates"][0]["status"] == "VALIDATED"
    assert session.report("proof")["status"] == "VALIDATED"
    assert "sonar-private-token" not in json.dumps(state)
    assert "never-send-to-verifier" not in json.dumps(state)
    assert _git(repository, "status", "--porcelain") == ""
    assert _git(repository, "rev-parse", "HEAD") == initial_commit
    assert (repository / "src" / "calc.py").read_bytes() == initial_source


def test_no_accepted_proposals_never_starts_verifier(
    repository: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
):
    calls = []

    def worker(argv, environment, timeout, cwd):
        calls.append(argv[2])
        Path(argv[argv.index("--output") + 1]).write_text(
            json.dumps(_review(_git(repository, "rev-parse", "HEAD"), [])),
        )
        return 2

    monkeypatch.setattr(run_session, "_run_process", worker)
    session = RunSession(runs_root=tmp_path / "runs")
    session.start(_request(repository))
    state = _complete(session)
    assert calls == ["codeguardian.cli"]
    assert state["state"] == "finished" and state["proof_ready"] is False
    assert state["verification"] == {"status": "NOT_RUN", "reason": "No accepted proposals"}
    assert session.report("review")["suggestions"] == []
    with pytest.raises(GuardianError, match="not available"):
        session.report("proof")


@pytest.mark.parametrize("invalid_review", ["worker_failure", "unsupported_report"])
def test_review_failure_fails_closed_without_verification(
    repository: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, invalid_review: str,
):
    calls = []

    def worker(argv, environment, timeout, cwd):
        calls.append(argv[2])
        if invalid_review == "unsupported_report":
            Path(argv[argv.index("--output") + 1]).write_text(
                json.dumps({"product": "other", "mode": "review_only"}),
            )
            return 0
        return 1

    monkeypatch.setattr(run_session, "_run_process", worker)
    session = RunSession(runs_root=tmp_path / "runs")
    session.start(_request(repository))
    state = _complete(session)
    assert calls == ["codeguardian.cli"]
    assert state["state"] == "error" and state["stage"] == "failed"
    assert state["report_ready"] is False and state["proof_ready"] is False
    with pytest.raises(GuardianError, match="not available"):
        session.report("review")


def test_verifier_failure_preserves_review_without_claiming_success(
    repository: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
):
    resolved_images = []

    def resolve_image(image: str) -> str:
        resolved_images.append(image)
        raise GuardianError("Docker daemon is unavailable")

    def worker(argv, environment, timeout, cwd):
        if argv[2] == "codeguardian.cli":
            Path(argv[argv.index("--output") + 1]).write_text(
                json.dumps(_review(_git(repository, "rev-parse", "HEAD"))),
            )
            return 0
        return 1

    monkeypatch.setattr(run_session, "_run_process", worker)
    monkeypatch.setattr(run_session, "_resolve_image", resolve_image)
    session = RunSession(runs_root=tmp_path / "runs")
    session.start(_request(repository))
    state = _complete(session)
    assert resolved_images == [run_session.IMAGE_DEFAULTS["python"]]
    assert state["state"] == "finished"
    assert "Docker daemon is unavailable" in state["detail"]
    assert state["report_ready"] is True and state["proof_ready"] is False
    assert state["verification"] == {
        "status": "NOT_RUN", "reason": "Verifier environment unavailable",
    }
    assert state["candidates"][0]["status"] == "NOT_VERIFIED"


class _HttpSession:
    def __init__(self):
        self.calls = []

    def snapshot(self):
        return {"state": "idle", "stage": "ready"}

    def report(self, kind):
        if kind != "review":
            raise GuardianError("Report not available")
        return {"product": "CodeGuardian", "mode": "review_only"}

    def start(self, payload):
        self.calls.append(payload)
        if payload != {"repository": "accepted-for-http-test"}:
            raise GuardianError("Invalid request")
        return "http-run-id"


def test_live_loopback_http_enforces_host_origin_token_and_api_contract(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
):
    # Isolate HTTP security from whether assets have been bundled in this
    # checkout; exercise real socket handling and session-token injection.
    ui = tmp_path / "ui"
    ui.mkdir()
    (ui / "index.html").write_text("<html>__CG_SESSION_TOKEN__</html>")
    monkeypatch.setattr(local_app.resources, "files", lambda _: tmp_path)
    session = _HttpSession()
    server = LocalServer(("127.0.0.1", 0), session=session)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    origin = server.origin

    def exchange(method, path, payload=None, headers=None):
        connection = HTTPConnection("127.0.0.1", server.server_address[1], timeout=3)
        sent = dict(headers or {})
        if isinstance(payload, (dict, list)):
            payload = json.dumps(payload).encode("utf-8")
        connection.request(method, path, body=payload, headers=sent)
        response = connection.getresponse()
        result = response.status, dict(response.getheaders()), response.read()
        connection.close()
        return result

    authorized = {"X-CodeGuardian-Session": server.secret}
    accepted = {**authorized, "Origin": origin, "Content-Type": "application/json"}
    try:
        code, headers, body = exchange("GET", "/")
        assert code == 200
        assert server.secret.encode("ascii") in body
        assert b"__CG_SESSION_TOKEN__" not in body
        assert headers["X-Content-Type-Options"] == "nosniff"
        assert headers["X-Frame-Options"] == "DENY"
        assert "default-src 'none'" in headers["Content-Security-Policy"]
        assert headers["Cache-Control"] == "no-store"

        assert exchange("GET", "/api/status")[0] == 403
        assert exchange("GET", "/api/status", headers={**authorized, "Host": "attacker.test"})[0] == 400
        assert exchange("GET", "/api/status", headers=authorized)[0] == 200
        assert exchange("GET", "/api/report?kind=review")[0] == 403
        assert exchange("GET", "/api/report?kind=review", headers=authorized)[0] == 200
        assert exchange("GET", "/api/report?kind=proof", headers=authorized)[0] == 404
        assert exchange("OPTIONS", "/api/run")[0] == 405

        body = {"repository": "accepted-for-http-test"}
        assert exchange("POST", "/api/run", body, {**authorized, "Origin": "http://evil.test", "Content-Type": "application/json"})[0] == 403
        assert exchange("POST", "/api/run", body, {"Origin": origin, "Content-Type": "application/json"})[0] == 403
        assert exchange("POST", "/api/run", body, {**accepted, "Host": "evil.test"})[0] == 400
        assert exchange("POST", "/api/run", body, {**authorized, "Origin": origin, "Content-Type": "text/plain"})[0] == 415
        assert exchange("POST", "/api/run", b"{invalid", accepted)[0] == 400
        assert exchange("POST", "/api/run", b"x" * (run_session.MAX_INPUT_BYTES + 1), accepted)[0] == 413
        assert exchange("POST", "/api/run", {"invalid": True}, accepted)[0] == 422
        assert session.calls == [{"invalid": True}]
        code, _, raw = exchange("POST", "/api/run", body, accepted)
        assert code == 202
        assert json.loads(raw) == {"id": "http-run-id", "state": "running"}
        assert session.calls[-1] == body
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)
