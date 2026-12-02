"""Local end-to-end adoption test using the *real* reviewer subprocess.

Only SonarQube and Ollama HTTP endpoints are fixtures. The reviewed source,
Git checkout, model adapter, report generation and application orchestrator
are genuine. Docker testing is covered independently by verifier tests.
"""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import subprocess
import threading
import time

from codeguardian.run_session import RunSession


class LocalProviders(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def respond(self, payload: dict) -> None:
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):  # noqa: N802
        assert self.path.startswith("/api/issues/search?")
        assert self.headers["Authorization"].startswith("Basic ")
        self.respond({
            "paging": {"total": 1},
            "issues": [{
                "key": "LOCAL-1", "rule": "python:S0001",
                "severity": "MAJOR", "line": 2,
                "message": "Return two instead of one (synthetic test)",
                "component": "local-app:src/calc.py",
            }],
        })

    def do_POST(self):  # noqa: N802
        assert self.path == "/api/chat"
        payload = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        assert payload["model"] == "qwen2.5-coder:3b"
        self.respond({
            "done": True, "done_reason": "stop",
            "message": {"content": json.dumps({
                "proposed_code": "def calculate(value):\n    return value + 2",
                "rationale": "Use the updated calculation.",
            })},
            "prompt_eval_count": 20, "eval_count": 12,
        })


def _git(repo: Path, *arguments: str) -> None:
    subprocess.run(["git", "-C", str(repo), *arguments], check=True, capture_output=True)


def test_real_local_review_subprocess_with_fake_providers(tmp_path, monkeypatch):
    repo = tmp_path / "project"
    repo.mkdir()
    (repo / "src").mkdir()
    source = repo / "src" / "calc.py"
    source.write_text("def calculate(value):\n    return value + 1\n", encoding="utf-8")
    _git(repo, "init", "-q")
    _git(repo, "config", "user.email", "test@example.test")
    _git(repo, "config", "user.name", "App Tests")
    _git(repo, "add", "src/calc.py")
    _git(repo, "commit", "-q", "-m", "baseline")
    original = source.read_bytes()

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), LocalProviders)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    endpoint = "http://127.0.0.1:" + str(httpd.server_address[1])
    monkeypatch.setenv("OLLAMA_BASE_URL", endpoint)

    try:
        runner = RunSession(runs_root=tmp_path / "reports")
        run_id = runner.start({
            "repository": str(repo), "project": "local-app",
            "sonar_url": endpoint, "sonar_token": "nonproduction-test-token",
            "verify": False,
        })
        deadline = time.monotonic() + 20
        while runner.snapshot()["state"] == "running" and time.monotonic() < deadline:
            time.sleep(.05)
        state = runner.snapshot()
        assert state["state"] == "finished", state
        assert state["id"] == run_id
        assert state["stage"] == "done"
        assert state["report_ready"] is True
        assert state["proof_ready"] is False
        assert state["verification"]["status"] == "NOT_RUN"
        assert state["summary"]["suggestions"] == 1
        assert state["candidates"][0]["status"] == "NOT_VERIFIED"
        report = runner.report("review")
        assert report["source"] == "live_sonarqube_api"
        assert report["provider"] == "ollama"
        assert report["summary"]["attempted"] == 1
        assert report["changes_applied"] is False
        assert len(report["suggestions"]) == 1
        assert "value + 2" in report["suggestions"][0]["proposed_code"]
        assert source.read_bytes() == original
        assert "nonproduction-test-token" not in json.dumps(state)
        assert "nonproduction-test-token" not in (tmp_path / "reports" / run_id / "review.json").read_text()
        reopened = RunSession(runs_root=tmp_path / "reports")
        restored = reopened.snapshot()
        assert restored["state"] == "finished"
        assert restored["id"] == run_id
        assert restored["summary"]["suggestions"] == 1
        assert restored["proof_ready"] is False
        assert reopened.report("review")["commit"] == report["commit"]
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=2)
