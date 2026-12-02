"""The shipped local UI, exercised over a real loopback HTTP server.

The UI and its JavaScript are served unmodified from the installed package.
The fake session only replaces external review/Docker work, keeping these
tests deterministic and independent from network services and credentials.
"""

from __future__ import annotations

import copy
from http.client import HTTPConnection
import json
from pathlib import Path
import subprocess
import threading

import pytest

from codeguardian.local_app import LocalServer
from codeguardian.service import GuardianError


class _Session:
    """Explicit run-state transitions for the browser's real polling loop."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.calls: list[dict] = []
        self.failure: str | None = None
        self.state = {
            "state": "idle", "stage": "ready", "detail": "Choose a repository.",
            "id": None, "summary": None, "verification": None, "candidates": [],
            "report_ready": False, "proof_ready": False,
        }

    def snapshot(self) -> dict:
        with self.lock:
            return copy.deepcopy(self.state)

    def start(self, payload: dict) -> str:
        with self.lock:
            if self.failure:
                raise GuardianError(self.failure)
            if self.state["state"] == "running":
                raise GuardianError("A review is already running")
            self.calls.append(copy.deepcopy(payload))
            self.state.update({
                "state": "running", "stage": "reviewing", "id": "ui-test-001",
                "detail": "Reading candidate source", "report_ready": False,
                "proof_ready": False, "summary": None, "candidates": [],
            })
        return "ui-test-001"

    def finish(self) -> None:
        with self.lock:
            self.state.update({
                "state": "finished", "stage": "done", "detail": "Checks complete",
                "summary": {"attempted": 1, "suggestions": 1},
                "report_ready": True, "proof_ready": True,
                "verification": {"status": "VALIDATED"},
                "candidates": [{
                    "id": "1", "file": "src/ledger.py", "rule": "python:S1234",
                    "message": "Review <img src=x onerror=alert(1)> safely",
                    "rationale": "Untrusted content is plain text",
                    "diff": "-return 0\n+return '<script>evil</script>'",
                    "status": "VALIDATED", "test_counts": {"tests": 4, "failures": 0},
                }],
            })

    def report(self, kind: str) -> dict:
        with self.lock:
            if not self.state["report_ready"]:
                raise GuardianError("Report is not available yet")
            if kind == "review":
                return {"product": "CodeGuardian", "mode": "review_only", "token_present": False}
            if kind == "proof" and self.state["proof_ready"]:
                return {"product": "CodeGuardian", "mode": "isolated_verification", "status": "VALIDATED"}
            raise GuardianError("Report is not available yet")


@pytest.fixture
def running_ui(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Serve actual packaged UI and prefill a disposable Git project."""
    root = tmp_path / "project"
    root.mkdir()
    (root / "sonar-project.properties").write_text("sonar.projectKey=ui-fixture\n", encoding="utf-8")
    (root / "README.md").write_text("Temporary repository for UI tests.\n", encoding="utf-8")
    subprocess.run(["git", "init", "-q", str(root)], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(root), "add", "."], check=True, capture_output=True)
    subprocess.run(
        ["git", "-C", str(root), "-c", "user.name=UI Test",
         "-c", "user.email=ui@example.test", "commit", "-qm", "baseline"],
        check=True, capture_output=True,
    )
    monkeypatch.setenv("CODEGUARDIAN_MODEL", "qwen2.5-coder:3b")
    monkeypatch.setenv("SONARQUBE_HOST_URL", "http://127.0.0.1:9000")
    session = _Session()
    server = LocalServer(("127.0.0.1", 0), session=session, repository=root)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server, session, root
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)


def _http(server: LocalServer, method: str, path: str, *, headers=None, body=None):
    connection = HTTPConnection("127.0.0.1", server.server_address[1], timeout=4)
    try:
        connection.request(method, path, body=body, headers=headers or {})
        response = connection.getresponse()
        return response.status, dict(response.getheaders()), response.read()
    finally:
        connection.close()


def test_served_ui_assets_config_and_reports_use_actual_loopback_server(running_ui):
    server, session, repository = running_ui
    index_status, index_headers, index = _http(server, "GET", "/")
    assert index_status == 200
    assert index_headers["Cache-Control"] == "no-store"
    assert "text/html" in index_headers["Content-Type"]
    assert b"__CG_SESSION_TOKEN__" not in index
    assert server.secret.encode("ascii") in index
    assert b'id="run-form"' in index
    assert b'/assets/app.js' in index

    js_status, js_headers, javascript = _http(server, "GET", "/assets/app.js")
    assert js_status == 200
    assert "text/javascript" in js_headers["Content-Type"]
    assert b"requestPayload()" in javascript
    assert b"/api/config" in javascript
    assert b"/api/status" in javascript
    assert b"/api/report?kind=" in javascript
    assert server.secret.encode("ascii") not in javascript

    token = {"X-CodeGuardian-Session": server.secret}
    assert _http(server, "GET", "/api/config")[0] == 403
    assert _http(server, "GET", "/api/status")[0] == 403
    assert _http(server, "GET", "/api/config", headers={**token, "Host": "evil.test"})[0] == 400
    status, _, config_json = _http(server, "GET", "/api/config", headers=token)
    assert status == 200
    config = json.loads(config_json)
    assert config["repository"] == str(repository.resolve())
    assert config["project"] == "ui-fixture"
    assert config["sonar_url"] == "http://127.0.0.1:9000"
    assert config["scanner"] == "opengrep"
    assert config["model_choice"]["model"].startswith("qwen2.5-coder:")
    assert "token" not in config

    status, _, body = _http(server, "GET", "/api/status", headers=token)
    assert status == 200 and json.loads(body)["state"] == "idle"
    assert _http(server, "GET", "/api/report?kind=review", headers=token)[0] == 404
    session.finish()
    status, _, data = _http(server, "GET", "/api/report?kind=review", headers=token)
    assert status == 200 and json.loads(data)["mode"] == "review_only"
    status, _, data = _http(server, "GET", "/api/report?kind=proof", headers=token)
    assert status == 200 and json.loads(data)["status"] == "VALIDATED"
    assert _http(server, "GET", "/api/report?kind=unknown", headers=token)[0] == 404


@pytest.fixture
def browser():
    playwright = pytest.importorskip("playwright.sync_api")
    with playwright.sync_playwright() as runtime:
        # A missing Chromium binary is an environment setup issue; test only
        # when the browser engine is installed and ready to run locally.
        executable = Path(runtime.chromium.executable_path)
        if not executable.is_file():
            pytest.skip("Playwright Chromium browser is not installed")
        instance = runtime.chromium.launch(headless=True)
        try:
            yield instance
        finally:
            instance.close()


def test_browser_form_state_polling_safe_results_and_real_report_downloads(
    running_ui, browser,
):
    server, session, repository = running_ui
    page = browser.new_page(accept_downloads=True)
    errors = []
    page.on("pageerror", lambda exc: errors.append(str(exc)))
    try:
        page.goto(server.origin + "/", wait_until="networkidle")
        assert page.locator("#repository").input_value() == str(repository.resolve())
        assert page.locator("#project").input_value() == "ui-fixture"
        assert page.locator("#sonar-url").input_value() == "http://127.0.0.1:9000"
        assert page.locator("#live-state").inner_text() == "Ready"
        assert page.locator("#results").evaluate("element => element.classList.contains('hidden')")

        page.locator("#advanced").evaluate("node => node.open = true")
        page.locator("#scanner").select_option("sonar")
        page.locator("#provider").select_option("openai")
        assert page.locator("#model").input_value() == "gpt-4o-mini"
        assert not page.locator("#allow-external").locator("xpath=ancestor::label").is_hidden()
        page.locator("#run-button").click()
        assert "explicit permission" in page.locator("#form-message").inner_text()
        assert session.calls == []

        page.locator("#allow-external").check()
        page.locator("#max-issues").select_option("3")
        page.locator("#verify").uncheck()
        page.locator("#sonar-token").fill("ephemeral-sonar-token")
        page.locator("#image").fill("python:3.12")
        page.locator("#maven-cache").fill("cache-volume")
        page.locator("#run-button").click()
        page.locator("#live-state").get_by_text("Review in progress").wait_for(timeout=4000)
        assert page.locator("#run-button").is_disabled()
        assert page.locator("#sonar-token").input_value() == ""
        assert len(session.calls) == 1
        submitted = session.calls[0]
        assert submitted == {
            "scanner": "sonar", "allow_scanner_download": False,
            "allow_model_download": False,
            "repository": str(repository.resolve()), "project": "ui-fixture",
            "sonar_token": "ephemeral-sonar-token",
            "sonar_url": "http://127.0.0.1:9000", "provider": "openai",
            "model": "gpt-4o-mini", "max_issues": 3,
            "verify": False, "allow_external_code": True,
            "image": "python:3.12", "maven_cache_volume": "cache-volume",
        }
        assert type(submitted["max_issues"]) is int
        assert type(submitted["verify"]) is bool
        assert type(submitted["allow_external_code"]) is bool
        assert "ephemeral-sonar-token" not in page.content()

        session.finish()
        page.locator("#live-state").get_by_text("Review complete").wait_for(timeout=5000)
        assert page.locator("#run-button").is_enabled()
        assert not page.locator("#results").is_hidden()
        assert page.locator("#result-verdict").inner_text() == "VALIDATED"
        assert "1 findings reviewed" in page.locator("#summary-line").inner_text()
        assert page.locator("#candidates .candidate").count() == 1
        assert page.locator("#candidates .candidate-verdict").inner_text() == "VALIDATED"
        assert "<img" in page.locator("#candidates .candidate-detail").inner_text()
        assert page.locator("#candidates img").count() == 0
        assert page.locator("#candidates script").count() == 0
        assert page.locator("#candidates .source-diff").count() == 1
        assert page.locator("#download-review").is_enabled()
        assert page.locator("#download-proof").is_enabled()

        for kind, expected in (("review", "review_only"), ("proof", "isolated_verification")):
            with page.expect_download() as pending:
                page.locator("#download-" + kind).click()
            download = pending.value
            assert download.suggested_filename == f"codeguardian-ui-test-001-{kind}.json"
            assert json.loads(Path(download.path()).read_text(encoding="utf-8"))["mode"] == expected
        assert errors == []
    finally:
        page.close()


def test_browser_displays_http_validation_error_and_allows_retry(running_ui, browser):
    server, session, _ = running_ui
    session.failure = "Synthetic request rejected"
    page = browser.new_page()
    try:
        page.goto(server.origin + "/", wait_until="networkidle")
        page.locator("#run-button").click()
        page.get_by_text("Synthetic request rejected", exact=True).wait_for(timeout=4000)
        assert page.locator("#form-message").get_attribute("data-error") == "true"
        assert page.locator("#run-button").is_enabled()
        assert page.locator("#live-state").inner_text() == "Ready"
        assert session.calls == []
    finally:
        page.close()


def test_browser_local_first_review_needs_no_sonar_credentials(running_ui, browser):
    server, session, repository = running_ui
    page = browser.new_page()
    errors = []
    page.on("pageerror", lambda exc: errors.append(str(exc)))
    try:
        page.goto(server.origin + "/", wait_until="networkidle")
        assert page.locator("#repository").input_value() == str(repository.resolve())
        assert page.locator("#scanner").input_value() == "opengrep"
        assert page.locator("#sonar-settings").is_hidden()
        assert page.locator("#run-button").is_enabled()
        page.locator("#run-button").click()
        page.locator("#live-state").get_by_text("Review in progress").wait_for(timeout=5000)
        assert len(session.calls) == 1
        submitted = session.calls[0]
        assert submitted["repository"] == str(repository.resolve())
        assert submitted["scanner"] == "opengrep"
        assert submitted["sonar_token"] == ""
        assert submitted["allow_scanner_download"] is False
        assert submitted["allow_model_download"] is False
        assert errors == []
    finally:
        page.close()


def test_browser_refreshes_local_tools_on_focus_without_resetting_fields(
    running_ui, browser, monkeypatch,
):
    from codeguardian import local_app

    server, _, repository = running_ui
    ready = {"scanner": False, "ollama": False, "model": False}
    monkeypatch.setattr(local_app, "find_opengrep",
                        lambda: "opengrep" if ready["scanner"] else None)
    monkeypatch.setattr(local_app, "suggest_model", lambda: {
        "model": "qwen2.5-coder:14b", "download_gb": 9.1,
        "installed": ready["model"], "ollama_available": ready["ollama"],
    })
    page = browser.new_page()
    try:
        page.goto(server.origin + "/", wait_until="networkidle")
        assert page.locator("#ollama-download-help").is_visible()
        assert page.locator("#scanner-download-label").is_visible()
        assert page.locator("#model-download-label").is_hidden()
        page.locator("#repository").fill(str(repository / "custom"))
        page.locator("#advanced").evaluate("node => node.open = true")
        page.locator("#model").fill("auto")
        ready.update(scanner=True, ollama=True)
        page.evaluate("window.dispatchEvent(new Event('focus'))")
        page.get_by_text("OpenGrep ready.", exact=False).wait_for()
        assert page.locator("#ollama-download-help").is_hidden()
        assert page.locator("#scanner-download-label").is_hidden()
        assert page.locator("#model-download-label").is_visible()
        assert page.locator("#repository").input_value().endswith("custom")
        page.locator("#allow-model-download").check()
        ready["model"] = True
        page.evaluate("window.dispatchEvent(new Event('focus'))")
        page.get_by_text("qwen2.5-coder:14b ready.", exact=False).wait_for()
        assert page.locator("#model-download-label").is_hidden()
        assert not page.locator("#allow-model-download").is_checked()
    finally:
        page.close()


def test_browser_focuses_first_invalid_field_and_clears_aria_on_edit(
    running_ui, browser,
):
    server, session, repository = running_ui
    page = browser.new_page()
    try:
        page.goto(server.origin + "/", wait_until="networkidle")
        page.locator("#repository").fill("")
        page.locator("#run-button").click()
        assert page.evaluate("document.activeElement.id") == "repository"
        assert page.locator("#repository").get_attribute("aria-invalid") == "true"
        assert page.locator("#repository").get_attribute("aria-describedby") == "form-message"
        assert "required" in page.locator("#form-message").inner_text().lower()
        assert session.calls == []
        page.locator("#repository").fill(str(repository))
        assert page.locator("#repository").get_attribute("aria-invalid") == "false"
        page.locator("#advanced").evaluate("node => node.open = true")
        page.locator("#scanner").select_option("sonar")
        page.locator("#project").fill("")
        page.locator("#run-button").click()
        assert page.evaluate("document.activeElement.id") == "project"
        assert page.locator("#project").get_attribute("aria-invalid") == "true"
    finally:
        page.close()


@pytest.mark.parametrize("width", [320, 390, 1440])
def test_browser_local_first_layout_has_no_horizontal_overflow(running_ui, browser, width):
    server, _, _ = running_ui
    page = browser.new_page(viewport={"width": width, "height": 820})
    errors = []
    page.on("pageerror", lambda error: errors.append(str(error)))
    try:
        page.goto(server.origin + "/", wait_until="networkidle")
        assert page.locator("#repository").is_visible()
        assert page.locator("#tool-status").is_visible()
        assert page.locator("#sonar-settings").is_hidden()
        dimensions = page.evaluate("({viewport: document.documentElement.clientWidth, document: document.documentElement.scrollWidth})")
        assert dimensions["document"] <= dimensions["viewport"], dimensions
        assert not errors
    finally:
        page.close()
