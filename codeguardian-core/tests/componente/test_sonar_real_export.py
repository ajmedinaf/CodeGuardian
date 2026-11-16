"""Offline HTTP contract tests for the standalone, real SonarQube API exporter."""

import base64
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.util
import json
from pathlib import Path
from threading import Thread
from urllib.parse import parse_qs, urlsplit

import pytest

from codeguardian.sonarqube import parse_sonar_issue_payload


SCRIPT_PATH = Path(__file__).resolve().parents[3] / "scripts" / "sonar_real_export.py"
SPEC = importlib.util.spec_from_file_location("sonar_real_export", SCRIPT_PATH)
exporter = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(exporter)


def issue(key, path, line, severity="MAJOR"):
    data = {
        "key": key,
        "component": "apache-commons:" + path,
        "severity": severity,
        "rule": "java:S106",
        "message": "Observed issue " + key,
        "type": "CODE_SMELL",
        "status": "OPEN",
        "impacts": [{"softwareQuality": "MAINTAINABILITY", "severity": "MEDIUM"}],
    }
    if line is not None:
        data["textRange"] = {"startLine": line, "endLine": line, "startOffset": 1}
    return data


SAMPLE = [
    issue("SQ-1", "src/main/java/org/apache/A.java", 19, "CRITICAL"),
    issue("SQ-2", "src/test/java/org/apache/ATest.java", 11),
    issue("SQ-3", "src/main/java/org/apache/B.java", None),
    issue("SQ-4", "src/main/java/org/apache/C.java", 34, "MINOR"),
    issue("SQ-5", "README.md", 1),
]


@contextmanager
def sonar_stub(issues, *, reject_auth=False, deny_issues=False, broken_total=None,
               repeat_page=False, redirect=False):
    requests = []
    expected_auth = "Basic " + base64.b64encode(b"real-test-token:").decode("ascii")

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            return

        def do_GET(self):
            parsed = urlsplit(self.path)
            params = parse_qs(parsed.query)
            requests.append({
                "path": parsed.path,
                "params": params,
                "authenticated": self.headers.get("Authorization") == expected_auth,
            })
            if self.headers.get("Authorization") != expected_auth:
                return self.respond(401, {"errors": [{"msg": "Unauthenticated"}]})
            if parsed.path == "/api/authentication/validate":
                return self.respond(200, {"valid": not reject_auth})
            if parsed.path != "/api/issues/search":
                return self.respond(404, {"errors": [{"msg": "Unknown endpoint"}]})
            if deny_issues:
                return self.respond(403, {"errors": [{"msg": "Forbidden"}]})
            if redirect:
                self.send_response(302)
                self.send_header("Location", "http://example.invalid/api/issues/search")
                self.end_headers()
                return
            assert params["componentKeys"] == ["apache-commons"]
            assert params.get("resolved") == ["false"]
            page = int(params["p"][0])
            per_page = int(params["ps"][0])
            chunk = issues[(page - 1) * per_page:page * per_page]
            if repeat_page and page > 1:
                chunk = issues[:per_page]
            self.respond(200, {
                "paging": {"pageIndex": page, "pageSize": per_page,
                           "total": broken_total if broken_total is not None else len(issues)},
                "issues": chunk,
                "components": [{"key": "apache-commons", "name": "Apache Commons Compress"}],
            })

        def respond(self, status, payload):
            body = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield "http://127.0.0.1:%s" % server.server_port, requests
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)


def options(base_url, tmp_path, *extra):
    return exporter.parse_args([
        "--url", base_url,
        "--project-key", "apache-commons",
        "--output", str(tmp_path / "sonar-issues.json"),
        "--page-size", "2",
        *extra,
    ])


def test_live_export_paginates_and_preserves_originals_for_core(tmp_path):
    with sonar_stub(SAMPLE) as (url, requests):
        result = exporter.export(options(
            url, tmp_path, "--path-prefix", "src/main/java/", "--suffix", ".java",
            "--checkout-commit", "852d9c23b94127feafc1649d9c7f13d4df338845"),
            token="real-test-token")

    main = json.loads((tmp_path / "sonar-issues.json").read_text(encoding="utf-8"))
    evidence = json.loads((tmp_path / "sonar-issues.raw.json").read_text(encoding="utf-8"))
    assert main["issues"] == [SAMPLE[0], SAMPLE[2], SAMPLE[3]]
    assert [item["response"]["issues"] for item in evidence["pages"]] == [
        SAMPLE[:2], SAMPLE[2:4], SAMPLE[4:]]
    assert len({item["sha256_response_bytes"] for item in evidence["pages"]}) == 3
    assert result["api_total"] == result["fetched_count"] == 5
    assert result["exported_count"] == 3
    assert result["filtered_count"] == 2
    assert result["structurally_preview_eligible_count"] == 2
    assert result["filtered_by_reason"] == {"path_prefix": 2}
    assert len(requests) == 4  # auth/validate and all three issue pages
    assert all(request["authenticated"] for request in requests)
    assert [req["params"]["p"] for req in requests[1:]] == [["1"], ["2"], ["3"]]
    assert [row["sonar_key"] for row in parse_sonar_issue_payload(main)] == ["SQ-1", "SQ-3", "SQ-4"]
    assert "real-test-token" not in (tmp_path / "sonar-issues.json").read_text(encoding="utf-8")
    assert "real-test-token" not in (tmp_path / "sonar-issues.raw.json").read_text(encoding="utf-8")


def test_missing_token_rejected_before_network_and_without_files(tmp_path):
    with sonar_stub(SAMPLE) as (url, requests):
        with pytest.raises(exporter.ExportError, match="SONARQUBE_AUTH_TOKEN or SONAR_TOKEN is required"):
            exporter.export(options(url, tmp_path), token="")
    assert requests == []
    assert list(tmp_path.iterdir()) == []


def test_invalid_token_rejected_with_http_401(tmp_path):
    with sonar_stub(SAMPLE) as (url, requests):
        with pytest.raises(exporter.ExportError, match="HTTP 401"):
            exporter.export(options(url, tmp_path), token="invalid-token")
    assert len(requests) == 1
    assert requests[0]["authenticated"] is False
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("kwargs, expected", [
    ({"reject_auth": True}, "did not confirm authenticated"),
    ({"deny_issues": True}, "HTTP 403"),
    ({"broken_total": 8}, "stopped returning issues"),
    ({"repeat_page": True}, "duplicate issues"),
    ({"redirect": True}, "redirected an authenticated API request"),
])
def test_rejects_untrusted_or_incomplete_api_data_without_writing(tmp_path, kwargs, expected):
    with sonar_stub(SAMPLE, **kwargs) as (url, requests):
        with pytest.raises(exporter.ExportError, match=expected):
            exporter.export(options(url, tmp_path), token="real-test-token")
    assert requests
    assert list(tmp_path.iterdir()) == []


def test_rejects_unsafe_urls_and_invalid_filters_without_network(tmp_path):
    with pytest.raises(exporter.ExportError, match="requires --allow-http"):
        exporter.validate_base_url("http://sonarqube-server:9000")
    with pytest.raises(exporter.ExportError, match="must not contain credentials"):
        exporter.validate_base_url("http://user:secret@localhost:9000")
    with sonar_stub(SAMPLE) as (url, requests):
        with pytest.raises(exporter.ExportError, match="repository-relative"):
            exporter.export(options(url, tmp_path, "--path-prefix", "../src"), token="real-test-token")
        with pytest.raises(exporter.ExportError, match="unsupported"):
            exporter.export(options(url, tmp_path, "--severity", "fabricated"), token="real-test-token")
    assert requests == []


def test_authentic_empty_scan_exports_zero_and_preserves_empty_page(tmp_path):
    with sonar_stub([]) as (url, _):
        result = exporter.export(options(url, tmp_path), token="real-test-token")
    assert result["api_total"] == result["exported_count"] == 0
    assert json.loads((tmp_path / "sonar-issues.json").read_text(encoding="utf-8"))["issues"] == []
    assert len(json.loads((tmp_path / "sonar-issues.raw.json").read_text(encoding="utf-8"))["pages"]) == 1


def test_severity_filter_is_only_a_selection_and_does_not_change_source(tmp_path):
    with sonar_stub(SAMPLE) as (url, _):
        result = exporter.export(
            options(url, tmp_path, "--severity", "CRITICAL"), token="real-test-token")
    main = json.loads((tmp_path / "sonar-issues.json").read_text(encoding="utf-8"))
    raw = json.loads((tmp_path / "sonar-issues.raw.json").read_text(encoding="utf-8"))
    assert result["filtered_by_reason"] == {"severity": 4}
    assert main["issues"] == [SAMPLE[0]]
    assert sum(len(page["response"]["issues"]) for page in raw["pages"]) == 5
