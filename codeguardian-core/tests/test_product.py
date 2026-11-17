"""Only the high-value release checks: security, CI provenance and API contract."""

from __future__ import annotations

import argparse
import json
import subprocess
from pathlib import Path

import httpx
import pytest

from codeguardian import cli, model, service


def test_rejects_unapproved_or_insecure_endpoints():
    for url in ("http://evil.example", "https://evil.example", "https://u:p@sonar.example", "https://sonar.example/?token=x"):
        with pytest.raises(service.GuardianError):
            service.secure_endpoint(url, allow_hosts="sonar.example")
    assert service.secure_endpoint("https://sonar.example", allow_hosts="sonar.example") == "https://sonar.example"
    assert service.secure_endpoint("http://127.0.0.1:11435", loopback=True).endswith(":11435")
    with pytest.raises(service.GuardianError):
        service.secure_endpoint("http://host.docker.internal:11434", loopback=True)


def test_sonar_source_provenance_and_severity_order():
    sample = {"issues": [
        {"key": "MAJOR-1", "rule": "java:S1", "severity": "MAJOR", "message": "Example", "line": 2, "component": "app:src/A.java"},
        {"key": "BLOCKER-1", "rule": "java:S2", "severity": "BLOCKER", "message": "Example", "line": 3, "component": "app:src/B.java"},
        {"key": "NO-LINE", "rule": "java:S3", "severity": "MINOR", "component": "app:src/C.java"},
    ]}
    entries = service.read_sonar_json(sample, "app")
    assert [x["sonar_key"] for x in entries] == ["BLOCKER-1", "MAJOR-1"]
    with pytest.raises(service.GuardianError, match="outside"):
        service.read_sonar_json({"issues": [{"key": "X", "rule": "S1", "component": "other:x.java", "line": 1}]}, "app")


def test_duplicate_sonar_keys_are_rejected():
    finding = {"key": "KEY", "rule": "java:S1", "component": "app:src/Demo.java", "line": 1}
    with pytest.raises(service.GuardianError, match="Duplicate SonarQube"):
        service.read_sonar_json({"issues": [finding, dict(finding)]}, "app")


def test_live_sonar_reader_checks_tls_auth_and_api_result(monkeypatch):
    observed = []

    def mock(request):
        observed.append(request)
        assert request.url.scheme == "https"
        assert request.url.path == "/api/issues/search"
        assert request.headers["Authorization"].startswith("Basic ")
        return httpx.Response(200, json={"paging": {"total": 1}, "issues": [{
            "key": "SONAR-1", "rule": "java:S9354", "severity": "MAJOR",
            "message": "Comparator overflow", "line": 1, "component": "app:src/Demo.java",
        }]})

    session = httpx.Client(transport=httpx.MockTransport(mock))
    monkeypatch.setattr(service.httpx, "Client", lambda **kwargs: session)
    issues = service.fetch_sonar("app", "https://sonar.example", "test-token", "sonar.example")
    assert [item["sonar_key"] for item in issues] == ["SONAR-1"]
    assert len(observed) == 1


@pytest.fixture
def repo(tmp_path):
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    subprocess.run(["git", "-C", str(tmp_path), "config", "user.email", "test@example.test"], check=True)
    subprocess.run(["git", "-C", str(tmp_path), "config", "user.name", "Tests"], check=True)
    root = tmp_path / "src"
    root.mkdir()
    (root / "Demo.java").write_text("class Demo {\n    int safe(int x) { return x + 1; }\n}\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(tmp_path), "add", "src"], check=True)
    subprocess.run(["git", "-C", str(tmp_path), "commit", "-q", "-m", "fixture"], check=True)
    return tmp_path


def test_patch_is_a_pure_single_line_change(repo):
    before = service.safe_source(repo, "src/Demo.java", 2)
    proposed = "    int safe(int x) { return x + 2; }"
    data = service.validate_change(before, proposed)
    assert data["static_validation"] == "passed"
    assert data["tests"] == "not_run" and data["approved"] is False
    assert (repo / "src/Demo.java").read_bytes() == before["raw"]
    for malicious in ("x\nimport java.io.*;", "    int safe(int x) { return x + 1; }", "int x = 2;"):
        with pytest.raises(service.GuardianError):
            service.validate_change(before, malicious)


def test_block_symlinks_path_traversal_and_modified_sources(repo):
    for path in ("../secrets.java", "/etc/passwd", "src/../../outside.py", "src\\Demo.java"):
        with pytest.raises(service.GuardianError):
            service.safe_source(repo, path, 1)
    (repo / "src/Demo.java").write_text("modified", encoding="utf-8")
    with pytest.raises(service.GuardianError, match="tracked modifications"):
        cli._clean_checkout(repo)


def test_atomic_export_survives_second_write_and_preserves_no_apply(tmp_path):
    target = tmp_path / "review.json"
    service.atomic_json(target, {"deployment_authorized": False})
    service.atomic_json(target, {"deployment_authorized": False, "reviewed": 1})
    assert json.loads(target.read_text())["reviewed"] == 1
    assert not list(tmp_path.glob(".codeguardian-*"))


def test_model_validates_schema_and_external_transfer_before_request():
    with pytest.raises(service.GuardianError, match="schema"):
        model._decode('{"proposed_code": "x", "rationale":"y", "inject":true}')
    with pytest.raises(service.GuardianError, match="external"):
        model.generate(provider="openai", model="gpt-4o-mini", issue={}, source={}, allow_external=False)


def test_ollama_adapter_strict_schema_and_provenance_without_network(monkeypatch):
    def respond(request):
        assert request.url.path == "/api/chat"
        assert request.url.host == "127.0.0.1"
        payload = json.loads(request.content)
        assert payload["stream"] is False
        assert payload["format"]["additionalProperties"] is False
        return httpx.Response(200, json={
            "done": True, "done_reason": "stop",
            "message": {"content": json.dumps({
                "proposed_code": "    int safe(int x) { return x + 2; }",
                "rationale": "Synthetic example",
            })},
            "prompt_eval_count": 24, "eval_count": 18,
        })

    session = httpx.Client(transport=httpx.MockTransport(respond))
    monkeypatch.setattr(model.httpx, "Client", lambda **kwargs: session)
    generated = model.generate(
        provider="ollama", model="qwen2.5-coder:3b",
        issue={"sonar_key": "S1", "rule": "java:S1", "message": "Synthetic", "severity": "MAJOR"},
        source={"file": "src/Demo.java", "line": 2,
                "original": "    int safe(int x) { return x + 1; }",
                "context": "    2:     int safe(int x) { return x + 1; }"},
    )
    assert generated["model"] == "qwen2.5-coder:3b"
    assert generated["input_tokens"] == 24 and generated["output_tokens"] == 18


def test_openai_requires_consent_and_never_logs_credentials(monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "nonproduction-fixture-key")

    def respond(request):
        assert request.url.host == "api.openai.com"
        assert request.headers["Authorization"] == "Bearer nonproduction-fixture-key"
        sent = json.loads(request.content)
        assert sent["response_format"]["json_schema"]["strict"] is True
        return httpx.Response(200, json={
            "choices": [{"finish_reason": "stop", "message": {"content": json.dumps({
                "proposed_code": "    int safe(int x) { return x + 2; }",
                "rationale": "Synthetic test",
            })}}],
            "usage": {"prompt_tokens": 8, "completion_tokens": 4},
        })

    session = httpx.Client(transport=httpx.MockTransport(respond))
    monkeypatch.setattr(model.httpx, "Client", lambda **kwargs: session)
    result = model.generate(
        provider="openai", model="gpt-4o-mini", allow_external=True,
        issue={"sonar_key": "S1", "rule": "java:S1", "message": "Synthetic", "severity": "MAJOR"},
        source={"file": "src/Demo.java", "line": 2,
                "original": "    int safe(int x) { return x + 1; }", "context": "Original line"},
    )
    assert result["provider"] == "openai"
    assert result["input_tokens"] == 8 and result["output_tokens"] == 4


def test_full_offline_cli_end_to_end_is_read_only(repo, monkeypatch, tmp_path):
    project = "apache-example"
    snapshot = tmp_path / "snapshot.json"
    snapshot.write_text(json.dumps({"issues": [{
        "key": "REALISTIC-SYNTHETIC-1", "rule": "java:S123", "severity": "MAJOR",
        "message": "Replace +1 with +2 (synthetic fixture)", "line": 2,
        "component": project + ":src/Demo.java",
    }]}), encoding="utf-8")
    output = tmp_path / "out.json"
    calls = []

    def fake_model(**kwargs):
        calls.append(kwargs)
        return {"proposed_code": "    int safe(int x) { return x + 2; }", "rationale": "Synthetic correction",
                "provider": "ollama", "model": "test-model", "inference_seconds": 0,
                "input_tokens": 0, "output_tokens": 0}

    monkeypatch.setattr(cli, "generate", fake_model)
    args = cli.build_parser().parse_args([
        "--repository", str(repo), "--project", project, "--output", str(output),
        "--issues-file", str(snapshot), "--model", "test-model", "--max-issues", "1",
    ])
    report = cli.run(args)
    assert len(calls) == 1 and len(report["suggestions"]) == 1
    assert report["source"] == "offline_archived_sonar_snapshot"
    assert report["deployment_authorized"] is False and report["changes_applied"] is False
    assert report["tests_executed"] is False
    assert service.git_commit(repo) == report["commit"]
    assert (repo / "src/Demo.java").read_text().count("x + 1") == 1
    assert json.loads(output.read_text())["suggestions"][0]["static_validation"] == "passed"


def test_replay_explicitly_rejects_unmatched_issue_id(repo, tmp_path):
    archive = tmp_path / "archive.json"
    archive.write_text('{"issues": []}', encoding="utf-8")
    args = cli.build_parser().parse_args([
        "--repository", str(repo), "--project", "example", "--issues-file", str(archive),
        "--issue-key", "OTHER", "--output", str(tmp_path / "result.json"),
    ])
    with pytest.raises(service.GuardianError, match="absent"):
        cli.run(args)


@pytest.fixture
def function_repo(tmp_path):
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    subprocess.run(["git", "-C", str(tmp_path), "config", "user.email", "test@example.test"], check=True)
    subprocess.run(["git", "-C", str(tmp_path), "config", "user.name", "Tests"], check=True)
    root = tmp_path / "src"
    root.mkdir()
    (root / "Calculator.java").write_text(
        "class Calculator {\n"
        "    int calculate(int value) {\n"
        "        String braces = \"{not a block}\";\n"
        "        if (value > 0) {\n"
        "            return value + 1;\n"
        "        }\n"
        "        return value - 1;\n"
        "    }\n"
        "    int other() { return 42; }\n"
        "}\n", encoding="utf-8",
    )
    (root / "calculate.py").write_text(
        "def calculate(value):\n"
        "    result = value + 1\n"
        "    if result > 0:\n"
        "        return result\n"
        "    return 0\n"
        "\n"
        "def unrelated():\n"
        "    return 42\n", encoding="utf-8",
    )
    subprocess.run(["git", "-C", str(tmp_path), "add", "src"], check=True)
    subprocess.run(["git", "-C", str(tmp_path), "commit", "-q", "-m", "functions"], check=True)
    return tmp_path


def test_java_multiline_function_is_bounded_and_read_only(function_repo):
    source = service.safe_source(function_repo, "src/Calculator.java", 5)
    assert source["scope_kind"] == "function"
    assert (source["start_line"], source["end_line"]) == (2, 8)
    assert "other()" not in source["original"]
    assert source["signature_prefix"].endswith("int calculate(int value) {")
    proposed = source["original"].replace("return value + 1;", "return value + 2;")
    data = service.validate_change(source, proposed)
    assert data["static_validation"] == "passed"
    assert "return value + 2;" in data["diff"]
    assert "other()" not in data["diff"]
    assert data["approved"] is False and data["compilation"] == "not_run"
    assert (function_repo / "src/Calculator.java").read_bytes() == source["raw"]
    with pytest.raises(service.GuardianError, match="boundary or signature"):
        service.validate_change(source, proposed.replace("int calculate", "long calculate"))
    with pytest.raises(service.GuardianError, match="boundary or signature"):
        service.validate_change(source, proposed + "\n    int injected() { return 1; }")
    with pytest.raises(service.GuardianError, match="unsafe imports"):
        service.validate_change(source, proposed.replace("return value - 1;", "import java.io.*;\n        return value - 1;"))


def test_python_multiline_function_preserves_signature_and_ast(function_repo):
    source = service.safe_source(function_repo, "src/calculate.py", 3)
    assert source["scope_kind"] == "function"
    assert (source["start_line"], source["end_line"]) == (1, 5)
    replacement = source["original"].replace(
        "    result = value + 1", "    result = value + 2\n    result *= 2"
    )
    data = service.validate_change(source, replacement)
    assert "result *= 2" in data["diff"]
    assert data["static_validation"] == "passed"
    assert (function_repo / "src/calculate.py").read_bytes() == source["raw"]
    with pytest.raises(service.GuardianError, match="declaration"):
        service.validate_change(source, replacement.replace("calculate(value)", "calculate(value, extra)"))
    with pytest.raises(service.GuardianError, match="declaration"):
        service.validate_change(source, replacement + "\n\ndef malicious():\n    pass")
    with pytest.raises(service.GuardianError, match="AST"):
        service.validate_change(source, replacement.replace("return result", "return ("))


def test_explicit_line_scope_and_function_scope_fail_closed(function_repo):
    line = service.safe_source(function_repo, "src/Calculator.java", 5, scope="line")
    assert line["scope_kind"] == "line"
    with pytest.raises(service.GuardianError, match="out of scope"):
        service.validate_change(line, "            return 2;\n            return 3;")
    with pytest.raises(service.GuardianError, match="safely bounded function"):
        service.safe_source(function_repo, "src/Calculator.java", 1, scope="function")
    with pytest.raises(service.GuardianError, match="Unsupported review scope"):
        service.safe_source(function_repo, "src/Calculator.java", 1, scope="file")


def test_multiline_cli_report_records_exact_range_without_application(function_repo, tmp_path, monkeypatch):
    snapshot = tmp_path / "issues.json"
    snapshot.write_text(json.dumps({"issues": [{
        "key": "MULTI-1", "rule": "java:S123", "severity": "MAJOR",
        "message": "Fix calculation", "line": 5,
        "component": "sample:src/Calculator.java",
    }]}), encoding="utf-8")
    output = tmp_path / "review.json"
    observed = []

    def fake_model(**kwargs):
        observed.append(kwargs["source"])
        return {
            "proposed_code": kwargs["source"]["original"].replace("return value + 1;", "return value + 2;"),
            "rationale": "Fix a synthetic numeric problem",
            "provider": "ollama", "model": "test-model",
            "inference_seconds": 0, "input_tokens": 0, "output_tokens": 0,
        }

    monkeypatch.setattr(cli, "generate", fake_model)
    args = cli.build_parser().parse_args([
        "--repository", str(function_repo), "--project", "sample",
        "--issues-file", str(snapshot), "--output", str(output),
    ])
    original = (function_repo / "src/Calculator.java").read_bytes()
    report = cli.run(args)
    suggestion = report["suggestions"][0]
    assert observed[0]["scope_kind"] == "function"
    assert (suggestion["start_line"], suggestion["end_line"]) == (2, 8)
    assert suggestion["line"] == 5
    assert suggestion["scope_kind"] == "function"
    assert suggestion["patched_sha256"] != suggestion["source_sha256"]
    assert report["changes_applied"] is False and report["tests_executed"] is False
    assert (function_repo / "src/Calculator.java").read_bytes() == original


def test_java_multiline_crlf_and_unbalanced_closing_brace_fail_closed(function_repo):
    path = function_repo / "src/Calculator.java"
    path.write_bytes(path.read_bytes().replace(b"\r\n", b"\n").replace(b"\n", b"\r\n"))
    source = service.safe_source(function_repo, "src/Calculator.java", 5)
    proposed = source["original"].replace("return value + 1;", "return value + 2;")
    validated = service.validate_change(source, proposed)
    assert validated["static_validation"] == "passed"
    assert path.read_bytes() == source["raw"]
    with pytest.raises(service.GuardianError, match="boundary or signature"):
        service.validate_change(source, proposed + "\n}")


def test_oversized_function_explicitly_rejects_and_auto_falls_back(function_repo):
    path = function_repo / "src/calculate.py"
    path.write_text("def oversized(value):\n" + "    value += 1\n" * 181 +
                    "    return value\n", encoding="utf-8")
    selected = service.safe_source(function_repo, "src/calculate.py", 20)
    assert selected["scope_kind"] == "line"
    with pytest.raises(service.GuardianError, match="budget"):
        service.safe_source(function_repo, "src/calculate.py", 20, scope="function")


def test_ollama_multiline_contract_uses_bounded_function_not_whole_file(function_repo, monkeypatch):
    source = service.safe_source(function_repo, "src/Calculator.java", 5, scope="function")

    def respond(request):
        payload = json.loads(request.content)
        prompt = json.loads(payload["messages"][1]["content"])
        assert prompt["scope"] == "function"
        assert (prompt["start_line"], prompt["end_line"]) == (2, 8)
        assert "return value + 1;" in prompt["original_code"]
        assert "other()" not in prompt["original_code"]
        assert payload["options"]["num_predict"] > 512
        proposed = prompt["original_code"].replace("return value + 1;", "return value + 2;")
        return httpx.Response(200, json={
            "done": True, "done_reason": "stop",
            "message": {"content": json.dumps({
                "proposed_code": proposed, "rationale": "Synthetic full-method correction"
            })},
            "prompt_eval_count": 180, "eval_count": 70,
        })

    session = httpx.Client(transport=httpx.MockTransport(respond))
    monkeypatch.setattr(model.httpx, "Client", lambda **kwargs: session)
    generated = model.generate(
        provider="ollama", model="qwen2.5-coder:3b",
        issue={"sonar_key": "MULTI-1", "rule": "java:S123",
               "message": "Synthetic method issue", "severity": "MAJOR"},
        source=source,
    )
    assert generated["input_tokens"] == 180
    assert service.validate_change(source, generated["proposed_code"])["static_validation"] == "passed"
