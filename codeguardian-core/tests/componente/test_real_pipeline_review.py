"""Trust-preserving rule selection and temporary patch verification."""

import importlib.util
import json
from pathlib import Path
import sys
from types import SimpleNamespace

import pytest


ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "scripts"))
from select_real_sonar_review import select  # noqa: E402


def imported_verifier():
    source = ROOT / "docs/realworld-demo/local-e2e/verify_patch.py"
    spec = importlib.util.spec_from_file_location("cg_real_maven_test", source)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_selected_sonar_issue_is_the_original_api_object(tmp_path):
    issue = {
        "key": "SONAR-API-SAMPLE",
        "rule": "java:S9354",
        "component": "source-project:src/main/java/Test.java",
        "severity": "MAJOR",
        "message": "Comparator subtraction can overflow.",
        "textRange": {"startLine": 845},
    }
    source = tmp_path / "original-api.json"
    source.write_text(json.dumps({
        "issues": [issue],
        "export_metadata": {"kind": "live_sonarqube_api_export",
                            "api_endpoint": "/api/issues/search", "api_total": 1},
    }), encoding="utf-8")
    output = tmp_path / "review.json"
    result = select(source, output, ("java:S9354",), 1)
    assert result["issues"][0] == issue
    assert json.loads(output.read_text(encoding="utf-8"))["issues"][0] == issue


def test_selector_refuses_illustrative_data(tmp_path):
    source = tmp_path / "scenario.json"
    source.write_text(json.dumps({
        "issues": [{"key": "MANUAL-SCENARIO"}],
        "export_metadata": {"kind": "controlled_showcase_scenario"},
    }), encoding="utf-8")
    with pytest.raises(ValueError, match="not an authenticated real"):
        select(source, tmp_path / "out.json", ("java:S9354",), 1)


@pytest.mark.parametrize("maven_exit", [0, 1])
def test_production_apply_maven_check_and_undo_restores_original(monkeypatch, tmp_path, maven_exit):
    verifier = imported_verifier()
    repo = tmp_path / "apache"
    repo.mkdir()
    path = repo / "Example.java"
    original = 'class Example { int calculate() { return 1 + 2; } }\n'
    path.write_text(original, encoding="utf-8")
    result_file = tmp_path / "codeguardian-results.json"
    result_file.write_text(json.dumps({
        "tool": "CodeGuardian",
        "project_key": "fixture-only",
        "suggestions": [{
            "id": "temporary-proof-only",
            "source": "sonarqube",
            "sonar_key": "AUTHENTIC-ISSUE-REQUIRED-IN-REAL-PIPELINE",
            "file": "Example.java",
            "line": 1,
            "original_start_line": 1,
            "original_end_line": 1,
            "original_code": original.strip(),
            "proposed_code": "class Example { int calculate() { return 3; } }",
            "required_imports": [],
        }],
    }), encoding="utf-8")
    monkeypatch.setattr(verifier.subprocess, "run", lambda *args, **kwargs: SimpleNamespace(
        returncode=maven_exit,
        stdout="BUILD SUCCESS" if maven_exit == 0 else "BUILD FAILURE",
    ))
    evidence = verifier.run(repo, result_file, tmp_path / "verify.json", tmp_path / "maven.log")
    assert evidence["source_restored_byte_for_byte"]
    assert evidence["status"] == ("COMPILED" if maven_exit == 0 else "PARTIAL_FAILURE")
    assert evidence["single_suggestion_status"] == (
        "COMPILED" if maven_exit == 0 else "COMPILE_FAILED"
    )
    assert evidence["summary"]["attempted_count"] == 1
    assert evidence["summary"]["compiled_count"] == int(maven_exit == 0)
    assert len(evidence["verifications"]) == 1
    assert "return 3" in evidence["unified_diff"]
    assert path.read_text(encoding="utf-8") == original
    assert (tmp_path / "verify.json").is_file()


def prepared_suggestions(tmp_path, count=3):
    repo = tmp_path / "apache"
    repo.mkdir()
    path = repo / "Example.java"
    lines = [
        "class Example {\r\n",
        "    int first() { return 1 + 2; }\r\n",
        "    int second() { return 2 + 3; }\r\n",
        "    int third() { return 3 + 4; }\r\n",
        "}\r\n",
    ]
    original = "".join(lines).encode("utf-8")
    path.write_bytes(original)
    suggestions = []
    for index in range(count):
        line_number = index + 2
        old = lines[line_number - 1].rstrip("\r\n")
        new = old.replace(" + ", " * ")
        suggestions.append({
            "id": f"sonar-proposal-{index}",
            "source": "sonarqube",
            "sonar_key": f"real-issue-{index}",
            "file": "Example.java",
            "line": line_number,
            "original_start_line": line_number,
            "original_end_line": line_number,
            "original_code": old,
            "proposed_code": new,
            "required_imports": [],
        })
    results_file = tmp_path / "codeguardian-results.json"
    results_file.write_text(json.dumps({
        "project_key": "fixture-only",
        "suggestions": suggestions,
    }), encoding="utf-8")
    return repo, path, original, results_file, suggestions


def test_all_suggestions_verified_independently_with_failure_isolation(monkeypatch, tmp_path):
    verifier = imported_verifier()
    repo, path, original, results_file, suggestions = prepared_suggestions(tmp_path)
    seen = []
    codes = [0, 1, 0]

    def compile_once(*args, **kwargs):
        index = len(seen)
        patched = path.read_bytes()
        assert patched != original
        assert patched.count(b" * ") == 1
        assert f"int {['first', 'second', 'third'][index]}()".encode() in patched
        assert kwargs["cwd"] == repo
        assert args[0][-1] == "test-compile"
        seen.append(kwargs)
        return SimpleNamespace(returncode=codes[index], stdout=f"Build {index}")

    monkeypatch.setattr(verifier.subprocess, "run", compile_once)
    output = tmp_path / "verify.json"
    evidence = verifier.run(repo, results_file, output, tmp_path / "maven.log")

    assert len(seen) == len(suggestions)
    assert evidence["status"] == "PARTIAL_FAILURE"
    assert evidence["summary"] == {
        "accepted_count": 3, "attempted_count": 3, "compiled_count": 2,
        "verified_count": 2, "unit_test_passed_count": 0,
        "unit_test_failed_count": 0, "unit_test_executed_count": 0,
        "failed_count": 1, "not_attempted_count": 0,
        "status_counts": {"COMPILED": 2, "COMPILE_FAILED": 1},
        "maven_invocation_count": 3, "restored_count": 3,
    }
    assert [item["status"] for item in evidence["verifications"]] == [
        "COMPILED", "COMPILE_FAILED", "COMPILED",
    ]
    assert [item["maven_log"] for item in evidence["verifications"]] == [
        "maven.log", "maven-002.log", "maven-003.log",
    ]
    for index, entry in enumerate(evidence["verifications"]):
        assert entry["suggestion_id"] == suggestions[index]["id"]
        assert entry["sha256_before"] == entry["sha256_after_undo"]
        assert entry["sha256_patched"] != entry["sha256_before"]
        assert entry["source_restored_byte_for_byte"] is True
        assert entry["undo_result"]["applied"] == 1
        assert "@@" in entry["unified_diff"]
        assert (tmp_path / entry["maven_log"]).read_text() == f"Build {index}"
    assert path.read_bytes() == original
    assert json.loads(output.read_text())["summary"] == evidence["summary"]


def test_invalid_and_unapplicable_suggestions_do_not_block_later_compilation(monkeypatch, tmp_path):
    verifier = imported_verifier()
    repo, path, original, results_file, suggestions = prepared_suggestions(tmp_path, 1)
    bad_path = {**suggestions[0], "id": "outside", "file": "../outside.java"}
    mismatched = {**suggestions[0], "id": "stale",
                  "original_code": "int notPresent() { return 42; }"}
    results_file.write_text(json.dumps({"suggestions": [
        bad_path, mismatched, suggestions[0],
    ]}), encoding="utf-8")
    compiled = []

    def compile_once(*args, **kwargs):
        compiled.append(path.read_bytes())
        return SimpleNamespace(returncode=0, stdout="BUILD SUCCESS")

    monkeypatch.setattr(verifier.subprocess, "run", compile_once)
    evidence = verifier.run(repo, results_file, tmp_path / "verify.json", tmp_path / "maven.log")
    assert [item["status"] for item in evidence["verifications"]] == [
        "INVALID_SUGGESTION", "APPLY_FAILED", "COMPILED",
    ]
    assert evidence["status"] == "PARTIAL_FAILURE"
    assert evidence["summary"]["maven_invocation_count"] == 1
    assert evidence["summary"]["compiled_count"] == 1
    assert len(compiled) == 1
    assert path.read_bytes() == original


def test_max_suggestions_limits_attempts_and_marks_remaining(monkeypatch, tmp_path):
    verifier = imported_verifier()
    repo, path, original, results_file, _ = prepared_suggestions(tmp_path)
    compiled = []
    monkeypatch.setattr(verifier.subprocess, "run", lambda *a, **k: (
        compiled.append(path.read_bytes()) or
        SimpleNamespace(returncode=0, stdout="BUILD SUCCESS")
    ))
    evidence = verifier.run(repo, results_file, tmp_path / "verify.json",
                            tmp_path / "maven.log", max_suggestions=2)
    assert evidence["summary"]["attempted_count"] == 2
    assert evidence["summary"]["not_attempted_count"] == 1
    assert len(compiled) == 2
    assert evidence["all_suggestions_verified"] is False
    assert path.read_bytes() == original
    with pytest.raises(ValueError, match="max_suggestions"):
        verifier.run(repo, results_file, tmp_path / "verify.json",
                     tmp_path / "maven.log", max_suggestions=-2)


@pytest.mark.parametrize("failure", ["timeout", "missing_maven"])
def test_compiler_exceptions_record_failure_and_undo(monkeypatch, tmp_path, failure):
    verifier = imported_verifier()
    repo, path, original, results_file, _ = prepared_suggestions(tmp_path, 1)

    def failing_compile(*args, **kwargs):
        if failure == "timeout":
            raise verifier.subprocess.TimeoutExpired(args[0], 420, output=b"timeout log")
        raise FileNotFoundError("mvn")

    monkeypatch.setattr(verifier.subprocess, "run", failing_compile)
    evidence = verifier.run(repo, results_file, tmp_path / "verify.json", tmp_path / "maven.log")
    assert evidence["status"] == "PARTIAL_FAILURE"
    assert evidence["single_suggestion_status"] == "COMPILE_FAILED"
    assert evidence["summary"]["attempted_count"] == 1
    assert evidence["verifications"][0]["maven_error"]
    assert evidence["verifications"][0]["source_restored_byte_for_byte"] is True
    assert (tmp_path / "maven.log").read_text()
    assert path.read_bytes() == original


def test_undo_failure_aborts_before_another_suggestion(monkeypatch, tmp_path):
    verifier = imported_verifier()
    repo, path, original, results_file, _ = prepared_suggestions(tmp_path)
    original_cli = verifier._cli_operations()
    monkeypatch.setattr(verifier, "_cli_operations", lambda: (
        original_cli[0],
        lambda *a, **k: {"applied": 0, "results": [{"message": "blocked"}]},
    ))
    compile_count = []
    monkeypatch.setattr(verifier.subprocess, "run", lambda *a, **k: (
        compile_count.append(1) or SimpleNamespace(returncode=0, stdout="ok")
    ))
    evidence = verifier.run(repo, results_file, tmp_path / "verify.json", tmp_path / "maven.log")
    assert evidence["status"] == "PARTIAL_FAILURE"
    assert evidence["aborted_due_to_restoration_failure"] is True
    assert evidence["upstream_modified_permanently"] is True
    assert evidence["summary"]["attempted_count"] == 1
    assert evidence["summary"]["not_attempted_count"] == 2
    assert evidence["verifications"][0]["status"] == "RESTORE_FAILED"
    assert path.read_bytes() != original
    assert len(compile_count) == 1
    # The test fixture itself must be cleaned through the production undo API.
    assert original_cli[1]([json.loads(results_file.read_text())["suggestions"][0]],
                           repo)["applied"] == 1
    assert path.read_bytes() == original


def test_apply_exception_after_transaction_is_undone_and_next_attempt_runs(monkeypatch, tmp_path):
    verifier = imported_verifier()
    repo, path, original, results_file, _ = prepared_suggestions(tmp_path, 2)
    production_apply, production_undo = verifier._cli_operations()
    calls = []

    def unexpected_apply(suggestions, repo_root, context):
        outcome = production_apply(suggestions, repo_root, context)
        if not calls:
            calls.append("interrupted")
            raise RuntimeError("unexpected verifier interruption after applying")
        return outcome

    monkeypatch.setattr(verifier, "_cli_operations",
                        lambda: (unexpected_apply, production_undo))
    monkeypatch.setattr(verifier.subprocess, "run",
                        lambda *args, **kwargs: SimpleNamespace(
                            returncode=0, stdout="BUILD SUCCESS"))
    evidence = verifier.run(repo, results_file, tmp_path / "verify.json", tmp_path / "maven.log")

    assert evidence["status"] == "PARTIAL_FAILURE"
    assert [item["status"] for item in evidence["verifications"]] == [
        "VERIFICATION_ERROR", "COMPILED",
    ]
    assert evidence["verifications"][0]["undo_result"]["applied"] == 1
    assert evidence["summary"]["maven_invocation_count"] == 1
    assert evidence["source_restored_byte_for_byte"] is True
    assert path.read_bytes() == original


def test_no_validated_suggestions_is_durable_without_maven(tmp_path):
    verifier = imported_verifier()
    repo = tmp_path / "apache"
    repo.mkdir()
    results_file = tmp_path / "results.json"
    results_file.write_text('{"suggestions": []}', encoding="utf-8")
    output = tmp_path / "verify.json"
    evidence = verifier.run(repo, results_file, output, tmp_path / "maven.log")
    assert evidence["status"] == "NO_VALIDATED_PROPOSAL"
    assert evidence["summary"]["accepted_count"] == 0
    assert evidence["summary"]["maven_invocation_count"] == 0
    assert json.loads(output.read_text(encoding="utf-8")) == evidence


@pytest.mark.parametrize(("exit_code", "test_output", "expected"), [
    (0, "Tests run: 3, Failures: 0, Errors: 0", "COMPILED"),
    (1, "Tests run: 3, Failures: 1, Errors: 0", "TEST_FAILED"),
    (0, "BUILD SUCCESS but no test executions", "TEST_FAILED"),
])
def test_focused_tests_gate_compile_only_success_and_undo(
    monkeypatch, tmp_path, exit_code, test_output, expected
):
    verifier = imported_verifier()
    repo, original_path, original, results_file, suggestions = prepared_suggestions(tmp_path, 1)
    # Move the synthetic unit fixture to the production Java Maven layout.
    source = repo / "src/main/java/example/Example.java"
    source.parent.mkdir(parents=True)
    source.write_bytes(original)
    original_path.unlink()
    matching_test = repo / "src/test/java/example/ExampleTest.java"
    matching_test.parent.mkdir(parents=True)
    matching_test.write_text("class ExampleTest {}\n", encoding="utf-8")
    suggestion = {**suggestions[0], "file": "src/main/java/example/Example.java"}
    results_file.write_text(json.dumps({"suggestions": [suggestion]}), encoding="utf-8")
    commands = []

    def mvn(*args, **kwargs):
        command = args[0]
        commands.append(command)
        assert source.read_bytes() != original
        if command[-1] == "test-compile":
            return SimpleNamespace(returncode=0, stdout="BUILD SUCCESS")
        assert "-Dtest=ExampleTest" in command and command[-1] == "test"
        return SimpleNamespace(returncode=exit_code, stdout=test_output)

    monkeypatch.setattr(verifier.subprocess, "run", mvn)
    report = verifier.run(repo, results_file, tmp_path / "check.json",
                          tmp_path / "maven.log", run_tests=True)
    item = report["verifications"][0]
    assert len(commands) == 2
    assert item["status"] == expected
    assert item["maven_build_success"] is True
    assert item["tests_executed"] == ("Tests run:" in test_output)
    assert item["tests_passed"] == (expected == "COMPILED")
    assert report["summary"]["compiled_count"] == 1
    assert report["summary"]["verified_count"] == (expected == "COMPILED")
    assert report["summary"]["unit_test_failed_count"] == (expected == "TEST_FAILED")
    assert report["source_restored_byte_for_byte"] is True
    assert report["status"] == ("COMPILED" if expected == "COMPILED" else "PARTIAL_FAILURE")
    assert (tmp_path / item["test_log"]).read_text() == test_output
    assert source.read_bytes() == original
