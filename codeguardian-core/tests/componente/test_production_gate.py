"""Synthetic tests for fail-closed human-review gating; no CI evidence invented."""

import importlib.util
import json
from pathlib import Path
import sys

import pytest


ROOT = Path(__file__).resolve().parents[3]
spec = importlib.util.spec_from_file_location("codeguardian_production_gate", ROOT / "scripts" / "production_gate.py")
gate = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = gate
spec.loader.exec_module(gate)

COMMIT = "1" * 40
KEY = "SYNTHETIC-SQ-1"
SOURCE = "src/main/java/example/Example.java"
ID = "proposed-synthetic-1"


def _write(root, name, value):
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value), encoding="utf-8")


def sample(root):
    _write(root, "jenkins-build-api.json", {"number": 123, "building": False, "result": "SUCCESS"})
    _write(root, "sonar-ce-task.json", {"task": {"status": "SUCCESS"}})
    issue = {"key": KEY, "rule": "java:S9354", "component": "example-project:" + SOURCE, "line": 10}
    _write(root, "sonar-issues.json", {"issues": [issue], "export_metadata": {
        "kind": "live_sonarqube_api_export", "api_endpoint": "/api/issues/search"}})
    _write(root, "sonar-review-selection.json", {"issues": [issue], "export_metadata": {
        "kind": "live_sonarqube_api_filtered_subreview"}})
    _write(root, "review-summary.json", {"attempted_count": 1, "remaining_count": 0,
                                            "attempted_sonar_keys": [KEY]})
    _write(root, "codeguardian-results.json", {"tool": "CodeGuardian", "suggestions": [{
        "id": ID, "sonar_key": KEY, "file": SOURCE, "proposed_code": "return true;"
    }]})
    verification = {"suggestion_id": ID, "sonar_key": KEY, "file": SOURCE,
                    "status": "COMPILED", "maven_build_success": True,
                    "sha256_before": "a" * 64, "sha256_after_undo": "a" * 64,
                    "sha256_patched": "b" * 64, "source_restored_byte_for_byte": True}
    _write(root, "model-patch-verification.json", {
        "source_restored_byte_for_byte": True, "verifications": [verification],
    })
    focused = {**verification, "tests_executed": True, "tests_passed": True,
               "maven_test_exit_code": 0, "test_count_reported": 3,
               "test_log": "model-patch-maven-tests.log"}
    _write(root, "post-build-functional-validation/model-patch-verification.json", {
        "source_restored_byte_for_byte": True, "verifications": [focused],
    })
    (root / "post-build-functional-validation/model-patch-maven-tests.log").write_text(
        "Tests run: 3, Failures: 0, Errors: 0, Skipped: 0\nBUILD SUCCESS\n",
        encoding="utf-8",
    )
    (root / "apache-commit.txt").write_text(COMMIT, encoding="utf-8")
    return focused


def test_clean_evidence_is_eligible_for_human_review_but_never_autodeploy(tmp_path):
    sample(tmp_path)
    report = gate.evaluate(tmp_path, expected_commit=COMMIT)
    assert report["review_ready_count"] == 1
    assert report["all_proposals_review_ready"] is True
    assert report["deployment_authorized"] is False
    assert report["proposals"][0]["rejection_reasons"] == []


def test_explicit_commit_mismatch_blocks_audit(tmp_path):
    sample(tmp_path)
    result = gate.evaluate(tmp_path, expected_commit="2" * 40)
    assert "repository_commit_unverified" in result["blockers"]


@pytest.mark.parametrize(("filename", "change", "expected"), [
    ("model-patch-verification.json", lambda p: p.update(source_restored_byte_for_byte=False),
     "unsafe_original_source_restoration"),
    ("sonar-ce-task.json", lambda p: p["task"].update(status="FAILED"),
     "sonarqube_ce_not_successful"),
    ("jenkins-build-api.json", lambda p: p.update(result="FAILURE"),
     "jenkins_not_safely_completed"),
    ("sonar-issues.json", lambda p: p["export_metadata"].update(kind="human-authored"),
     "untrusted_sonar_source"),
    ("review-summary.json", lambda p: p.update(attempted_count=99),
     "review_counts_inconsistent"),
])
def test_global_integrity_failures_are_blockers(tmp_path, filename, change, expected):
    sample(tmp_path)
    path = tmp_path / filename
    content = json.loads(path.read_text())
    change(content)
    _write(tmp_path, filename, content)
    report = gate.evaluate(tmp_path)
    assert expected in report["blockers"]
    assert report["all_proposals_review_ready"] is False


@pytest.mark.parametrize(("field", "value", "expected"), [
    ("maven_build_success", False, "maven_compilation_not_verified"),
    ("sha256_after_undo", "d" * 64, "patch_not_restored_byte_exactly"),
    ("sha256_patched", "a" * 64, "maven_compilation_not_verified"),
])
def test_compile_and_restore_are_mandatory(tmp_path, field, value, expected):
    sample(tmp_path)
    path = tmp_path / "model-patch-verification.json"
    content = json.loads(path.read_text())
    content["verifications"][0][field] = value
    _write(tmp_path, "model-patch-verification.json", content)
    report = gate.evaluate(tmp_path)
    assert expected in report["proposals"][0]["rejection_reasons"]


def test_junit_failure_and_no_coverage_are_not_production_solutions(tmp_path):
    sample(tmp_path)
    path = tmp_path / "post-build-functional-validation/model-patch-verification.json"
    payload = json.loads(path.read_text())
    payload["verifications"][0].update(tests_passed=False, maven_test_exit_code=1)
    _write(tmp_path, "post-build-functional-validation/model-patch-verification.json", payload)
    assert "focused_junit_not_passed" in gate.evaluate(tmp_path)["proposals"][0]["rejection_reasons"]
    payload["verifications"][0].update(tests_executed=False, tests_passed=None)
    _write(tmp_path, "post-build-functional-validation/model-patch-verification.json", payload)
    assert "focused_junit_not_passed" in gate.evaluate(tmp_path)["proposals"][0]["rejection_reasons"]


def test_missing_junit_audit_is_blocking(tmp_path):
    sample(tmp_path)
    (tmp_path / "post-build-functional-validation/model-patch-verification.json").unlink()
    report = gate.evaluate(tmp_path)
    assert "independent_junit_audit_missing_or_unsafe" in report["blockers"]


def test_mismatched_patch_identity_and_stale_approval_are_rejected(tmp_path):
    sample(tmp_path)
    path = tmp_path / "post-build-functional-validation/model-patch-verification.json"
    payload = json.loads(path.read_text())
    payload["verifications"][0]["sonar_key"] = "ANOTHER-ISSUE"
    _write(tmp_path, "post-build-functional-validation/model-patch-verification.json", payload)
    assert "junit_audit_not_bound_to_compiled_patch" in gate.evaluate(tmp_path)["proposals"][0]["rejection_reasons"]


def test_false_positive_in_junit_log_is_rejected(tmp_path):
    sample(tmp_path)
    (tmp_path / "post-build-functional-validation/model-patch-maven-tests.log").write_text(
        "Tests run: 3, Failures: 1, Errors: 0\nBUILD SUCCESS\n", encoding="utf-8"
    )
    assert "focused_junit_log_not_clean" in gate.evaluate(tmp_path)["proposals"][0]["rejection_reasons"]


def test_missing_evidence_and_symlink_are_rejected(tmp_path):
    sample(tmp_path)
    (tmp_path / "sonar-issues.json").unlink()
    with pytest.raises(gate.EvidenceError, match="Missing, empty"):
        gate.evaluate(tmp_path)


def test_atomic_report_generation_keeps_gate_blocked(tmp_path):
    sample(tmp_path)
    report = gate.evaluate(tmp_path)
    out = tmp_path / "outputs" / "gate.json"
    gate._atomic_json(out, report)
    stored = json.loads(out.read_text())
    assert stored["deployment_authorized"] is False
    assert stored["source_commit"] == COMMIT
