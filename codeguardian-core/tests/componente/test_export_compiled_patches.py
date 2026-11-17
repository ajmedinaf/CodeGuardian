"""Packaging checks: never promote an uncompiled model edit to a verified patch."""

import importlib.util
import json
from pathlib import Path

import pytest


SCRIPT = Path(__file__).resolve().parents[3] / "scripts" / "export_compiled_patches.py"
SPEC = importlib.util.spec_from_file_location("export_compiled_patches_test", SCRIPT)
exporter = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(exporter)


def prepare(tmp_path):
    relative = "src/main/java/org/example/Example.java"
    issues = [
        {"key": "REAL-UNIT-FIXTURE-1", "rule": "java:S9354", "component": "project:" + relative},
        {"key": "REAL-UNIT-FIXTURE-2", "rule": "java:S9130", "component": "project:" + relative},
    ]
    suggestions = [
        {"id": "suggest-1", "sonar_key": issues[0]["key"], "file": relative},
        {"id": "suggest-2", "sonar_key": issues[1]["key"], "file": relative},
    ]
    verified = [
        {"suggestion_id": "suggest-1", "sonar_key": issues[0]["key"], "file": relative,
         "line": 3, "status": "COMPILED", "maven_build_success": True,
         "source_restored_byte_for_byte": True, "sha256_before": "before",
         "sha256_after_undo": "before", "sha256_patched": "changed",
         "unified_diff": f"--- a/{relative}\n+++ b/{relative}\n@@ -3 +3 @@\n-old\n+new\n"},
        {"suggestion_id": "suggest-2", "sonar_key": issues[1]["key"], "file": relative,
         "line": 6, "status": "COMPILE_FAILED", "maven_build_success": False},
    ]
    (tmp_path / "sonar-issues.json").write_text(json.dumps({
        "export_metadata": {"kind": "live_sonarqube_api_export"}, "issues": issues,
    }), encoding="utf-8")
    (tmp_path / "codeguardian-results.json").write_text(json.dumps({
        "suggestions": suggestions,
    }), encoding="utf-8")
    verification = {
        "status": "PARTIAL_FAILURE", "source_restored_byte_for_byte": True,
        "summary": {"accepted_count": 2}, "verifications": verified,
    }
    (tmp_path / "model-patch-verification.json").write_text(json.dumps(verification), encoding="utf-8")
    return verification


def test_export_compiled_only_and_preserve_provenance(tmp_path):
    prepare(tmp_path)
    destination = tmp_path / "patches"
    manifest = exporter.export(tmp_path, destination)
    assert manifest["accepted_count"] == 2
    assert manifest["independently_compiled_count"] == 1
    assert manifest["rejected_or_unverified_count"] == 1
    assert manifest["joint_compatibility_established"] is False
    assert manifest["unit_tests_executed"] is False
    assert len(list(destination.glob("*.patch"))) == 1
    assert manifest["patches"][0]["sonar_key"] == "REAL-UNIT-FIXTURE-1"
    assert exporter.export(tmp_path, destination) == manifest


def test_export_refuses_unsafe_source_restoration_and_unbacked_diff(tmp_path):
    record = prepare(tmp_path)
    record["source_restored_byte_for_byte"] = False
    file = tmp_path / "model-patch-verification.json"
    file.write_text(json.dumps(record), encoding="utf-8")
    with pytest.raises(ValueError, match="restoration"):
        exporter.export(tmp_path, tmp_path / "patches")
    record["source_restored_byte_for_byte"] = True
    record["verifications"][0]["unified_diff"] = "--- a/unrelated.java\n+++ b/unrelated.java\n"
    file.write_text(json.dumps(record), encoding="utf-8")
    with pytest.raises(ValueError, match="Diff does not reference"):
        exporter.export(tmp_path, tmp_path / "patches")


def test_compiler_passing_patch_with_failed_junit_is_not_called_functionally_verified(tmp_path):
    verification = prepare(tmp_path)
    followup = json.loads(json.dumps(verification))
    followup["verifications"][0].update({
        "status": "TEST_FAILED", "tests_executed": True,
        "tests_passed": False, "test_class": "ExampleTest",
    })
    output = tmp_path / "post-build-functional-validation"
    output.mkdir()
    audit = output / "model-patch-verification.json"
    audit.write_text(json.dumps(followup), encoding="utf-8")
    result = exporter.export(tmp_path, tmp_path / "patches")
    assert result["independently_compiled_count"] == 1
    assert result["unit_tests_executed"] is True
    assert result["post_build_junit_failed_patches"] == 1
    assert result["post_build_junit_passed_patches"] == 0
    assert result["patches"][0]["post_build_junit_status"] == "failed_existing_tests"
    assert "Never deploy" in (tmp_path / "patches" / "README.md").read_text()

    followup["verifications"][0]["sha256_before"] = "TAMPERED"
    audit.write_text(json.dumps(followup), encoding="utf-8")
    with pytest.raises(ValueError, match="does not match compiled"):
        exporter.export(tmp_path, tmp_path / "patches")
