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
    assert evidence["status"] == ("COMPILED" if maven_exit == 0 else "COMPILE_FAILED")
    assert "return 3" in evidence["unified_diff"]
    assert path.read_text(encoding="utf-8") == original
    assert (tmp_path / "verify.json").is_file()
