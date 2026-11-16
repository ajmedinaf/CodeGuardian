import json

import pytest

from codeguardian.models import Decision, Issue
from codeguardian.runtime import run_local_preview
from codeguardian.sonarqube import parse_sonar_issue_payload, prepare_sonar_issues


def test_local_preview_exports_validated_fix_without_external_services(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    source = tmp_path / "service.py"
    source.write_text("value = 1\n", encoding="utf-8")
    payload = {
        "issues": [{
            "key": "sonar-1",
            "severity": "MAJOR",
            "message": "Use an explicit constant",
            "textRange": {"startLine": 1},
            "component": "local:service.py",
        }]
    }
    sonar_json = tmp_path / "sonar.json"
    sonar_json.write_text(json.dumps(payload), encoding="utf-8")
    proposed = Issue(
        sonar_key="sonar-1",
        file="service.py",
        target_type="global",
        target_name="",
        line=1,
        original_start_line=1,
        original_end_line=1,
        problem="Simplify a constant",
        severity="MAJOR",
        solution="Replace value",
        original_code="value = 1",
        proposed_code="value = 2",
    )
    seen = []
    def fake_analyze(project, issues):
        seen.extend(issues)
        assert project == "sample-local"
        return Decision(issues=[proposed])

    monkeypatch.setattr("codeguardian.runtime.analyze_code_with_openai", fake_analyze)
    monkeypatch.setattr(
        "codeguardian.runtime.report_to_bitbucket",
        lambda *_: pytest.fail("Local preview must not publish to Bitbucket"),
    )
    result = run_local_preview(str(sonar_json), "sample-local", "results.json")

    assert len(seen) == 1
    assert seen[0]["sonar_key"] == "sonar-1"
    assert result["summary"]["total_suggestions"] == 1
    assert result["repository"] == tmp_path.name
    exported = json.loads((tmp_path / "results.json").read_text(encoding="utf-8"))
    assert exported["suggestions"][0]["proposed_code"] == "value = 2"
    html = (tmp_path / "codeguardian-report.html").read_text(encoding="utf-8")
    assert "CODE<b>GUARDIAN</b>" in html
    assert "service.py" in html
    assert "value = 2" in html


def test_local_preview_rejects_parent_directory_and_broken_sonar_range(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    outside = tmp_path.parent / "outside.py"
    # The path stays outside cwd regardless of whether that file exists.
    items = parse_sonar_issue_payload({
        "issues": [
            {"key": "foreign", "severity": "MAJOR", "textRange": None, "component": "local:../outside.py"},
            {"key": "no-code", "severity": "MAJOR", "textRange": None, "component": "local:missing.py"},
        ]
    })
    assert prepare_sonar_issues(items) == []
