import json

import pytest

from codeguardian.models import Decision, Issue
from codeguardian.models import AgentExecutionError
from codeguardian import results_export
from codeguardian.results_export import build_results_export, write_results_export


def make_issue(**overrides):
    data = {
        "sonar_key": "S1",
        "file": "app.py",
        "target_type": "function",
        "target_name": "run",
        "line": 2,
        "original_start_line": 2,
        "original_end_line": 2,
        "problem": "Unsafe value",
        "severity": "CRITICAL",
        "solution": "Use safe value",
        "original_code": "    return unsafe",
        "proposed_code": "    return safe",
    }
    data.update(overrides)
    return Issue(**data)


def test_build_results_export_creates_stable_valid_json(tmp_path):
    decision = Decision(issues=[make_issue()])

    data = build_results_export(decision, "project", "repo", "workspace", "7", True)
    output = tmp_path / "nested" / "codeguardian-results.json"
    write_results_export(output, data)

    loaded = json.loads(output.read_text(encoding="utf-8"))
    assert loaded["schema_version"] == "1.0"
    assert loaded["summary"]["total_suggestions"] == 1
    assert loaded["summary"]["blocking_findings"] is True
    assert loaded["suggestions"][0]["id"]
    assert loaded["suggestions"][0]["content_hash"]
    assert loaded["suggestions"][0]["status"] == "open"


def test_build_results_export_uses_git_commit_env(monkeypatch):
    monkeypatch.setenv("GIT_COMMIT", "abc123")
    decision = Decision(issues=[make_issue()])

    data = build_results_export(decision, "project", "repo", "workspace", "7", True)

    assert data["head_commit"] == "abc123"


def test_build_results_export_prefers_codeguardian_head_commit(monkeypatch):
    monkeypatch.setenv("CODEGUARDIAN_HEAD_COMMIT", "pr-head")
    monkeypatch.setenv("GIT_COMMIT", "jenkins-merge")
    decision = Decision(issues=[make_issue()])

    data = build_results_export(decision, "project", "repo", "workspace", "7", True)

    assert data["head_commit"] == "pr-head"


def test_export_is_atomic_and_does_not_leave_partial_files(tmp_path):
    destination = tmp_path / "report.json"
    write_results_export(destination, {"version": 1})
    write_results_export(destination, {"version": 2})
    assert json.loads(destination.read_text()) == {"version": 2}
    assert not list(tmp_path.glob(".codeguardian-export-*"))


def test_production_required_export_failure_aborts_execution(monkeypatch, tmp_path):
    monkeypatch.setenv("CODEGUARDIAN_RESULTS_PATH", str(tmp_path / "report.json"))

    def impossible(*args):
        raise OSError("cannot write")

    monkeypatch.setattr(results_export, "write_results_export", impossible)
    with pytest.raises(AgentExecutionError, match="export failed"):
        results_export.export_results_if_enabled(
            Decision(issues=[]), "project", "repo", "workspace", "7", required=True,
        )
    assert not (tmp_path / "report.json").exists()
