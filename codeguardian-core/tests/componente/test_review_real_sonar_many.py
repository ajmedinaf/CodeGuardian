"""Genuine Sonar queue runner: retries, checkpoint identities, provenance and budget."""

import json
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace

import pytest


ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "scripts"))
import review_real_sonar_many as runner  # noqa: E402

COMMIT = "a" * 40
PROJECT = "genuine-sonar-project"


def issue(key):
    return {
        "key": key, "component": f"{PROJECT}:src/main/java/Example.java",
        "rule": "java:S9354", "severity": "MAJOR",
        "message": "Comparison can overflow", "textRange": {"startLine": 1},
    }


def write_input(path, issues, *, kind="live_sonarqube_api_filtered_subreview"):
    path.write_text(json.dumps({
        "issues": issues,
        "export_metadata": {
            "kind": kind, "project_key": PROJECT,
            "checkout_commit_user_supplied": COMMIT,
            "preserved_original_sonar_keys": [item["key"] for item in issues],
        },
    }), encoding="utf-8")


def setup_review(tmp_path, monkeypatch, issues):
    repo = tmp_path / "apache"
    code = repo / "src/main/java/Example.java"
    code.parent.mkdir(parents=True)
    code.write_text("class Example { int x = 2; }\n", encoding="utf-8")
    source = tmp_path / "sonar-selection.json"
    write_input(source, issues)
    monkeypatch.setattr(runner, "git_head", lambda _: COMMIT)
    monkeypatch.setenv("CODEGUARDIAN_LLM_PROVIDER", "ollama")
    monkeypatch.setenv("OLLAMA_MODEL", "qwen2.5-coder:3b")
    return SimpleNamespace(
        input=source, repo=repo,
        agent=ROOT / "codeguardian-core" / "agent.py", project_key=PROJECT,
        output=tmp_path / "merged-results.json", html=tmp_path / "merged-report.html",
        progress=tmp_path / "progress.json", summary=tmp_path / "review-summary.json",
        limit_seconds=120, issue_timeout_seconds=30, max_attempts=0,
        retry_failed=False, model=None,
    )


def mock_agent(monkeypatch, *, failing=(), timeouts=(), empty=(), cross_key=False):
    invoked = []

    def fake_run(command, **kwargs):
        assert command[0] == sys.executable
        assert command[command.index("--project-key") + 1] == PROJECT
        assert kwargs["env"]["CODEGUARDIAN_MAX_ISSUES"] == "1"
        assert kwargs["stderr"] == subprocess.DEVNULL
        assert kwargs["stdout"] == subprocess.DEVNULL
        payload = json.loads(Path(command[command.index("--sonar-json") + 1]).read_text("utf-8"))
        assert len(payload["issues"]) == 1
        assert payload["export_metadata"]["kind"] == "live_sonarqube_api_filtered_subreview"
        current = payload["issues"][0]
        key = current["key"]
        invoked.append(key)
        if key in timeouts:
            raise subprocess.TimeoutExpired(command, kwargs["timeout"])
        if key in failing:
            return SimpleNamespace(returncode=42)
        suggestions = [] if key in empty else [{
            "id": "validated-" + key,
            "sonar_key": "forged-key" if cross_key else key,
            "source": "sonarqube", "file": "src/main/java/Example.java",
            "original_code": "int x = 2;", "proposed_code": "int x = 3;",
            "severity": "MAJOR", "validation_status": "validated",
        }]
        export = {
            "schema_version": "1.0", "tool": "CodeGuardian", "project_key": PROJECT,
            "summary": {"total_suggestions": len(suggestions)}, "suggestions": suggestions,
        }
        Path(command[command.index("--preview-output") + 1]).write_text(json.dumps(export), "utf-8")
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(runner.subprocess, "run", fake_run)
    return invoked


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def test_real_issue_sequential_failure_isolated_and_report_merged(tmp_path, monkeypatch):
    issues = [issue("SONAR-1"), issue("SONAR-2"), issue("SONAR-3")]
    args = setup_review(tmp_path, monkeypatch, issues)
    invocations = mock_agent(monkeypatch, timeouts={"SONAR-2"})

    progress = runner.run(args)

    assert invocations == ["SONAR-1", "SONAR-2", "SONAR-3"]
    assert (progress["total"], progress["attempted"], progress["succeeded"],
            progress["failures"], progress["remaining"], progress["suggestions"]) == (3, 3, 2, 1, 0, 2)
    assert progress["issues"][1]["failure_reason"] == "agent_timeout"
    combined = read_json(args.output)
    assert combined["tool"] == "CodeGuardian"
    assert combined["summary"]["total_suggestions"] == 2
    assert [entry["sonar_key"] for entry in combined["suggestions"]] == ["SONAR-1", "SONAR-3"]
    assert "SONAR-1" in args.html.read_text("utf-8")
    summary = read_json(args.summary)
    assert summary["eligible_count"] == 3
    assert summary["attempted_count"] == 3
    assert summary["attempted_sonar_keys"] == ["SONAR-1", "SONAR-2", "SONAR-3"]
    assert summary["accepted_sonar_keys"] == ["SONAR-1", "SONAR-3"]
    assert summary["failed_count"] == 1
    assert len(list((tmp_path / "progress.checkpoints").glob("*.json"))) == 3


def test_resume_skips_previous_successes_and_allows_explicit_retry(tmp_path, monkeypatch):
    args = setup_review(tmp_path, monkeypatch, [issue("SONAR-1"), issue("SONAR-2")])
    initial_invoked = mock_agent(monkeypatch, failing={"SONAR-2"})
    runner.run(args)
    assert initial_invoked == ["SONAR-1", "SONAR-2"]

    no_retry = mock_agent(monkeypatch)
    progress = runner.run(args)
    assert no_retry == []
    assert progress["cached_this_run"] == 1
    assert read_json(args.summary)["attempted_count"] == 2
    assert read_json(args.summary)["processed_this_run"] == 0

    args.retry_failed = True
    retried = mock_agent(monkeypatch)
    resumed = runner.run(args)
    assert retried == ["SONAR-2"]
    assert resumed["succeeded"] == 2 and resumed["failures"] == 0
    assert read_json(args.summary)["retries"] == 1
    assert [record["sonar_key"] for record in read_json(args.output)["suggestions"]] == ["SONAR-1", "SONAR-2"]
    checkpoint = next(item for item in (tmp_path / "progress.checkpoints").glob("*.json")
                      if read_json(item)["sonar_key"] == "SONAR-2")
    assert read_json(checkpoint)["attempts"] == 2


def test_model_change_and_source_change_invalidate_completed_checkpoint(tmp_path, monkeypatch):
    args = setup_review(tmp_path, monkeypatch, [issue("SONAR-1")])
    invoked = mock_agent(monkeypatch)
    runner.run(args)
    runner.run(args)
    assert invoked == ["SONAR-1"]

    monkeypatch.setenv("OLLAMA_MODEL", "different-model")
    runner.run(args)
    assert invoked == ["SONAR-1", "SONAR-1"]

    (args.repo / "src/main/java/Example.java").write_text("class Example { int x = 3; }\n", "utf-8")
    runner.run(args)
    assert invoked == ["SONAR-1", "SONAR-1", "SONAR-1"]


def test_zero_suggestions_is_successfully_reviewed_and_cacheable(tmp_path, monkeypatch):
    args = setup_review(tmp_path, monkeypatch, [issue("SONAR-1")])
    invoked = mock_agent(monkeypatch, empty={"SONAR-1"})
    runner.run(args)
    progress = runner.run(args)

    assert invoked == ["SONAR-1"]
    assert progress["succeeded"] == 1
    assert progress["suggestions"] == 0
    assert read_json(args.summary)["accepted_sonar_keys"] == []
    assert "No hay propuestas validadas" in args.html.read_text("utf-8")


def test_model_returning_unrelated_sonar_key_cannot_enter_results(tmp_path, monkeypatch):
    args = setup_review(tmp_path, monkeypatch, [issue("SONAR-1")])
    mock_agent(monkeypatch, cross_key=True)
    progress = runner.run(args)

    assert progress["succeeded"] == 0
    assert progress["failures"] == 1
    assert read_json(args.output)["suggestions"] == []
    assert read_json(args.summary)["accepted_sonar_keys"] == []


def test_budget_exhaustion_leaves_unattempted_issues_in_queue(tmp_path, monkeypatch):
    args = setup_review(tmp_path, monkeypatch, [issue("SONAR-1"), issue("SONAR-2")])
    args.limit_seconds = 0.2
    calls = iter([0, 1, 1])
    monkeypatch.setattr(runner.time, "monotonic", lambda: next(calls))
    invoked = mock_agent(monkeypatch)

    progress = runner.run(args)

    assert invoked == []
    assert progress["remaining"] == 2
    assert progress["attempted"] == 0
    assert progress["budget_exhausted"] is True
    summary = read_json(args.summary)
    assert summary["eligible_count"] == summary["queue_count"] == 2
    assert summary["attempted_count"] == 0
    assert summary["stops_due_to_budget"] is True


def test_failure_respects_limited_attempts_even_when_retry_requested(tmp_path, monkeypatch):
    args = setup_review(tmp_path, monkeypatch, [issue("SONAR-1")])
    args.max_attempts = 1
    args.retry_failed = True
    invoked = mock_agent(monkeypatch, failing={"SONAR-1"})
    runner.run(args)
    runner.run(args)
    assert invoked == ["SONAR-1"]
    assert read_json(args.summary)["failed_count"] == 1


@pytest.mark.parametrize("kind", ["controlled_showcase_scenario", "live_sonarqube_api_export", "invented"])
def test_rejects_any_input_without_filtered_live_api_evidence(tmp_path, monkeypatch, kind):
    args = setup_review(tmp_path, monkeypatch, [issue("SONAR-1")])
    write_input(args.input, [issue("SONAR-1")], kind=kind)
    invoked = mock_agent(monkeypatch)

    with pytest.raises(ValueError, match="genuine SonarQube"):
        runner.run(args)
    assert invoked == []


def test_rejects_tampered_preserved_keys(tmp_path, monkeypatch):
    args = setup_review(tmp_path, monkeypatch, [issue("SONAR-1")])
    data = read_json(args.input)
    data["export_metadata"]["preserved_original_sonar_keys"] = ["OTHER-KEY"]
    args.input.write_text(json.dumps(data), "utf-8")
    with pytest.raises(ValueError, match="authentic original keys"):
        runner.run(args)
