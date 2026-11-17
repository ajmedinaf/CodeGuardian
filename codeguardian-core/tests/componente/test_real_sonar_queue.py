"""Unit checks for the complete, provenance-preserving Sonar issue queue."""

import json
from pathlib import Path
import sys

import pytest

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "scripts"))
from select_real_sonar_review import DEFAULT_RULE_PRIORITY, select  # noqa: E402


def _input(tmp_path):
    issues = []
    for number, rule in enumerate(("java:S2390", "java:S9354", "java:S1845", "java:S2390")):
        issues.append({
            "key": "FIXTURE-" + str(number),
            "rule": rule,
            "component": "unit-test:src/main/java/Example.java",
            "textRange": {"startLine": number + 1},
            "message": "Synthetic unit test only",
            "severity": "MAJOR",
        })
    issues.append(dict(issues[0]))  # duplicate API key
    issues.append({"key": "FILE-LEVEL", "rule": "java:S2390",
                   "component": "unit-test:src/main/java/Example.java", "textRange": None})
    source = tmp_path / "issues.json"
    source.write_text(json.dumps({
        "issues": issues,
        "export_metadata": {"kind": "live_sonarqube_api_export", "api_total": 6},
    }), encoding="utf-8")
    return source, issues


def test_unlimited_queue_keeps_every_reviewable_issue_and_original_fields(tmp_path):
    source, original = _input(tmp_path)
    result = select(source, tmp_path / "queue.json", DEFAULT_RULE_PRIORITY, 0)
    queue = result["issues"]
    assert len(queue) == 4
    assert {i["key"] for i in queue} == {"FIXTURE-0", "FIXTURE-1", "FIXTURE-2", "FIXTURE-3"}
    assert queue[0]["rule"] == "java:S9354"
    assert all(i in original for i in queue)
    assert result["export_metadata"]["eligible_count"] == 4
    assert result["export_metadata"]["excluded_unaddressable_count"] == 2
    assert result["export_metadata"]["review_limit"] is None
    assert result["export_metadata"]["selected_count"] == 4
    assert "reviewed_count" not in result["export_metadata"]


def test_queue_limit_defers_but_does_not_rewrite_sonar_data(tmp_path):
    source, original = _input(tmp_path)
    result = select(source, tmp_path / "queue.json", DEFAULT_RULE_PRIORITY, 2)
    assert len(result["issues"]) == 2
    assert result["export_metadata"]["deferred_count"] == 2
    assert all(i in original for i in result["issues"])


@pytest.mark.parametrize("limit", [-1, -10])
def test_negative_queue_limit_refused(tmp_path, limit):
    source, _ = _input(tmp_path)
    with pytest.raises(ValueError, match="Review limit"):
        select(source, tmp_path / "queue.json", DEFAULT_RULE_PRIORITY, limit)
