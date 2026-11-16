"""Regression contracts for archived, provenance-labelled showcase runs.

These tests inspect evidence recorded during actual external-source and Ollama
executions. They do not pretend to call a model, discover SonarQube findings,
compile Java, or evaluate semantic equivalence.
"""

import json
from pathlib import Path

from codeguardian.models import IssueBatchDecision


ROOT = Path(__file__).resolve().parents[3]
EVIDENCE = ROOT / "docs" / "showcase" / "evidence"
APACHE_HEAD = "852d9c23b94127feafc1649d9c7f13d4df338845"


def record(name: str) -> dict:
    return json.loads((EVIDENCE / name).read_text(encoding="utf-8"))


def test_real_upstream_Java_source_provenance_remains_explicit():
    demo = record("demo-summary.json")
    assert demo["target"]["commit_sha"] == APACHE_HEAD
    assert demo["target"]["commit_verified"] is True
    assert demo["target"]["tracked_java_sources"] >= 400
    assert demo["source"]["source_sha256_before"] == demo["source"]["source_sha256_after"]
    assert demo["checks_passed"] == demo["checks_total"] >= 4
    assert demo["integrations"]["sonarqube_scan_performed"] is False
    assert demo["integrations"]["bitbucket_comment_published"] is False


def test_live_ollama_response_was_schema_parsed_and_did_not_invent_findings():
    evidence = record("ollama-inference.json")
    inference = evidence["inference"]
    assert evidence["status"] == "completed"
    if "no_paid_api_calls" in evidence:
        assert evidence["no_paid_api_calls"] is True
    else:
        assert evidence["paid_api_called"] is False
    assert evidence["source"]["sha256_before"] == evidence["source"]["sha256_after"]
    assert inference["completed"] is True
    assert inference["validated_schema"] == "codeguardian.models.IssueBatchDecision"
    decision = IssueBatchDecision.model_validate(inference["response_parsed"])
    assert len(decision.issues) == inference["issue_count"] == 0
    usage = inference["token_usage"]
    assert usage["total"] == usage["prompt"] + usage["completion"] > 0
    assert inference["wall_seconds"] > 0


def test_model_generated_patch_matches_accepted_export_and_controlled_origin():
    evidence = record("ollama-proposal.json")
    assert evidence["status"] == "validated_model_proposal"
    assert evidence["classification"] == "manually_authored_diagnostic_model_generated_proposal"
    assert evidence["sonarqube_analysis_performed"] is False
    assert evidence["original_source_edited"] is False
    assert evidence["source"]["unchanged"] is True
    assert evidence["source"]["sha256_before"] == evidence["source"]["sha256_after"]
    assert evidence["upstream_verification"]["commit_sha"] == APACHE_HEAD

    calls = evidence["llm"]["calls"]
    assert len(calls) >= 1
    assert len(calls) <= evidence["llm"]["max_calls"]
    first = calls[0]
    assert first["completed"] is True
    assert first["elapsed_seconds"] > 0
    usage = first["tokens"]
    assert usage["total"] == usage["prompt"] + usage["completion"] > 0
    model = IssueBatchDecision.model_validate(first["model_response"])
    assert len(model.issues) == 1
    assert evidence["validation"]["accepted_count"] == 1
    assert all(item["accepted"] for item in evidence["validation"]["observations"])
    exported = evidence["accepted_results"]
    assert exported["summary"]["total_suggestions"] == 1
    assert exported["summary"]["by_source"] == {"ollama_controlled_prompt": 1}
    suggestion = exported["suggestions"][0]
    assert suggestion["file"] == evidence["source"]["path"]
    assert suggestion["line"] == evidence["source"]["line"]
    assert suggestion["original_code"].strip() == model.issues[0].original_code.strip()
    assert suggestion["proposed_code"].strip() == model.issues[0].proposed_code.strip()
    assert suggestion["original_code"] != suggestion["proposed_code"]
    assert "IOException" in suggestion["proposed_code"]
