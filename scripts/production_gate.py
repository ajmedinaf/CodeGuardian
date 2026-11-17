#!/usr/bin/env python3
"""Fail-closed evidence gate for CodeGuardian's real model-generated patches.

This evaluates independent compilation, focused JUnit execution and source
restoration. It NEVER applies, merges or publishes a patch, and it NEVER
equates a green compiler with correct runtime behavior. The output is an
audit artifact, not an authenticated reviewer approval or deployment token.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import tempfile


MAX_JSON_SIZE = 32 * 1024 * 1024
SHA256 = re.compile(r"^[0-9a-f]{64}$")
COMMIT = re.compile(r"^[0-9a-f]{40}$")
TEST_RESULT = re.compile(
    r"Tests run:\s*(\d+),\s*Failures:\s*(\d+),\s*Errors:\s*(\d+)",
)


class EvidenceError(ValueError):
    pass


def _safe_file(root: Path, relative: str, limit: int = MAX_JSON_SIZE) -> Path:
    path = root / relative
    resolved = path.resolve()
    if not resolved.is_relative_to(root.resolve()) or path.is_symlink():
        raise EvidenceError("Evidence path escapes the run directory")
    if not path.is_file() or not 0 < path.stat().st_size <= limit:
        raise EvidenceError("Missing, empty or oversized evidence: " + relative)
    return path


def _json(root: Path, relative: str) -> dict:
    try:
        value = json.loads(_safe_file(root, relative).read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise EvidenceError("Invalid evidence JSON: " + relative) from exc
    if not isinstance(value, dict):
        raise EvidenceError("Evidence root must be an object: " + relative)
    return value


def _sha(value: str) -> bool:
    return isinstance(value, str) and SHA256.fullmatch(value) is not None


def _reason(reasons: list[str], code: str) -> None:
    if code not in reasons:
        reasons.append(code)


def evaluate(folder: Path, *, expected_commit: str | None = None) -> dict:
    """Evaluate archived, immutable CI evidence; return explicit reasons.

    Passing means *suitable for authenticated human review only*. Release
    promotion additionally requires external review, security assessment,
    branch protection and rollout/rollback controls that this script cannot
    authenticate and therefore never asserts.
    """
    root = folder.resolve()
    if not root.is_dir():
        raise EvidenceError("Evidence directory does not exist")
    if expected_commit is not None and not COMMIT.fullmatch(expected_commit):
        raise EvidenceError("Expected Git commit must be a 40-character SHA-1")

    build = _json(root, "jenkins-build-api.json")
    ce = _json(root, "sonar-ce-task.json")
    source = _json(root, "sonar-issues.json")
    queued = _json(root, "sonar-review-selection.json")
    review = _json(root, "review-summary.json")
    model = _json(root, "codeguardian-results.json")
    compiled = _json(root, "model-patch-verification.json")
    reasons: list[str] = []
    if build.get("building") is not False or build.get("result") not in {"SUCCESS", "UNSTABLE"}:
        _reason(reasons, "jenkins_not_safely_completed")
    if (ce.get("task") or {}).get("status") != "SUCCESS":
        _reason(reasons, "sonarqube_ce_not_successful")
    original = source.get("issues")
    selection = queued.get("issues")
    if not isinstance(original, list) or not isinstance(selection, list):
        raise EvidenceError("Sonar issue inventories are missing")
    meta = source.get("export_metadata") or {}
    if meta.get("kind") != "live_sonarqube_api_export" or meta.get("api_endpoint") != "/api/issues/search":
        _reason(reasons, "untrusted_sonar_source")
    real_keys = set()
    original_by_key = {}
    for issue in original:
        if not isinstance(issue, dict) or not isinstance(issue.get("key"), str) or not issue["key"]:
            raise EvidenceError("Malformed original Sonar issue")
        if issue["key"] in real_keys:
            raise EvidenceError("Duplicate original Sonar issue key")
        real_keys.add(issue["key"])
        original_by_key[issue["key"]] = issue
    queued_keys = [i.get("key") for i in selection if isinstance(i, dict)]
    if len(queued_keys) != len(selection) or len(set(queued_keys)) != len(queued_keys) or not set(queued_keys).issubset(real_keys):
        _reason(reasons, "sonar_queue_not_traceable")
    if (queued.get("export_metadata") or {}).get("kind") != "live_sonarqube_api_filtered_subreview":
        _reason(reasons, "sonar_queue_not_live")

    commit = _safe_file(root, "apache-commit.txt", 128).read_text(encoding="utf-8").strip()
    if not COMMIT.fullmatch(commit) or (expected_commit is not None and commit != expected_commit):
        _reason(reasons, "repository_commit_unverified")
    attempted = review.get("attempted_sonar_keys")
    if (not isinstance(attempted, list) or not all(isinstance(k, str) for k in attempted)
            or len(set(attempted)) != len(attempted)
            or not set(attempted).issubset(set(queued_keys))):
        _reason(reasons, "model_attempts_not_traceable")
        attempted = []
    if (type(review.get("attempted_count")) is not int
            or review["attempted_count"] != len(attempted)
            or type(review.get("remaining_count")) is not int
            or review["remaining_count"] != len(selection) - len(attempted)):
        _reason(reasons, "review_counts_inconsistent")

    proposals = model.get("suggestions")
    if model.get("tool") != "CodeGuardian" or not isinstance(proposals, list):
        raise EvidenceError("Missing authentic CodeGuardian model proposals")
    checks = compiled.get("verifications")
    if not isinstance(checks, list) or len(checks) != len(proposals):
        raise EvidenceError("Missing verification record for a model proposal")
    if compiled.get("source_restored_byte_for_byte") is not True:
        _reason(reasons, "unsafe_original_source_restoration")

    audit_relative = "post-build-functional-validation/model-patch-verification.json"
    audit = _json(root, audit_relative) if (root / audit_relative).is_file() else None
    audit_checks = audit.get("verifications", []) if audit else []
    if not audit or audit.get("source_restored_byte_for_byte") is not True or len(audit_checks) != len(checks):
        _reason(reasons, "independent_junit_audit_missing_or_unsafe")
        audit_checks = []

    proposed_ids = set()
    results = []
    for index, suggestion in enumerate(proposals):
        if not isinstance(suggestion, dict):
            raise EvidenceError("Malformed model proposal")
        key = suggestion.get("sonar_key")
        ident = suggestion.get("id")
        file = suggestion.get("file")
        entry_reasons: list[str] = []
        if not ident or ident in proposed_ids:
            _reason(entry_reasons, "duplicate_or_missing_suggestion_id")
        proposed_ids.add(ident)
        original_issue = original_by_key.get(key)
        if not original_issue or key not in attempted:
            _reason(entry_reasons, "proposal_not_referenced_by_reviewed_sonar_issue")
        elif (not isinstance(file, str) or not file.startswith("src/main/java/")
              or original_issue.get("component", "").split(":", 1)[-1] != file):
            _reason(entry_reasons, "proposal_source_path_not_in_sonar")
        base = checks[index]
        if not isinstance(base, dict) or base.get("sonar_key") != key or base.get("suggestion_id") != ident:
            _reason(entry_reasons, "maven_result_does_not_match_proposal")
        else:
            original_hash = base.get("sha256_before")
            if (base.get("source_restored_byte_for_byte") is not True
                    or not _sha(original_hash) or base.get("sha256_after_undo") != original_hash):
                _reason(entry_reasons, "patch_not_restored_byte_exactly")
            if (base.get("maven_build_success") is not True or base.get("status") != "COMPILED"
                    or not _sha(base.get("sha256_patched"))
                    or base.get("sha256_patched") == original_hash):
                _reason(entry_reasons, "maven_compilation_not_verified")
        if not audit_checks:
            _reason(entry_reasons, "focused_junit_required")
        else:
            followup = audit_checks[index]
            if (not isinstance(followup, dict) or any(
                followup.get(field) != base.get(field) for field in (
                    "suggestion_id", "sonar_key", "file", "sha256_before",
                    "sha256_after_undo", "maven_build_success",
                )
            )):
                _reason(entry_reasons, "junit_audit_not_bound_to_compiled_patch")
            elif not (followup.get("source_restored_byte_for_byte") is True
                      and followup.get("tests_executed") is True
                      and followup.get("tests_passed") is True
                      and followup.get("maven_test_exit_code") == 0
                      and type(followup.get("test_count_reported")) is int
                      and followup["test_count_reported"] > 0):
                _reason(entry_reasons, "focused_junit_not_passed")
            else:
                filename = followup.get("test_log", "")
                if (not isinstance(filename, str) or "/" in filename or "\\" in filename
                        or not filename.endswith("-tests.log")):
                    _reason(entry_reasons, "focused_junit_log_untrusted")
                else:
                    try:
                        log = _safe_file(root, "post-build-functional-validation/" + filename, 4 * 1024 * 1024)
                        content = log.read_text(encoding="utf-8", errors="replace")
                    except EvidenceError:
                        _reason(entry_reasons, "focused_junit_log_missing")
                    else:
                        matched = TEST_RESULT.findall(content)
                        if (not matched or "BUILD SUCCESS" not in content
                                or any(int(fail) or int(err) for _, fail, err in matched)
                                or sum(int(num) for num, _, _ in matched) < followup["test_count_reported"]):
                            _reason(entry_reasons, "focused_junit_log_not_clean")
        results.append({
            "sonar_key": key,
            "suggestion_id": ident,
            "ready_for_human_review": len(entry_reasons) == 0,
            "rejection_reasons": entry_reasons,
        })

    if not proposals:
        _reason(reasons, "no_candidate_proposals")
    ready = sum(item["ready_for_human_review"] for item in results)
    if ready != len(results):
        _reason(reasons, "one_or_more_proposals_unverified")
    return {
        "schema_version": 1,
        "kind": "codeguardian_fail_closed_release_evidence_gate",
        "source_build": build.get("number"),
        "source_commit": commit,
        "sonar_eligible_count": len(selection),
        "model_attempted_count": len(attempted),
        "model_remaining_count": review.get("remaining_count"),
        "accepted_proposals": len(results),
        "review_ready_count": ready,
        "all_proposals_review_ready": not reasons and ready > 0,
        "deployment_authorized": False,
        "deployment_reason": "External authenticated human approval, access controls, rollout and runtime security are required",
        "blockers": reasons,
        "proposals": results,
    }


def _atomic_json(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, name = tempfile.mkstemp(prefix=".production-gate-", suffix=".json", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(data, stream, indent=2, ensure_ascii=False)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(name, path)
    finally:
        if os.path.exists(name):
            os.unlink(name)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("evidence", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--expected-commit", help="Expected pinned 40-character Apache Git SHA")
    args = parser.parse_args()
    try:
        report = evaluate(args.evidence, expected_commit=args.expected_commit)
        _atomic_json(args.output, report)
    except (EvidenceError, OSError, ValueError) as exc:
        print("FAIL CLOSED: " + str(exc), file=sys.stderr)
        return 3
    print("Human-review-ready patches: %d/%d; blockers=%s" % (
        report["review_ready_count"], report["accepted_proposals"],
        ",".join(report["blockers"]) or "none",
    ))
    return 0 if report["all_proposals_review_ready"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
