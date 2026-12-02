"""Verify that the static case study refers to its actual archived evidence.

Pure standard library; invoked from the existing CI quality gates.
This checks archive consistency and log integrity, not semantic correctness.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path


BASE = Path(__file__).resolve().parent.parent
EVIDENCE = BASE / "examples" / "apache-commons-compress" / "evidence"
SHOWCASE = BASE / "showcase"


def read_json(relative: str) -> dict:
    return json.loads((EVIDENCE / relative).read_text(encoding="utf-8"))


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> None:
    review_path = EVIDENCE / "rc3-isolated" / "review-rewrapped.json"
    review = read_json("rc3-isolated/review-rewrapped.json")
    proof = read_json("rc3-isolated/verification.json")
    historical = read_json("build-5/codeguardian-results.json")
    model = read_json("live-ollama-replay.json")
    failure = read_json("live-proof/proof.json")

    assert review["commit"] == proof["commit"], "Verified archive commit mismatch"
    assert historical["head_commit"] == review["commit"], "Historical review commit mismatch"
    assert historical["suggestions"][0]["sonar_key"] == review["suggestions"][0]["sonar_key"], (
        "Historical proposal key mismatch"
    )
    assert digest(review_path) == proof["source_report_sha256"], "Review hash mismatch"
    assert review["source"].startswith("historical_jenkins5"), "Incorrect model provenance"
    assert proof["status"] == "VALIDATED", "Verified archive no longer passes"
    assert proof["baseline"]["status"] == "TESTS_PASS", "Baseline no longer passes"
    assert proof["changes_applied_to_original"] is False
    assert proof["automatic_merge_authorized"] is False

    suggestion = review["suggestions"][0]
    candidate = proof["proposals"][0]
    assert suggestion["sonar_key"] == candidate["sonar_key"]
    assert suggestion["patched_sha256"] == candidate["patched_sha256"]
    assert candidate["status"] == "TESTS_PASS"
    for run in (proof["baseline"], candidate):
        assert run["test_counts"] == {
            "tests": 4132, "failures": 0, "errors": 0, "skipped": 30
        }, "The archived test count changed"
        for step in ("compilation", "tests"):
            details = run[step]
            assert details["exit_code"] == 0
            assert details["timed_out"] is False
            assert digest(EVIDENCE / "rc3-isolated" / details["log"]) == details["log_sha256"], (
                "Modified verification log: " + details["log"]
            )

    failed_proposal = model["suggestions"][0]
    rejected = failure["proposals"][0]
    assert model["commit"] == failure["apache_commit"]
    assert failed_proposal["sonar_key"] == rejected["sonar_key"]
    assert failed_proposal["static_validation"] == "passed"
    assert rejected["status"] == "COMPILE_FAILED"
    assert rejected["junit_executed"] is False
    assert rejected["source_restored_byte_for_byte"] is True
    assert failure["approved_for_automatic_merge"] is False

    html = (SHOWCASE / "index.html").read_text(encoding="utf-8")
    js = (SHOWCASE / "app.js").read_text(encoding="utf-8")
    assert "<title>CodeGuardian" in html
    assert "rc3-isolated/review-rewrapped.json" in js
    assert "rc3-isolated/verification.json" in js
    assert "live-ollama-replay.json" in js
    assert "live-proof/proof.json" in js
    print("Showcase evidence verified: pinned commits, provenance, log SHA-256, positive and negative cases.")


if __name__ == "__main__":
    main()
