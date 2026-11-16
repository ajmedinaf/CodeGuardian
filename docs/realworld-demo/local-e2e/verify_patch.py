#!/usr/bin/env python3
"""Temporarily apply CodeGuardian's REAL proposed patch, compile Java, then undo.

The upstream checkout is restored byte-for-byte even if Maven fails. The report
records source SHA-256 before/after, the unified diff, compiler exit status and
production CodeGuardian apply/undo results. No change is pushed or committed.
"""

import argparse
from datetime import datetime, timezone
import difflib
import hashlib
import json
from pathlib import Path
import subprocess
import sys


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(repo: Path, results_file: Path, evidence_file: Path, maven_log: Path) -> dict:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "codeguardian-core"))
    from tools.codeguardian_cli import apply_suggestions, undo_suggestions

    data = json.loads(results_file.read_text(encoding="utf-8"))
    suggestions = data.get("suggestions", [])
    report = {
        "schema_version": "1.0",
        "kind": "live_sonar_issue_model_patch_compile_and_undo",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "source_results": str(results_file.name),
        "suggestion_count": len(suggestions),
        "maven_goal": "test-compile",
        "tests_executed": False,
        "upstream_modified_permanently": False,
    }
    if not suggestions:
        report["status"] = "NO_VALIDATED_PROPOSAL"
        report["note"] = "CodeGuardian did not accept any model-generated patch"
        evidence_file.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        return report

    # Keep the demonstration bounded: only the first accepted suggestion is
    # applied and compiled. All model suggestions remain archived in results.
    suggestion = suggestions[0]
    relative = Path(suggestion["file"])
    target = (repo / relative).resolve()
    if repo.resolve() not in target.parents or not target.is_file():
        raise RuntimeError("Invalid suggestion path outside the source checkout")
    original = target.read_text(encoding="utf-8")
    before = digest(target)
    report.update({
        "sonar_key": suggestion.get("sonar_key", ""),
        "suggestion_id": suggestion.get("id", ""),
        "file": relative.as_posix(),
        "line": suggestion.get("line"),
        "sha256_before": before,
    })

    compile_result = None
    applied = {}
    undone = {}
    modified_diff = ""
    try:
        applied = apply_suggestions([suggestion], repo, {
            "project_key": data.get("project_key"),
            "head_commit": data.get("head_commit"),
        })
        if applied.get("applied") != 1:
            report["status"] = "APPLY_FAILED"
            report["apply_result"] = applied
            return report
        modified = target.read_text(encoding="utf-8")
        modified_diff = "".join(difflib.unified_diff(
            original.splitlines(keepends=True),
            modified.splitlines(keepends=True),
            fromfile="a/" + relative.as_posix(),
            tofile="b/" + relative.as_posix(),
        ))
        if not modified_diff:
            raise RuntimeError("An accepted patch produced no source change")
        report["sha256_patched"] = digest(target)
        report["unified_diff"] = modified_diff

        try:
            compile_result = subprocess.run(
                ["mvn", "-B", "-ntp", "-DskipTests", "test-compile"],
                cwd=repo, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                text=True, errors="replace", timeout=420, check=False,
            )
            maven_log.write_text(compile_result.stdout, encoding="utf-8")
            report["maven_exit_code"] = compile_result.returncode
            report["maven_build_success"] = compile_result.returncode == 0
        except subprocess.TimeoutExpired as exc:
            report["maven_build_success"] = False
            report["maven_error"] = "Maven timed out after 420 seconds"
            maven_log.write_text(
                str(exc.stdout or "")[-10000:], encoding="utf-8"
            )
        report["status"] = "COMPILED" if report.get("maven_build_success") else "COMPILE_FAILED"
    finally:
        if applied.get("applied") == 1:
            undone = undo_suggestions([suggestion], repo)
        report["apply_result"] = applied
        report["undo_result"] = undone
        report["sha256_after_undo"] = digest(target)
        report["source_restored_byte_for_byte"] = digest(target) == before
        if not report["source_restored_byte_for_byte"]:
            report["status"] = "RESTORE_FAILED"
        evidence_file.write_text(
            json.dumps(report, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, required=True)
    parser.add_argument("--results", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--maven-log", type=Path, required=True)
    args = parser.parse_args()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    report = run(args.repo.resolve(), args.results.resolve(), args.output.resolve(),
                 args.maven_log.resolve())
    print("Model patch test:", report["status"],
          "source restored:", report.get("source_restored_byte_for_byte"))
    return 0 if report["status"] in ("COMPILED", "NO_VALIDATED_PROPOSAL") else 1


if __name__ == "__main__":
    raise SystemExit(main())
