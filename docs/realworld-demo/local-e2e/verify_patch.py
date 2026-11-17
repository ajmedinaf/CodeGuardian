#!/usr/bin/env python3
"""Verify each accepted CodeGuardian patch against Maven, then undo it.

Each model suggestion has its own production apply/undo transaction, compiler
result, diff, SHA-256 checks and archived Maven log. A failed patch does not
prevent verification of the next one if the original source was restored.
"""

import argparse
from datetime import datetime, timezone
import difflib
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys


MAVEN_TIMEOUT_SECONDS = 420


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _cli_operations():
    # In Jenkins this script lives under agent/local_e2e; in the source tree
    # it lives under docs/realworld-demo/local-e2e.
    for parent in Path(__file__).resolve().parents:
        candidate = parent / "codeguardian-core"
        if (candidate / "tools" / "codeguardian_cli.py").is_file():
            sys.path.insert(0, str(candidate))
            from tools.codeguardian_cli import apply_suggestions, undo_suggestions
            return apply_suggestions, undo_suggestions
    raise RuntimeError("Cannot locate production CodeGuardian apply/undo operations")


def _text(value) -> str:
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return str(value or "")


def _log_for(maven_log: Path, index: int) -> Path:
    if index == 1:
        return maven_log
    return maven_log.with_name(f"{maven_log.stem}-{index:03d}{maven_log.suffix}")


def _focused_test_class(repo: Path, source: str) -> str | None:
    """Use a test matching the modified production class when it exists."""
    if not source.startswith("src/main/java/") or not source.endswith(".java"):
        return None
    relative = source[len("src/main/java/"):]
    test_path = repo / "src" / "test" / "java" / relative
    test_path = test_path.with_name(test_path.stem + "Test.java")
    return test_path.stem if test_path.is_file() else None


def _run_focused_tests(repo: Path, item: dict, log: Path) -> None:
    """Fail closed: a successful Maven exit alone is not evidence tests ran."""
    test_class = _focused_test_class(repo, item["file"])
    if test_class is None:
        item["tests_reason"] = "no_matching_test_class"
        return
    test_log = log.with_name(log.stem + "-tests" + log.suffix)
    item["test_log"] = test_log.name
    item["test_class"] = test_class
    try:
        result = subprocess.run(
            ["mvn", "-B", "-ntp", "-Dtest=" + test_class, "test"],
            cwd=repo, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, errors="replace", timeout=MAVEN_TIMEOUT_SECONDS,
            check=False,
        )
        output = _text(result.stdout)
        item["maven_test_exit_code"] = result.returncode
        # Maven Surefire's executed-test summary, not a stale report on disk.
        summaries = re.findall(r"Tests run:\s*(\d+)", output)
        executed = sum(int(value) for value in summaries)
        item["tests_executed"] = executed > 0
        item["test_count_reported"] = executed
        item["tests_passed"] = result.returncode == 0 and executed > 0
        if not item["tests_passed"]:
            item["status"] = "TEST_FAILED"
            if executed == 0:
                item["tests_reason"] = "maven_did_not_report_executed_tests"
        test_log.write_text(output, encoding="utf-8")
    except subprocess.TimeoutExpired as exc:
        item["status"] = "TEST_FAILED"
        item["tests_passed"] = False
        item["tests_reason"] = "maven_test_timeout"
        test_log.write_text(_text(exc.stdout) + "\nTest execution timed out\n", encoding="utf-8")
    except OSError as exc:
        item["status"] = "TEST_FAILED"
        item["tests_passed"] = False
        item["tests_reason"] = type(exc).__name__
        test_log.write_text("Test execution could not start: " + type(exc).__name__ + "\n", encoding="utf-8")


def _verified_patch(repo: Path, suggestion: dict, context: dict, log: Path,
                    apply_suggestions, undo_suggestions,
                    run_tests: bool = False) -> tuple[dict, bool]:
    """Return one attempt and whether a failed restoration makes continuation unsafe."""
    item = {
        "suggestion_id": suggestion.get("id") if isinstance(suggestion, dict) else None,
        "sonar_key": suggestion.get("sonar_key") if isinstance(suggestion, dict) else None,
        "file": suggestion.get("file") if isinstance(suggestion, dict) else None,
        "line": suggestion.get("line") if isinstance(suggestion, dict) else None,
        "status": "NOT_VERIFIED",
        "maven_log": log.name,
        "maven_build_success": False,
        "tests_executed": False,
    }
    target = None
    before = None
    applied = None
    undo_needed = False
    undo_success = False
    log_content = "Maven not invoked.\n"
    stop = False

    try:
        if not isinstance(suggestion, dict) or not isinstance(suggestion.get("file"), str):
            raise ValueError("Invalid suggestion or file field")
        target = (repo / suggestion["file"]).resolve()
        if repo not in target.parents or not target.is_file():
            raise ValueError("Invalid suggestion path outside the source checkout or missing file")
        item["file"] = target.relative_to(repo).as_posix()
        before = target.read_bytes()
        original = before.decode("utf-8")
        item["sha256_before"] = hashlib.sha256(before).hexdigest()

        applied = apply_suggestions([suggestion], repo, context)
        item["apply_result"] = applied
        transaction = (applied.get("results") or [{}])[0]
        if applied.get("applied") != 1 or transaction.get("message") != "applied":
            item["status"] = "APPLY_FAILED"
            item["error"] = transaction.get("message", "CodeGuardian did not apply a new transaction")
        else:
            undo_needed = True
            patched_bytes = target.read_bytes()
            item["sha256_patched"] = hashlib.sha256(patched_bytes).hexdigest()
            patched = patched_bytes.decode("utf-8")
            item["unified_diff"] = "".join(difflib.unified_diff(
                original.splitlines(keepends=True),
                patched.splitlines(keepends=True),
                fromfile="a/" + item["file"],
                tofile="b/" + item["file"],
            ))
            if patched_bytes == before or not item["unified_diff"]:
                item["status"] = "APPLY_FAILED"
                item["error"] = "CodeGuardian returned applied but source did not change"
            else:
                try:
                    compile_result = subprocess.run(
                        ["mvn", "-B", "-ntp", "-DskipTests", "test-compile"],
                        cwd=repo, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                        text=True, errors="replace", timeout=MAVEN_TIMEOUT_SECONDS,
                        check=False,
                    )
                    log_content = _text(compile_result.stdout)
                    item["maven_exit_code"] = compile_result.returncode
                    item["maven_build_success"] = compile_result.returncode == 0
                    item["status"] = "COMPILED" if item["maven_build_success"] else "COMPILE_FAILED"
                    if item["maven_build_success"] and run_tests:
                        _run_focused_tests(repo, item, log)
                except subprocess.TimeoutExpired as exc:
                    item["status"] = "COMPILE_FAILED"
                    item["maven_error"] = f"Maven timed out after {MAVEN_TIMEOUT_SECONDS} seconds"
                    log_content = _text(exc.stdout) + "\n" + item["maven_error"] + "\n"
                except OSError as exc:
                    item["status"] = "COMPILE_FAILED"
                    item["maven_error"] = str(exc)
                    log_content = "Maven execution failed: " + str(exc) + "\n"
    except (ValueError, UnicodeError) as exc:
        item["status"] = "INVALID_SUGGESTION"
        item["error"] = f"{type(exc).__name__}: {exc}"
    except Exception as exc:
        item["status"] = "VERIFICATION_ERROR"
        item["error"] = f"{type(exc).__name__}: {exc}"
    finally:
        if before is not None and target is not None:
            try:
                # Also handle an unexpected partial write by the apply API.
                if target.read_bytes() != before:
                    undo_needed = True
                if undo_needed:
                    undone = undo_suggestions([suggestion], repo)
                    item["undo_result"] = undone
                    outcome = (undone.get("results") or [{}])[0]
                    undo_success = undone.get("applied") == 1 and outcome.get("message") == "undone"
            except Exception as exc:
                item["undo_error"] = f"{type(exc).__name__}: {exc}"
            try:
                item["sha256_after_undo"] = digest(target)
                item["source_restored_byte_for_byte"] = target.read_bytes() == before
            except OSError as exc:
                item["source_restored_byte_for_byte"] = False
                item["undo_error"] = f"{type(exc).__name__}: {exc}"
            if not item["source_restored_byte_for_byte"]:
                item["status"] = "RESTORE_FAILED"
                stop = True
            elif undo_needed and not undo_success:
                item["status"] = "UNDO_FAILED"
                stop = True
        if log_content == "Maven not invoked.\n":
            log_content += "Verification status: " + item["status"] + "\n"
        log.write_text(log_content, encoding="utf-8")

    return item, stop


def _update_summary(report: dict, total: int) -> None:
    attempts = report["verifications"]
    verified = sum(item["status"] == "COMPILED" for item in attempts)
    compiled = sum(item.get("maven_build_success") is True for item in attempts)
    failed = len(attempts) - verified
    remaining = total - len(attempts)
    status_counts = {}
    for item in attempts:
        status = item["status"]
        status_counts[status] = status_counts.get(status, 0) + 1
    report["summary"] = {
        "accepted_count": total,
        "attempted_count": len(attempts),
        "compiled_count": compiled,
        "verified_count": verified,
        "unit_test_passed_count": sum(item.get("tests_passed") is True for item in attempts),
        "unit_test_failed_count": sum(item.get("status") == "TEST_FAILED" for item in attempts),
        "unit_test_executed_count": sum(item.get("tests_executed") is True for item in attempts),
        "failed_count": failed,
        "not_attempted_count": remaining,
        "status_counts": status_counts,
        "maven_invocation_count": sum(
            "maven_exit_code" in item or "maven_error" in item for item in attempts
        ),
        "restored_count": sum(
            item.get("source_restored_byte_for_byte") is True for item in attempts
        ),
    }
    report["source_restored_byte_for_byte"] = all(
        item.get("source_restored_byte_for_byte") is not False for item in attempts
    )
    report["maven_build_success"] = bool(attempts) and compiled == len(attempts)
    report["tests_executed"] = any(item.get("tests_executed") is True for item in attempts)
    report["all_suggestions_verified"] = total > 0 and remaining == 0 and failed == 0
    if not total:
        report["status"] = "NO_VALIDATED_PROPOSAL"
    elif failed == 0:
        report["status"] = "COMPILED"
    else:
        report["status"] = "PARTIAL_FAILURE"
    # Keep the original single-proposal Jenkins/PDF evidence contract readable.
    if total == 1 and attempts:
        report["single_suggestion_status"] = attempts[0]["status"]
        for key in (
            "sonar_key", "suggestion_id", "file", "line", "sha256_before",
            "sha256_patched", "sha256_after_undo", "unified_diff", "maven_exit_code",
            "maven_error", "apply_result", "undo_result", "undo_error", "error",
        ):
            if key in attempts[0]:
                report[key] = attempts[0][key]


def _save_report(report: dict, evidence_file: Path) -> None:
    evidence_file.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n",
                             encoding="utf-8")


def run(repo: Path, results_file: Path, evidence_file: Path, maven_log: Path,
        max_suggestions: int = 0, run_tests: bool = False) -> dict:
    if max_suggestions < 0:
        raise ValueError("max_suggestions must be zero (all) or a positive number")
    repo = repo.resolve()
    evidence_file.parent.mkdir(parents=True, exist_ok=True)
    maven_log.parent.mkdir(parents=True, exist_ok=True)
    data = json.loads(results_file.read_text(encoding="utf-8"))
    suggestions = data.get("suggestions", [])
    if not isinstance(suggestions, list):
        raise ValueError("results.suggestions must be a list")
    report = {
        "schema_version": "1.1",
        "kind": "live_sonar_issue_model_patch_compile_and_undo",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "source_results": results_file.name,
        "suggestion_count": len(suggestions),
        "max_suggestions": max_suggestions,
        "maven_goal": "test-compile",
        "run_focused_tests": run_tests,
        "tests_executed": False,
        "upstream_modified_permanently": False,
        "verifications": [],
    }
    if not suggestions:
        report["note"] = "CodeGuardian did not accept any model-generated patch"
        _update_summary(report, 0)
        _save_report(report, evidence_file)
        return report

    apply_suggestions, undo_suggestions = _cli_operations()
    selected = suggestions[:max_suggestions] if max_suggestions else suggestions
    context = {"project_key": data.get("project_key"), "head_commit": data.get("head_commit")}
    for index, suggestion in enumerate(selected, start=1):
        entry, unsafe = _verified_patch(
            repo, suggestion, context, _log_for(maven_log, index),
            apply_suggestions, undo_suggestions, run_tests,
        )
        entry["index"] = index
        report["verifications"].append(entry)
        if unsafe:
            report["aborted_due_to_restoration_failure"] = True
            report["upstream_modified_permanently"] = not entry.get(
                "source_restored_byte_for_byte", False
            )
        _update_summary(report, len(suggestions))
        _save_report(report, evidence_file)
        if unsafe:
            break
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, required=True)
    parser.add_argument("--results", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--maven-log", type=Path, required=True)
    parser.add_argument("--max-suggestions", type=int, default=0,
                        help="Maximum suggestions to verify; 0 (default) checks all")
    parser.add_argument("--run-focused-tests", action="store_true",
                        help="After a successful compile, run an existing matching Java test class")
    args = parser.parse_args()
    report = run(args.repo, args.results, args.output, args.maven_log,
                 max_suggestions=args.max_suggestions, run_tests=args.run_focused_tests)
    summary = report["summary"]
    print("Model patch verification:", report["status"],
          "| compiled:", summary["compiled_count"],
          "| attempted:", summary["attempted_count"],
          "| accepted:", summary["accepted_count"],
          "| source restored:", report["source_restored_byte_for_byte"])
    return 0 if report["status"] in ("COMPILED", "NO_VALIDATED_PROPOSAL") else 1


if __name__ == "__main__":
    raise SystemExit(main())
