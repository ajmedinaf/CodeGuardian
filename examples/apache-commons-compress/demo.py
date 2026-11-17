#!/usr/bin/env python3
"""Reproduce the Apache Commons Compress CodeGuardian case without modifying upstream.

Commands:
  verify  Audit archived Jenkins #5/#7 evidence (fully offline).
  scan    Re-run the current CodeGuardian CLI against a genuine archived Sonar issue.
  prove   Compile and run any matching existing JUnit tests for model proposals,
          using an isolated local clone of the exact Apache revision.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile


HERE = Path(__file__).resolve().parent
EVIDENCE = HERE / "evidence"
PROJECT = "codeguardian_commons_compress_local_e2e"
APACHE_SHA = "852d9c23b94127feafc1649d9c7f13d4df338845"
SONAR_KEY = "4bfd80cc-c062-4002-9f2f-5b5c14c33ad0"
JAVA_PATH = "src/main/java/org/apache/commons/compress/harmony/pack200/ClassBands.java"
REPO_ROOT = HERE.parent.parent


def minimal_child_environment():
    """Give Git/Maven a toolchain and temp directory, never ambient credentials."""
    allowed = {
        "PATH", "PATHEXT", "SYSTEMROOT", "WINDIR", "COMSPEC", "TEMP", "TMP",
        "TMPDIR", "USERPROFILE", "HOME", "APPDATA", "LOCALAPPDATA",
        "JAVA_HOME", "MAVEN_HOME", "M2_HOME", "LANG", "LC_ALL",
        "NUMBER_OF_PROCESSORS", "PROGRAMFILES", "PROGRAMFILES(X86)",
        "PROGRAMW6432",
    }
    return {key: value for key, value in os.environ.items() if key.upper() in allowed}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def load_json(path):
    with path.open("r", encoding="utf-8") as stream:
        return json.load(stream)


def hash_bytes(data):
    return hashlib.sha256(data).hexdigest()


def sha256(path):
    return hash_bytes(path.read_bytes())


def command(argv, cwd, timeout=30, output=None, env=None):
    args = [str(part) for part in argv]
    if env is None:
        env = minimal_child_environment()
    if output is None:
        result = subprocess.run(
            args, cwd=str(cwd), capture_output=True, text=True,
            errors="replace", timeout=timeout, env=env, check=False,
        )
        if result.returncode:
            raise RuntimeError(
                "{} failed (exit {}): {}".format(
                    args[0], result.returncode, (result.stderr or result.stdout)[-1800:]
                )
            )
        return result.stdout.strip()
    with output.open("w", encoding="utf-8") as stream:
        result = subprocess.run(
            args, cwd=str(cwd), stdout=stream, stderr=subprocess.STDOUT,
            timeout=timeout, env=env, check=False,
        )
    return result.returncode


def check_archives():
    """Check cross-artifact invariants; archived files are not signed attestations."""
    five = EVIDENCE / "build-5"
    seven = EVIDENCE / "build-7"
    p5, p7 = (load_json(path / "provenance.json") for path in (five, seven))
    j5, j7 = (load_json(path / "jenkins-build-api.json") for path in (five, seven))
    c5, c7 = (load_json(path / "sonar-ce-task.json") for path in (five, seven))
    r5, r7 = (load_json(path / "codeguardian-results.json") for path in (five, seven))
    v5 = load_json(five / "model-patch-verification.json")
    v7 = load_json(seven / "model-patch-verification.json")
    progress = load_json(seven / "review-summary.json")
    selection = load_json(five / "sonar-review-selection.json")
    manifest = load_json(seven / "compiled-patches/manifest.json")

    for n, p, j, c, r, folder in (
        (5, p5, j5, c5, r5, five), (7, p7, j7, c7, r7, seven)
    ):
        require(str(j["number"]) == str(n), "Jenkins number mismatch in build {}".format(n))
        require(str(p["jenkins_build_number"]) == str(n), "Provenance build mismatch")
        require(p["apache_observed_sha"] == APACHE_SHA, "Unexpected Apache source revision")
        require(p["apache_expected_sha"] == APACHE_SHA, "Unexpected expected revision")
        require((folder / "apache-commit.txt").read_text().strip() == APACHE_SHA,
                "Apache commit file mismatch")
        require(p["sonarqube_project_key"] == PROJECT, "Wrong Sonar project")
        require(p["sonarqube_unresolved_issues"] == 501, "Recorded Sonar total differs")
        require(p["sonarqube_java_issues_exported"] == 398, "Recorded Java total differs")
        require(r["head_commit"] == APACHE_SHA, "Review source revision mismatch")
        require(r["project_key"] == PROJECT, "Review project mismatch")
        require(p["sonarqube_ce"]["status"] == "SUCCESS", "Sonar CE was not successful")
        require(c.get("task", {}).get("status") == "SUCCESS", "CE task archive differs")

    require(j5["result"] == "SUCCESS", "Build #5 did not succeed")
    require(j7["result"] == "UNSTABLE", "Build #7 unexpectedly marked successful")
    issue = selection["issues"]
    require(len(issue) == 1, "The replay must contain one real selected issue")
    require(issue[0]["key"] == SONAR_KEY and issue[0]["rule"] == "java:S9354",
            "Sonar identity changed")
    require(issue[0]["line"] == 845 and issue[0]["component"].endswith(JAVA_PATH),
            "Sonar source location changed")
    require(selection["export_metadata"]["api_endpoint"] == "/api/issues/search",
            "The archived selection has no Sonar API provenance")
    require(selection["export_metadata"]["review_limit"] == 1,
            "Build #5 was a single-issue review")
    require(r5["summary"]["total_suggestions"] == 1, "Build #5 suggestion count differs")
    require(len(r5["suggestions"]) == 1, "Build #5 suggestion list differs")
    suggestion = r5["suggestions"][0]
    require(suggestion["sonar_key"] == SONAR_KEY and suggestion["file"] == JAVA_PATH,
            "Build #5 proposal is not linked to the Sonar issue")
    require("Integer.compare" in suggestion["proposed_code"],
            "Build #5 proposed replacement differs")
    require(v5["sonar_key"] == SONAR_KEY and v5["maven_build_success"],
            "Build #5 compilation proof differs")
    require(v5["tests_executed"] is False, "Build #5 was not a JUnit execution")
    require(v5["source_restored_byte_for_byte"] is True,
            "Build #5 does not prove source restoration")
    require(v5["sha256_before"] == v5["sha256_after_undo"],
            "Build #5 restored source hash differs")

    expected = {
        "eligible_count": 398, "attempted_count": 35, "success_count": 28,
        "failed_count": 7, "remaining_count": 363,
        "validated_suggestions_count": 6,
    }
    for field, value in expected.items():
        require(progress[field] == value, "Build #7 {} differs".format(field))
    require(progress["attempted_count"] + progress["remaining_count"] == 398,
            "Build #7 queue arithmetic differs")
    require(len(r7["suggestions"]) == 6, "Build #7 proposals were miscounted")
    keys = {entry["sonar_key"] for entry in r7["suggestions"]}
    require(keys == set(progress["accepted_sonar_keys"]), "Build #7 accepted keys differ")
    require(manifest["accepted_count"] == 6 and manifest["independently_compiled_count"] == 4,
            "Compiled patch manifest totals differ")
    require(manifest["rejected_or_unverified_count"] == 2,
            "Build #7 rejection count differs")
    require(len(manifest["patches"]) == 4, "Missing independently compiled diffs")
    original_summary = v7["summary"]
    require(original_summary["accepted_count"] == 6 and
            original_summary["compiled_count"] == 4 and
            original_summary["failed_count"] == 2 and
            original_summary["restored_count"] == 6,
            "Build #7 original compile/restore results differ")
    original_attempts = v7["verifications"]
    require(len(original_attempts) == 6 and
            {item["sonar_key"] for item in original_attempts} == keys,
            "Build #7 original attempted patch set differs")
    require(all(item["source_restored_byte_for_byte"] for item in original_attempts),
            "Build #7 did not restore every proposed patch")
    for item in manifest["patches"]:
        patch_file = seven / "compiled-patches" / item["file"]
        require(patch_file.is_file(), "Missing archived diff {}".format(item["file"]))
        require(sha256(patch_file) == item["sha256"],
                "Compiled diff SHA-256 mismatch: {}".format(item["file"]))
        require(item["sonar_key"] in keys, "Compiled diff lacks accepted Sonar key")
        require(item["source_restored_byte_for_byte"], "A source was not restored")

    # This is a post-build check, not a stage of Jenkins #7.
    post_path = seven / "post-build-functional-validation"
    post = load_json(post_path / "model-patch-verification.json")
    require(post_path.joinpath("baseline-focused-maven.log").is_file(),
            "Missing original-source JUnit baseline log")
    baseline = (post_path / "baseline-focused-maven.log").read_text(
        encoding="utf-8", errors="replace"
    )
    require("BUILD SUCCESS" in baseline, "Original-source JUnit baseline failed")
    totals = re.findall(
        r"Tests run:\s*(\d+),\s*Failures:\s*(\d+),\s*Errors:\s*(\d+)",
        baseline
    )
    require(totals and tuple(map(int, totals[-1])) == (93, 0, 0),
            "The archived JUnit baseline is not 93 passing tests")
    require(manifest["post_build_junit_failed_patches"] == 3,
            "Independent JUnit failures are not represented")
    require(manifest["post_build_junit_passed_patches"] == 0,
            "No compiled proposal passed matching JUnit")
    post_summary = post["summary"]
    require(post_summary["compiled_count"] == 4 and
            post_summary["unit_test_failed_count"] == 3 and
            post_summary["unit_test_passed_count"] == 0 and
            post_summary["unit_test_executed_count"] == 3 and
            post_summary["restored_count"] == 6,
            "Independent post-build JUnit totals differ")
    post_attempts = post["verifications"]
    require(len(post_attempts) == 6 and
            {item["sonar_key"] for item in post_attempts} == keys,
            "Independent JUnit audit proposal set differs")
    require(all(item["source_restored_byte_for_byte"] for item in post_attempts),
            "Independent JUnit audit did not restore all source files")

    # Separate 17 November replay: actual new model call and actual Maven run.
    # It does NOT extend the historical Jenkins #5/#7 metrics.
    replay = load_json(EVIDENCE / "live-ollama-replay.json")
    live_proof = load_json(EVIDENCE / "live-proof/proof.json")
    require(replay["source"] == "offline_archived_sonar_snapshot" and
            replay["source_snapshot_sha256"] ==
            sha256(five / "sonar-review-selection.json"),
            "Live replay is not linked to the archived Sonar finding")
    require(replay["commit"] == APACHE_SHA and replay["project"] == PROJECT,
            "Live replay was performed against another source")
    require(replay["summary"]["attempted"] == 1 and
            replay["summary"]["suggestions"] == 1 and
            replay["summary"]["rejected"] == 0,
            "Live replay totals differ")
    require(len(replay["suggestions"]) == 1 and
            replay["suggestions"][0]["sonar_key"] == SONAR_KEY and
            replay["suggestions"][0]["static_validation"] == "passed",
            "Live proposal did not pass the recorded static checks")
    require(replay["compilation_executed"] is False and
            replay["deployment_authorized"] is False,
            "Read-only CodeGuardian output was mislabeled")
    proof_items = live_proof["proposals"]
    require(live_proof["apache_commit"] == APACHE_SHA and len(proof_items) == 1,
            "Independent live proof refers to another revision")
    proof = proof_items[0]
    require(proof["sonar_key"] == SONAR_KEY and
            proof["status"] == "COMPILE_FAILED" and
            proof["maven_exit_code"] != 0 and
            proof["source_restored_byte_for_byte"] is True,
            "Maven gate or restoration result differs")
    require(proof["sha256_before"] == v5["sha256_before"],
            "Independent source baseline hash differs from Jenkins #5")
    require(live_proof["upstream_modified"] is False and
            live_proof["approved_for_automatic_merge"] is False,
            "Live proof did not preserve the release gate")
    compile_log = (EVIDENCE / "live-proof/patch-001-compile.log").read_text(
        encoding="utf-8", errors="replace"
    )
    require("BUILD FAILURE" in compile_log and
            "incompatible types" in compile_log and
            "ClassBands.java:[845" in compile_log,
            "Maven log does not substantiate the recorded compilation failure")

    # Positive control: the historical Integer.compare patch independently
    # compiled and passed Apache's full Maven suite as unprivileged UID 1000.
    positive_dir = EVIDENCE / "historical5-full-proof-nonroot"
    positive = load_json(positive_dir / "proof.json")
    require(positive["apache_commit"] == APACHE_SHA and
            positive["upstream_modified"] is False and
            positive["approved_for_automatic_merge"] is False,
            "Positive control is not attached to the pinned source")
    require(len(positive["proposals"]) == 1,
            "Positive control has an unexpected proposal count")
    confirmed = positive["proposals"][0]
    require(confirmed["sonar_key"] == SONAR_KEY and
            confirmed["status"] == "JUNIT_PASS" and
            confirmed["maven_exit_code"] == 0 and
            confirmed["junit_exit_code"] == 0 and
            confirmed["junit_scope"] == "full_suite" and
            confirmed["junit_executed"] is True and
            confirmed["source_restored_byte_for_byte"] is True,
            "Historical patch did not pass the new full-suite control")
    require(confirmed["sha256_before"] == v5["sha256_before"] and
            confirmed["sha256_patched"] == v5["sha256_patched"],
            "Positive control source hashes differ from Jenkins #5")
    require(confirmed["reported_junit_tests"] == 4132 and
            confirmed["reported_junit_failures"] == 0 and
            confirmed["reported_junit_errors"] == 0,
            "Positive control Surefire totals differ")
    positive_compile = (positive_dir / "patch-001-compile.log").read_text(
        encoding="utf-8", errors="replace"
    )
    positive_junit = (positive_dir / "patch-001-junit.log").read_text(
        encoding="utf-8", errors="replace"
    )
    require("BUILD SUCCESS" in positive_compile and "BUILD SUCCESS" in positive_junit,
            "Positive control Maven logs do not report successful builds")
    full_suite = re.findall(
        r"Tests run:\s*(\d+),\s*Failures:\s*(\d+),\s*Errors:\s*(\d+),\s*Skipped:\s*(\d+)",
        positive_junit
    )
    require(full_suite and tuple(map(int, full_suite[-1])) == (4132, 0, 0, 29),
            "Positive control full-suite log totals differ")

    return {
        "status": "ARCHIVED_EVIDENCE_CONSISTENT",
        "provenance": "Original local Jenkins/SonarQube/Ollama archives; unsigned copies",
        "apache_commit": APACHE_SHA,
        "jenkins_5": {
            "result": "SUCCESS", "sonar_unresolved": 501, "java_issues": 398,
            "reviewed": 1, "accepted": 1, "compiled": 1,
            "junit_executed": False, "source_restored": True
        },
        "jenkins_7": {
            "result": "UNSTABLE", "sonar_unresolved": 501, "java_issues": 398,
            "attempted": 35, "completed": 28, "failed_reviews": 7,
            "pending": 363, "accepted": 6, "compiled": 4,
            "compile_failed": 2, "sources_restored": 6
        },
        "post_build_junit_audit": {
            "independent_of_jenkins_7": True,
            "compiled_patches_failing_existing_tests": 3,
            "compiled_patches_without_matching_test": 1,
            "functional_patches_proven": 0,
            "original_source_baseline": "93 JUnit tests, 0 failures, 0 errors"
        },
        "separate_live_replay": {
            "source": "original Sonar API finding reused for new Ollama inference",
            "reviewed": 1, "static_suggestions": 1,
            "maven_compile_failed": 1, "upstream_modified": False,
            "deployment_authorized": False
        },
        "separate_full_suite_positive_control": {
            "historical_patch": "Integer.compare",
            "maven_compile": "SUCCESS", "maven_test": "SUCCESS",
            "tests_reported": 4132, "skipped": 29,
            "failures": 0, "errors": 0,
            "source_restored": True, "automatic_merge_approved": False
        }
    }


def checkout(path):
    path = path.expanduser().resolve()
    require((path / ".git").exists(), "Provide an actual Apache Commons Compress Git checkout")
    actual = command(["git", "rev-parse", "HEAD"], path)
    require(actual == APACHE_SHA, "Wrong Apache revision: {}".format(actual))
    require(command(["git", "status", "--porcelain"], path) == "",
            "The Apache checkout must be clean")
    require((path / JAVA_PATH).is_file(), "Apache source file missing")
    return path


def commercial_verify(args):
    """Revalidate a genuine historical model patch with the rc3 isolated worker.

    The historical one-line suggestion is rewrapped as a full-method candidate
    without any new model inference. Provenance remains explicit in the JSON.
    """
    check_archives()
    apache = checkout(Path(args.apache_repo))
    from codeguardian.service import atomic_json, safe_source, validate_change, git_commit
    from codeguardian.verify import verify

    historical = load_json(EVIDENCE / "build-5/codeguardian-results.json")["suggestions"][0]
    source = safe_source(apache, historical["file"], historical["line"], scope="function")
    require(source["original"].count(historical["original_code"]) == 1,
            "Historical model proposal does not uniquely match the function")
    replacement = source["original"].replace(
        historical["original_code"], historical["proposed_code"], 1
    )
    change = validate_change(source, replacement)
    report = {
        "schema_version": 1, "product": "CodeGuardian", "mode": "review_only",
        "repository": apache.name, "commit": git_commit(apache), "project": PROJECT,
        "source": "historical_jenkins5_model_proposal_rewrapped_rc3_not_new_inference",
        "changes_applied": False, "deployment_authorized": False,
        "compilation_executed": False, "tests_executed": False,
        "suggestions": [{
            "id": "historical-jenkins5-rewrapped", "sonar_key": SONAR_KEY,
            "file": source["file"], "line": source["line"], "rule": "java:S9354",
            "scope_kind": source["scope_kind"], "start_line": source["start_line"],
            "end_line": source["end_line"], "original_code": source["original"],
            "source_sha256": source["sha256"],
            "provenance": "historical_model_code_from_build-5_record",
            **change,
        }]
    }
    output = Path(args.out).expanduser().resolve()
    require(not output.is_relative_to(apache),
            "Commercial proof output must be outside the original Apache checkout")
    output.mkdir(parents=True, exist_ok=True)
    review_path = output / "review-rewrapped.json"
    atomic_json(review_path, report)
    proof = verify(
        repository=apache, report_path=review_path, output=output / "verification.json",
        language="java", image=args.image, timeout=args.timeout,
        maven_cache_volume=args.maven_cache_volume, max_candidates=1,
    )
    print(json.dumps({"status": proof["status"], "proof": str(output / "verification.json"),
                      "original_checkout_modified": False,
                      "new_model_inference": False}, indent=2))
    return 0 if proof["status"] == "VALIDATED" else 2


def run_scan(args):
    check_archives()
    apache = checkout(Path(args.apache_repo))
    output = Path(args.out).expanduser().resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    source = load_json(EVIDENCE / "build-5/codeguardian-results.json")["suggestions"][0]
    text = (apache / source["file"]).read_text(encoding="utf-8")
    require(text.count(source["original_code"]) == 1,
            "Recorded ClassBands.java source snippet no longer matches checkout")
    local_env = minimal_child_environment()
    package = REPO_ROOT / "codeguardian-core"
    if package.is_dir():
        local_env["PYTHONPATH"] = str(package) + os.pathsep + local_env.get("PYTHONPATH", "")
    argv = [
        sys.executable, "-m", "codeguardian",
        "--repository", str(apache),
        "--project", PROJECT, "--output", str(output),
        "--provider", "ollama", "--model", args.model,
        "--issues-file", str(EVIDENCE / "build-5/sonar-review-selection.json"),
        "--issue-key", SONAR_KEY, "--timeout", str(args.timeout)
    ]
    if args.ollama_url:
        argv.extend(["--ollama-url", args.ollama_url])
    print("Running actual CodeGuardian inference against one archived SonarQube finding...",
          flush=True)
    result_code = subprocess.run(argv, cwd=str(REPO_ROOT), env=local_env, check=False).returncode
    require(result_code in (0, 2) and output.is_file(),
            "CodeGuardian failed before writing a valid report (exit {})".format(result_code))
    result = load_json(output)
    for item in result.get("suggestions", []):
        require(item.get("sonar_key") == SONAR_KEY, "Model output contains unrelated Sonar key")
    print(json.dumps({
        "status": "LIVE_MODEL_REPLAY_COMPLETED" if result_code == 0 else "REPLAY_HAS_REJECTIONS",
        "source": "Archived real SonarQube finding from Jenkins #5; new Ollama inference",
        "result": str(output),
        "suggestions": len(result.get("suggestions", [])),
        "rejections": len(result.get("rejections", []))
    }, indent=2))
    return result_code


def focused_test_name(clone, java_file):
    relative = java_file[len("src/main/java/"):]
    candidate = clone / "src/test/java" / relative
    candidate = candidate.with_name(candidate.stem + "Test.java")
    return candidate.stem if candidate.is_file() else None


def prove(args):
    check_archives()
    apache = checkout(Path(args.apache_repo))
    source_path = Path(args.results).expanduser().resolve()
    source = load_json(source_path)
    require(isinstance(source.get("suggestions"), list), "Results have no suggestions list")
    output = Path(args.out).expanduser().resolve()
    output.mkdir(parents=True, exist_ok=True)
    checks = []
    with tempfile.TemporaryDirectory(prefix="codeguardian-apache-") as temporary:
        clone = Path(temporary) / "apache"
        command(["git", "clone", "--quiet", "--no-hardlinks", str(apache), str(clone)],
                Path(temporary), timeout=args.timeout)
        command(["git", "checkout", "--quiet", "--detach", APACHE_SHA], clone)
        for index, item in enumerate(source["suggestions"], start=1):
            result = {"index": index, "sonar_key": item.get("sonar_key"),
                      "status": "INVALID_PROPOSAL", "junit_executed": False}
            checks.append(result)
            path = item.get("file")
            old = item.get("original_code")
            new = item.get("proposed_code")
            if not all(isinstance(x, str) and x for x in (path, old, new)):
                result["reason"] = "Missing file or source snippet"
                continue
            if not path.startswith("src/main/java/") or ".." in Path(path).parts:
                result["reason"] = "Source path outside Java main tree"
                continue
            target = (clone / path).resolve()
            if os.path.commonpath([str(clone.resolve()), str(target)]) != str(clone.resolve()):
                result["reason"] = "Source path escapes checkout"
                continue
            if not target.is_file():
                result["reason"] = "Source file missing"
                continue
            before = target.read_bytes()
            if item.get("source_sha256") and item["source_sha256"] != hash_bytes(before):
                result["reason"] = "Source SHA-256 differs from the reviewed commit contents"
                continue
            # New reports include a Git-anchored source interval; do not locate
            # function-sized replacements by an ambiguous text search.
            first, last = item.get("start_line"), item.get("end_line")
            if first is not None or last is not None:
                try:
                    lines = before.decode("utf-8").splitlines(keepends=True)
                    require(type(first) is int and type(last) is int and
                            1 <= first <= last <= len(lines), "Invalid source interval")
                    actual = "\n".join(part.rstrip("\r\n") for part in lines[first - 1:last])
                    require(old == actual, "Original interval differs from reviewed source")
                    normalized = new.replace("\r\n", "\n").rstrip("\n")
                    require("\r" not in normalized and old != normalized,
                            "Invalid or unchanged replacement")
                    original_span = lines[first - 1:last]
                    endings = {"\r\n" if s.endswith("\r\n") else "\n"
                               for s in original_span if s.endswith("\n")}
                    require(len(endings) <= 1, "Mixed source line endings")
                    newline = next(iter(endings), "\n")
                    final_ending = ("\r\n" if original_span[-1].endswith("\r\n") else
                                    "\n" if original_span[-1].endswith("\n") else "")
                    chunks = normalized.split("\n")
                    lines[first - 1:last] = [
                        part + (final_ending if i == len(chunks) - 1 else newline)
                        for i, part in enumerate(chunks)
                    ]
                    patched_bytes = "".join(lines).encode("utf-8")
                    require(not item.get("patched_sha256") or
                            hash_bytes(patched_bytes) == item["patched_sha256"],
                            "Proposed patch hash mismatch")
                except (ValueError, UnicodeError) as exc:
                    result["reason"] = str(exc)
                    continue
            else:
                # Read-only historical Jenkins reports lacked source intervals.
                old_bytes = old.encode("utf-8")
                new_bytes = new.encode("utf-8")
                if old_bytes == new_bytes or before.count(old_bytes) != 1:
                    result["reason"] = "Original fragment missing, duplicated, or unchanged"
                    continue
                patched_bytes = before.replace(old_bytes, new_bytes, 1)
            result["file"] = path
            result["sha256_before"] = hash_bytes(before)
            try:
                target.write_bytes(patched_bytes)
                result["sha256_patched"] = sha256(target)
                log = output / "patch-{:03d}-compile.log".format(index)
                result["compile_log"] = str(log)
                try:
                    # Clean between model proposals: stale class files from an
                    # earlier proposal must never influence the next verdict.
                    code = command(["mvn", "-B", "-ntp", "clean", "-DskipTests", "test-compile"],
                                   clone, timeout=args.timeout, output=log)
                    result["maven_exit_code"] = code
                    if code:
                        result["status"] = "COMPILE_FAILED"
                    else:
                        test = focused_test_name(clone, path)
                        if not test and not args.full_suite:
                            result["status"] = "COMPILED_WITHOUT_MATCHING_JUNIT"
                        else:
                            testlog = output / "patch-{:03d}-junit.log".format(index)
                            result["junit_scope"] = "matching_class" if test else "full_suite"
                            if test:
                                result["junit_test_class"] = test
                            result["junit_log"] = str(testlog)
                            test_args = (["mvn", "-B", "-ntp", "-Dtest=" + test, "test"]
                                         if test else ["mvn", "-B", "-ntp", "test"])
                            code = command(test_args,
                                           clone, timeout=args.timeout, output=testlog)
                            result["junit_exit_code"] = code
                            log_text = testlog.read_text(encoding="utf-8", errors="replace")
                            totals = re.findall(
                                r"Tests run:\s*(\d+),\s*Failures:\s*(\d+),\s*Errors:\s*(\d+)",
                                log_text
                            )
                            last = tuple(map(int, totals[-1])) if totals else (0, 0, 0)
                            result["reported_junit_tests"] = last[0]
                            result["reported_junit_failures"] = last[1]
                            result["reported_junit_errors"] = last[2]
                            result["junit_executed"] = last[0] > 0
                            result["status"] = (
                                "JUNIT_PASS" if code == 0 and last[0] > 0 and
                                last[1] == 0 and last[2] == 0 else "JUNIT_FAILED"
                            )
                except (OSError, subprocess.TimeoutExpired) as exc:
                    result["status"] = "VERIFICATION_ERROR"
                    result["reason"] = str(exc)
            finally:
                target.write_bytes(before)
                require(sha256(target) == result["sha256_before"],
                        "Temporary source did not restore exactly")
                result["source_restored_byte_for_byte"] = True
                require(command(["git", "status", "--porcelain"], clone) == "",
                        "Isolated clone is dirty after restoring original source")
    report = {
        "kind": "independent_live_patch_verification",
        "apache_commit": APACHE_SHA,
        "source_results": str(source_path),
        "upstream_modified": False,
        "proposals": checks,
        "approved_for_automatic_merge": False
    }
    destination = output / "proof.json"
    destination.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"proof": str(destination), "checks": [
        {"sonar_key": item.get("sonar_key"), "status": item["status"]} for item in checks
    ]}, indent=2))
    return 0 if checks and all(item["status"] == "JUNIT_PASS" for item in checks) else 2


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    subs = parser.add_subparsers(dest="action", required=True)
    subs.add_parser("verify", help="Audit historical Jenkins/Sonar/JUnit proof offline")
    scan = subs.add_parser("scan", help="Run fresh Ollama inference using real archived Sonar issue")
    scan.add_argument("--apache-repo", required=True)
    scan.add_argument("--out", required=True)
    scan.add_argument("--model", default="qwen2.5-coder:3b")
    scan.add_argument("--ollama-url")
    scan.add_argument("--timeout", type=float, default=120.0)
    check = subs.add_parser("prove", help="Compile and run matching JUnit in an isolated local clone")
    check.add_argument("--apache-repo", required=True)
    check.add_argument("--results", required=True)
    check.add_argument("--out", required=True)
    check.add_argument("--timeout", type=int, default=600)
    check.add_argument("--full-suite", action="store_true",
                       help="Run all Maven JUnit tests if no matching test class exists")
    commercial = subs.add_parser(
        "commercial-verify",
        help="Run rc3 isolated Docker baseline + full JUnit on the historical Jenkins #5 model proposal",
    )
    commercial.add_argument("--apache-repo", required=True)
    commercial.add_argument("--out", required=True)
    commercial.add_argument("--image", default="maven:3.9-eclipse-temurin-21")
    commercial.add_argument("--maven-cache-volume", help="Curated offline Maven dependencies only")
    commercial.add_argument("--timeout", type=int, default=600)
    args = parser.parse_args()
    try:
        if args.action == "verify":
            print(json.dumps(check_archives(), indent=2))
            return 0
        if args.action == "scan":
            return run_scan(args)
        if args.action == "commercial-verify":
            return commercial_verify(args)
        return prove(args)
    except (ValueError, RuntimeError, OSError, subprocess.CalledProcessError) as exc:
        print("ERROR: {}".format(exc), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
