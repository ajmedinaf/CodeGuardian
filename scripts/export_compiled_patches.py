#!/usr/bin/env python3
"""Export only independently Maven-compiled CodeGuardian proposals as .patch.

This is a packaging step, NOT a second verification. Authentic Sonar issue
keys and the prior apply/compile/undo checks are required. The Apache source
checkout is not modified; patches remain proposals for human review.
"""

import argparse
import hashlib
import json
from pathlib import Path
import re


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def export(folder: Path, output: Path) -> dict:
    source = json.loads((folder / "sonar-issues.json").read_text(encoding="utf-8"))
    results = json.loads((folder / "codeguardian-results.json").read_text(encoding="utf-8"))
    verification = json.loads((folder / "model-patch-verification.json").read_text(encoding="utf-8"))
    if source.get("export_metadata", {}).get("kind") != "live_sonarqube_api_export":
        raise ValueError("Sonar evidence must originate from the real API")
    if verification.get("source_restored_byte_for_byte") is not True:
        raise ValueError("Cannot export patches after an unverified source restoration")
    original = {item["key"]: item for item in source["issues"]}
    accepted = {item["id"]: item for item in results.get("suggestions", [])}
    if verification.get("summary", {}).get("accepted_count") != len(accepted):
        raise ValueError("Accepted-count mismatch; refusing incomplete evidence")
    focused_file = folder / "post-build-functional-validation" / "model-patch-verification.json"
    focused = json.loads(focused_file.read_text(encoding="utf-8")) if focused_file.is_file() else None
    focused_by_id = {}
    if focused is not None:
        originals = verification.get("verifications", [])
        candidates = focused.get("verifications", [])
        if (focused.get("source_restored_byte_for_byte") is not True
                or len(originals) != len(candidates)
                or len(originals) != len(accepted)):
            raise ValueError("Post-build JUnit audit is incomplete or unsafe")
        for original_item, candidate in zip(originals, candidates):
            if not all(original_item.get(k) == candidate.get(k) for k in (
                "suggestion_id", "sonar_key", "file", "sha256_before",
                "sha256_after_undo", "maven_build_success",
            )):
                raise ValueError("Post-build JUnit verification does not match compiled source")
            focused_by_id[candidate["suggestion_id"]] = candidate
    output.mkdir(parents=True, exist_ok=True)
    entries = []
    for item in verification.get("verifications", []):
        if item.get("status") != "COMPILED":
            continue
        if not (item.get("source_restored_byte_for_byte") is True
                and item.get("maven_build_success") is True
                and item.get("sha256_before") == item.get("sha256_after_undo")
                and item.get("sha256_patched") != item.get("sha256_before")):
            raise ValueError("Compiled claim without full Maven/hash validation")
        suggestion = accepted.get(item.get("suggestion_id"))
        sonar_issue = original.get(item.get("sonar_key"))
        if not suggestion or not sonar_issue or suggestion.get("sonar_key") != item.get("sonar_key"):
            raise ValueError("Compiled patch has no matching authentic Sonar key")
        path = sonar_issue["component"].split(":", 1)[-1]
        if suggestion.get("file") != path or item.get("file") != path:
            raise ValueError("Source file is inconsistent with the Sonar API")
        diff = item.get("unified_diff") or ""
        if not diff.startswith("--- a/" + path + "\n+++ b/" + path + "\n"):
            raise ValueError("Diff does not reference the verified source file")
        rule = str(sonar_issue.get("rule", "unknown")).replace(":", "-")
        stem = Path(path).stem
        filename = re.sub(r"[^A-Za-z0-9_.-]+", "-", f"{rule}_{stem}_L{item['line']}_{item['sonar_key'][:8]}") + ".patch"
        destination = output / filename
        content = diff.encode("utf-8")
        if destination.exists() and destination.read_bytes() != content:
            raise ValueError("Existing patch differs: " + filename)
        destination.write_bytes(content)
        later = focused_by_id.get(item["suggestion_id"])
        if later is not None:
            junit_status = (
                "passed_focused_tests" if later.get("tests_passed") is True
                else "failed_existing_tests" if later.get("status") == "TEST_FAILED"
                else "no_matching_test_class" if later.get("tests_reason") == "no_matching_test_class"
                else "not_functionally_verified"
            )
        else:
            junit_status = "not_run"
        entries.append({
            "file": filename, "sha256": sha(content), "sonar_key": item["sonar_key"],
            "rule": sonar_issue["rule"], "java_path": path, "line": item["line"],
            "verification_status": "COMPILED", "maven_test_compile_success": True,
            "tests_executed": later.get("tests_executed", False) if later else False,
            "post_build_junit_status": junit_status,
            "source_restored_byte_for_byte": True,
            "independent_patch_only": True,
        })
    manifest = {
        "kind": "archived_real_sonar_individually_compiled_model_patches",
        "source_folder": folder.name,
        "status": verification.get("status"),
        "accepted_count": len(accepted),
        "independently_compiled_count": len(entries),
        "rejected_or_unverified_count": len(accepted) - len(entries),
        "joint_compatibility_established": False,
        "unit_tests_executed": any(item["tests_executed"] for item in entries),
        "post_build_junit_failed_patches": sum(
            item["post_build_junit_status"] == "failed_existing_tests" for item in entries
        ),
        "post_build_junit_passed_patches": sum(
            item["post_build_junit_status"] == "passed_focused_tests" for item in entries
        ),
        "patches": entries,
    }
    (output / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    (output / "README.md").write_text(
        "# Compiled CodeGuardian proposals (Apache Commons Compress 1.28.0)\n\n"
        "These diffs were generated by the actual LLM in this recorded Jenkins run, "
        "accepted by CodeGuardian, applied **one at a time**, and independently "
        "compiled with `mvn -DskipTests test-compile`. The original upstream files "
        "were restored after each verification.\n\n"
        "**Important:** The .patch files are *individually compiled proposals*, "
        "not automatically applied commits. They have not been tested together "
        "or approved for upstream merging. Some suggestions may fail existing "
        "JUnit tests despite successful compilation; consult each item's "
        "`post_build_junit_status` in the manifest and the separate post-build "
        "audit, if present. **Never deploy a patch with failing JUnit tests.** See "
        "`manifest.json`, `../model-patch-verification.json` and all Maven logs. "
        "Failed proposals are retained in the parent JSON as failures and are not "
        "exported as compiled patches.\n", encoding="utf-8",
    )
    return manifest


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("evidence_folder", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    dest = args.output or args.evidence_folder / "compiled-patches"
    result = export(args.evidence_folder.resolve(), dest.resolve())
    print("Archived verified patches:", result["independently_compiled_count"],
          "/", result["accepted_count"], "accepted; output:", dest)


if __name__ == "__main__":
    main()
