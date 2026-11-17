"""Small standard-library helpers used by the real Apache/Jenkins/Sonar pipeline.

The Sonar token is read only from the environment provided by Jenkins credentials;
no token is serialized into evidence, configuration or command-line arguments.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import subprocess
import sys
import time
from urllib.parse import urlencode
from urllib.request import build_opener

from sonar_real_export import get_json, NoRedirects


def request_json(url: str, query: dict[str, object]) -> dict:
    token = os.environ.get("SONAR_TOKEN", "")
    if not token:
        raise RuntimeError("Missing SONAR_TOKEN injected by Jenkins credentials")
    data, _ = get_json(build_opener(NoRedirects()), url.rstrip("/") + "?" + urlencode(query), token, 30)
    return data


def write_json(filename: str, payload: dict) -> None:
    target = Path(filename)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def wait_ce(args: argparse.Namespace) -> None:
    properties = {}
    for line in Path(args.report_task).read_text(encoding="utf-8").splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            properties[key] = value
    task_id = properties.get("ceTaskId", "")
    if not task_id:
        raise RuntimeError("No SonarQube ceTaskId found in scanner report")
    deadline = time.monotonic() + args.timeout
    while time.monotonic() < deadline:
        payload = request_json(args.sonar_url + "/api/ce/task", {"id": task_id})
        task = payload.get("task", {})
        status = task.get("status", "UNKNOWN")
        if status in ("SUCCESS", "FAILED", "CANCELED"):
            write_json(args.output, payload)
            if status != "SUCCESS":
                raise RuntimeError("SonarQube Compute Engine status " + status)
            print("SonarQube CE succeeded; analysisId=" + str(task.get("analysisId", "")))
            return
        time.sleep(4)
    raise RuntimeError("Timed out waiting for SonarQube Compute Engine")


def load_json(path: Path) -> dict:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
        return value if isinstance(value, dict) else {}
    except (OSError, ValueError):
        return {}


def provenance(args: argparse.Namespace) -> None:
    root = Path(args.workspace)
    evidence = root / "evidence"
    ce = load_json(evidence / "sonar-ce-task.json")
    sonar = load_json(evidence / "sonar-issues.json")
    selected = load_json(evidence / "sonar-review-selection.json")
    review = load_json(evidence / "review-summary.json")
    agent = load_json(evidence / "codeguardian-results.json")
    patch = load_json(evidence / "model-patch-verification.json")
    try:
        git_sha = subprocess.check_output(
            ["git", "-C", str(root / "apache"), "rev-parse", "HEAD"],
            text=True,
            stderr=subprocess.DEVNULL,
        ).strip()
    except (subprocess.SubprocessError, OSError):
        git_sha = None
    write_json(
        args.output,
        {
            "kind": "local_jenkins_real_sonarqube_codeguardian",
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "jenkins_build_url": os.getenv("BUILD_URL") or None,
            "jenkins_job": os.getenv("JOB_NAME") or None,
            "jenkins_build_number": os.getenv("BUILD_NUMBER") or None,
            "apache_upstream": "https://github.com/apache/commons-compress",
            "apache_tag": "rel/commons-compress-1.28.0",
            "apache_expected_sha": "852d9c23b94127feafc1649d9c7f13d4df338845",
            "apache_observed_sha": git_sha,
            "sonarqube_project_key": args.project_key,
            "sonarqube_ce": {
                "id": ce.get("task", {}).get("id"),
                "status": ce.get("task", {}).get("status"),
                "analysis_id": ce.get("task", {}).get("analysisId"),
            },
            "sonarqube_unresolved_issues": sonar.get("export_metadata", {}).get("api_total"),
            "sonarqube_java_issues_exported": sonar.get("export_metadata", {}).get("exported_count"),
            # Selection is a queue, not proof that the LLM processed all entries.
            "sonarqube_original_issue_keys_queued": [
                item.get("key") for item in selected.get("issues", [])
            ],
            "sonarqube_review_queue_count": len(selected.get("issues", [])),
            "sonarqube_original_issue_keys_reviewed": review.get("attempted_sonar_keys", []),
            "llm_review_summary": review,
            "sonarqube_api_page_count": sonar.get("export_metadata", {}).get("page_count"),
            "codeguardian_results_present": bool(agent),
            "codeguardian_validated_suggestions": agent.get("summary", {}).get("total_suggestions"),
            "model_patch_compile": {
                "status": patch.get("status"),
                "maven_build_success": patch.get("maven_build_success"),
                "source_restored_byte_for_byte": patch.get("source_restored_byte_for_byte"),
                "tests_executed": patch.get("tests_executed", False),
                "summary": patch.get("summary", {}),
            },
            "provenance": {
                "findings": "actual SonarQube /api/issues/search export after CE SUCCESS",
                "proposals": "CodeGuardian production --sonar-json mode with Ollama",
                "limitations": "No Bitbucket PR; model proposals require human review and may be empty",
            },
        },
    )
    print("Provenance written to " + args.output)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    ce = commands.add_parser("ce")
    ce.add_argument("--sonar-url", required=True)
    ce.add_argument("--report-task", required=True)
    ce.add_argument("--output", required=True)
    ce.add_argument("--timeout", type=int, default=600)
    info = commands.add_parser("provenance")
    info.add_argument("--workspace", required=True)
    info.add_argument("--project-key", required=True)
    info.add_argument("--output", required=True)
    args = parser.parse_args()
    try:
        if args.command == "ce":
            wait_ce(args)
        else:
            provenance(args)
    except Exception as exc:
        print("Jenkins evidence task failed: " + str(exc), file=sys.stderr)
        raise SystemExit(1) from None


if __name__ == "__main__":
    main()
