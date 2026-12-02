"""Local-first source review with optional SonarQube support."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import subprocess
import sys

from .model import generate
from .local_model import suggest_model, ensure_model
from .local_scan import ensure_opengrep, scan_opengrep
from .local_fixes import fix as deterministic_fix, RULE as DETERMINISTIC_RULE
from .service import (
    MAX_FUNCTION_CHARS, MAX_FUNCTION_LINES, GuardianError, atomic_json,
    fetch_sonar, git_commit, read_sonar_json,
    safe_source, sha256, validate_change,
)


def _clean_checkout(repository: Path) -> None:
    try:
        changes = subprocess.check_output(
            ["git", "-C", str(repository), "status", "--porcelain", "--untracked-files=no"],
            text=True, stderr=subprocess.DEVNULL, timeout=10,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise GuardianError("Could not verify repository cleanliness") from exc
    if changes.strip():
        raise GuardianError("Source checkout has tracked modifications; use a clean pinned checkout")


def _snapshot_file(path: Path) -> dict:
    if not path.is_file() or path.is_symlink() or path.stat().st_size > 24 * 1024 * 1024:
        raise GuardianError("Offline Sonar snapshot is missing, symlinked or oversized")
    try:
        content = json.loads(path.read_text(encoding="utf-8"))  # NOSONAR: explicit CLI snapshot path checked above
    except (UnicodeError, OSError, ValueError) as exc:
        raise GuardianError("Invalid offline SonarQube JSON snapshot") from exc
    if not isinstance(content, dict):
        raise GuardianError("Offline Sonar snapshot must be a JSON object")
    return content


def _summarize(report: dict) -> None:
    print(
        "CodeGuardian | findings=%d | reviewed=%d | suggestions=%d | "
        "rejected=%d | compile=NOT RUN | tests=NOT RUN | deployment=DENIED" % (
            report["summary"]["sonar_findings"], report["summary"]["attempted"],
            report["summary"]["suggestions"], report["summary"]["rejected"],
        )
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="codeguardian", description="Local-first source review with verifiable evidence"
    )
    parser.add_argument("--repository", type=Path, required=True, help="Clean Git checkout for direct CLI reviews")
    parser.add_argument("--project", default="", help="Project key for optional SonarQube")
    parser.add_argument("--scanner", choices=("opengrep", "sonar"), default="opengrep")
    parser.add_argument("--install-scanner", action="store_true",
                        help="Authorize downloading a SHA-256 checked OpenGrep binary")
    parser.add_argument("--output", type=Path, required=True, help="Audit JSON output path")
    parser.add_argument("--sonar-url", default=os.getenv("SONARQUBE_HOST_URL", ""))
    parser.add_argument("--sonar-hosts", default=os.getenv("CODEGUARDIAN_ALLOWED_SONAR_HOSTS", ""))
    parser.add_argument("--issues-file", type=Path, help="EXPLICIT OFFLINE REPLAY of archived SonarQube JSON; not a live scan")
    parser.add_argument("--issue-key", help="Review only the exact SonarQube issue key (useful for bounded CI verification)")
    parser.add_argument("--provider", choices=("ollama", "openai"), default="ollama")
    parser.add_argument("--model", default=os.getenv("CODEGUARDIAN_MODEL"))
    parser.add_argument("--install-model", action="store_true", help="Explicitly authorize a local model download")
    parser.add_argument("--ollama-url", default=os.getenv("OLLAMA_BASE_URL", "http://127.0.0.1:11434"))
    parser.add_argument("--model-hosts", default=os.getenv("CODEGUARDIAN_ALLOWED_MODEL_HOSTS", ""))
    parser.add_argument("--allow-external-code", action="store_true", help="Confirm approved source transfer to OpenAI")
    parser.add_argument("--scope", choices=("auto", "line", "function"), default="auto",
                        help="auto: enclosing function when safely identifiable, otherwise line; function: require whole method")
    parser.add_argument("--max-issues", type=int, default=3, help="Max AI requests (1-20); default 3")
    parser.add_argument("--timeout", type=float, default=120.0, help="Per-model timeout (1-180 seconds)")
    return parser


def run(args: argparse.Namespace) -> dict:
    if not 1 <= args.max_issues <= 20:
        raise GuardianError("--max-issues must be between 1 and 20")
    scanner = getattr(args, "scanner", "sonar" if getattr(args, "project", "") else "opengrep")
    if scanner not in {"opengrep", "sonar"}:
        raise GuardianError("Unsupported scanner")
    if (scanner == "sonar" or getattr(args, "issues_file", None)) and (
            not isinstance(args.project, str) or not re.fullmatch(r"[\w.:-]{1,255}", args.project)):
        raise GuardianError("SonarQube project key is required for Sonar scans and replays")
    repo = args.repository.resolve(strict=True)
    if not repo.is_dir() or args.repository.is_symlink():
        raise GuardianError("Repository must be a regular directory")
    commit = git_commit(repo)
    _clean_checkout(repo)
    destination = args.output.absolute()
    if destination.suffix.lower() != ".json" or destination.is_symlink():
        raise GuardianError("Report destination must be a regular .json path")
    rules_sha = None
    project = args.project or repo.name
    if args.issues_file:
        issues = read_sonar_json(_snapshot_file(args.issues_file), args.project)
        origin = "offline_archived_sonar_snapshot"
        snapshot_sha = sha256(args.issues_file.read_bytes())
    elif scanner == "sonar":
        issues = fetch_sonar(
            args.project, args.sonar_url,
            os.getenv("SONAR_TOKEN") or os.getenv("SONARQUBE_AUTH_TOKEN") or "",
            args.sonar_hosts,
        )
        origin = "live_sonarqube_api"
        snapshot_sha = None
    else:
        binary = ensure_opengrep(allow_download=getattr(args, "install_scanner", False))
        issues, rules_sha = scan_opengrep(repo, binary=binary)
        origin = "local_opengrep_rules"
        snapshot_sha = None

    if args.issue_key:
        issues = [issue for issue in issues if issue["sonar_key"] == args.issue_key]
        if not issues:
            raise GuardianError("Requested --issue-key is absent from the findings source")

    selected_model = args.model or ("auto" if scanner == "opengrep" and not args.issues_file
                                    else "qwen2.5-coder:3b")
    report = {
        "schema_version": 1, "product": "CodeGuardian", "mode": "review_only",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "repository": repo.name, "commit": commit, "project": project,
        "source": origin, "source_snapshot_sha256": snapshot_sha,
        "rules_sha256": rules_sha,
        "provider": args.provider, "model": selected_model,
        "limits": {"max_issues": args.max_issues, "scope": args.scope,
                   "max_function_lines": MAX_FUNCTION_LINES,
                   "max_function_chars": MAX_FUNCTION_CHARS},
        "summary": {"sonar_findings": len(issues), "findings": len(issues),
                    "attempted": 0, "suggestions": 0,
                    "rejected": 0, "not_attempted": max(0, len(issues) - args.max_issues)},
        "suggestions": [], "rejections": [],
        "compilation_executed": False, "tests_executed": False,
        "changes_applied": False, "pr_mutated": False, "deployment_authorized": False,
    }
    model_error = None
    needs_model = any(issue["rule"] != DETERMINISTIC_RULE for issue in issues[:args.max_issues])
    if needs_model and args.provider == "ollama" and selected_model == "auto":
        selected_model = suggest_model()["model"]
        try:
            ensure_model(selected_model, allow_download=getattr(args, "install_model", False))
        except GuardianError as exc:
            model_error = exc
        report["model"] = selected_model
    for issue in issues[:args.max_issues]:
        report["summary"]["attempted"] += 1
        source = None
        try:
            source = safe_source(repo, issue["file"], issue["line"], scope=args.scope)
            generated = deterministic_fix(issue, source)
            if generated is None:
                if model_error is not None:
                    raise model_error
                generated = generate(
                    provider=args.provider, model=selected_model, issue=issue, source=source,
                    ollama_url=args.ollama_url, allowed_model_hosts=args.model_hosts,
                    allow_external=args.allow_external_code, timeout=args.timeout,
                )
            # No model-provided file paths, line numbers or original_code are trusted.
            change = validate_change(source, generated["proposed_code"])
            if safe_source(repo, source["file"], source["line"], scope=args.scope)["sha256"] != source["sha256"]:
                raise GuardianError("Source changed during review")
            report["suggestions"].append({
                "id": sha256((issue["sonar_key"] + commit + change["patched_sha256"]).encode())[:16],
                "sonar_key": issue["sonar_key"], "rule": issue["rule"],
                "severity": issue["severity"], "message": issue["message"],
                "file": issue["file"], "line": issue["line"],
                "scope_kind": source["scope_kind"], "start_line": source["start_line"],
                "end_line": source["end_line"],
                "original_code": source["original"], "source_sha256": source["sha256"],
                "rationale": generated["rationale"],
                "model": generated["model"], "provider": generated["provider"],
                "inference_seconds": generated["inference_seconds"],
                "input_tokens": generated["input_tokens"],
                "output_tokens": generated["output_tokens"],
                **change,
            })
            report["summary"]["suggestions"] += 1
        except GuardianError as exc:
            report["rejections"].append({
                "sonar_key": issue["sonar_key"], "file": issue["file"],
                "line": issue["line"], "rule": issue["rule"],
                "message": issue["message"], "reason": str(exc),
            })
            report["summary"]["rejected"] += 1
    if git_commit(repo) != commit:
        raise GuardianError("Repository commit changed during review")
    _clean_checkout(repo)
    atomic_json(destination, report)
    _summarize(report)
    return report


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        report = run(args)
    except (GuardianError, OSError) as exc:
        print("CodeGuardian failed closed: " + str(exc), file=sys.stderr)
        return 3
    return 0 if report["summary"]["rejected"] == 0 else 2


if __name__ == "__main__":
    raise SystemExit(main())
