#!/usr/bin/env python3
"""Resume isolated CodeGuardian reviews of genuine SonarQube API findings.

Each input finding is passed unchanged to the production agent. Successful
reviews (including reviews with no applicable suggestion) are checkpointed by
the issue, Apache checkout, model identity and review implementation. Failures
remain visible and can be retried without losing completed work.

Run this script with the same Python interpreter used for CodeGuardian:

    python scripts/review_real_sonar_many.py \
      --input evidence/sonar-review-selection.json --repo apache \
      --agent agent/codeguardian-core/agent.py --project-key sonar-project \
      --output evidence/codeguardian-results.json \
      --html evidence/codeguardian-report.html \
      --progress evidence/review-progress.json \
      --summary evidence/review-summary.json \
      --limit-seconds 2400 --issue-timeout-seconds 180 --max-attempts 0

Point --progress at durable storage to reuse checkpoints across CI builds.
Use --retry-failed to reattempt unsuccessful issues from previous invocations.
"""

from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime, timezone
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time


RUNNER_VERSION = "1"
REQUIRED_RESULT_FIELDS = frozenset({
    "id", "sonar_key", "source", "file", "original_code", "proposed_code",
})
HASHED_AGENT_FILES = (
    "agent.py", "codeguardian/ai.py", "codeguardian/runtime.py",
    "codeguardian/config.py", "codeguardian/llm.py",
    "codeguardian/sonarqube.py", "codeguardian/validation.py",
    "codeguardian/results_export.py", "codeguardian/text.py",
)


def now_utc() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def sha256_json(data: object) -> str:
    raw = json.dumps(data, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def atomic_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", newline="\n", prefix=".cg-review-",
            suffix=".tmp", dir=path.parent, delete=False,
        ) as stream:
            temporary = Path(stream.name)
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        if temporary is not None and temporary.exists():
            temporary.unlink()


def atomic_json(path: Path, payload: dict) -> None:
    atomic_text(path, json.dumps(payload, indent=2, ensure_ascii=False) + "\n")


def git_head(repo: Path) -> str:
    try:
        proc = subprocess.run(
            ["git", "-C", str(repo), "rev-parse", "HEAD"],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
            timeout=10, check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ValueError("Cannot verify repository commit (%s)" % type(exc).__name__) from None
    commit = proc.stdout.strip().lower() if proc.returncode == 0 else ""
    if len(commit) != 40 or any(c not in "0123456789abcdef" for c in commit):
        raise ValueError("--repo must point to a valid Git checkout with a known commit")
    return commit


def verify_input(path: Path, project_key: str, checkout_commit: str) -> tuple[list[dict], dict]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("Sonar review selection must be a JSON object")
    metadata = data.get("export_metadata")
    if not isinstance(metadata, dict) or metadata.get("kind") != "live_sonarqube_api_filtered_subreview":
        raise ValueError("Review requires the genuine SonarQube filtered subreview export")
    if metadata.get("project_key") and metadata["project_key"] != project_key:
        raise ValueError("Sonar export project_key does not match --project-key")
    assert_sha = metadata.get("checkout_commit_user_supplied")
    if assert_sha and str(assert_sha).lower() != checkout_commit:
        raise ValueError("Apache checkout commit differs from Sonar export provenance")
    issues = data.get("issues")
    if not isinstance(issues, list) or not issues:
        raise ValueError("No original SonarQube issues in filtered review")
    keys = []
    for item in issues:
        if not isinstance(item, dict):
            raise ValueError("Sonar issue must be an original JSON object")
        key, component = item.get("key"), item.get("component")
        if not isinstance(key, str) or not key.strip():
            raise ValueError("Original Sonar issue key is required")
        if not isinstance(component, str) or not component.startswith(project_key + ":"):
            raise ValueError("Sonar issue component is outside the requested project")
        keys.append(key)
    if len(set(keys)) != len(keys):
        raise ValueError("Duplicate original Sonar keys in review input")
    preserved_keys = metadata.get("preserved_original_sonar_keys")
    if preserved_keys is not None and preserved_keys != keys:
        raise ValueError("Sonar selection keys differ from authentic original keys")
    return issues, metadata


def identity(agent: Path, model: str | None) -> dict:
    provider = (os.environ.get("CODEGUARDIAN_LLM_PROVIDER") or "openai").strip().lower()
    if provider not in {"ollama", "openai"}:
        raise ValueError("Unsupported CODEGUARDIAN_LLM_PROVIDER")
    if model:
        os.environ["OLLAMA_MODEL" if provider == "ollama" else "OPENAI_MODEL"] = model
    selected_model = (os.environ.get("OLLAMA_MODEL", "qwen3.5:9b") if provider == "ollama"
                      else os.environ.get("OPENAI_MODEL", "gpt-6.1-sol"))
    if not selected_model.strip():
        raise ValueError("Model name cannot be empty")
    endpoint = os.getenv("OLLAMA_BASE_URL", "http://127.0.0.1:11434").strip().rstrip("/")
    implementation = hashlib.sha256()
    for relative in HASHED_AGENT_FILES:
        file = agent.parent / relative
        if not file.is_file():
            raise ValueError("Cannot fingerprint CodeGuardian implementation: %s" % relative)
        implementation.update(relative.encode("utf-8"))
        implementation.update(file.read_bytes())
    return {
        "provider": provider,
        "model": selected_model,
        # Hash the backend URL: it may contain confidential query parameters.
        "endpoint_sha256": hashlib.sha256(endpoint.encode("utf-8")).hexdigest()
        if provider == "ollama" else "OpenAI Responses API",
        "version": RUNNER_VERSION,
        "agent_sha256": implementation.hexdigest(),
    }


def source_hash(issue: dict, repo: Path) -> str:
    path = issue["component"].split(":", 1)[-1]
    target = (repo / path).resolve()
    try:
        if os.path.commonpath([str(target), str(repo)]) != str(repo):
            raise ValueError("Sonar issue source path escapes the repository")
    except ValueError:
        raise ValueError("Sonar issue source path escapes the repository") from None
    if not target.is_file():
        return "missing-source"
    return hashlib.sha256(target.read_bytes()).hexdigest()


def issue_fingerprint(issue: dict, commit: str, model_identity: dict, project_key: str,
                      actual_source_hash: str) -> str:
    return sha256_json({
        "issue": issue, "checkout_commit": commit,
        "model_identity": model_identity, "project_key": project_key,
        "source_sha256": actual_source_hash,
    })


def verify_suggestions(payload: dict, issue_key: str, component: str) -> list[dict]:
    if not isinstance(payload, dict) or payload.get("tool") != "CodeGuardian":
        raise ValueError("Agent did not return a CodeGuardian results export")
    suggestions = payload.get("suggestions")
    if not isinstance(suggestions, list):
        raise ValueError("Agent export does not contain a suggestions list")
    path = component.split(":", 1)[-1].replace("\\", "/")
    unique_ids = set()
    for suggestion in suggestions:
        if not isinstance(suggestion, dict) or not REQUIRED_RESULT_FIELDS.issubset(suggestion):
            raise ValueError("Agent returned an incomplete suggestion")
        if suggestion["sonar_key"] != issue_key or suggestion["source"] != "sonarqube":
            raise ValueError("Agent suggestion did not match original Sonar issue key/source")
        if str(suggestion["file"]).replace("\\", "/") != path:
            raise ValueError("Agent suggestion references a different original file")
        if not suggestion["id"] or suggestion["id"] in unique_ids:
            raise ValueError("Agent returned a duplicate or empty suggestion ID")
        if not isinstance(suggestion["original_code"], str) or not isinstance(suggestion["proposed_code"], str):
            raise ValueError("Agent suggestion has invalid code values")
        unique_ids.add(suggestion["id"])
    if payload.get("summary", {}).get("total_suggestions") != len(suggestions):
        raise ValueError("Agent result summary does not match validated suggestions")
    return suggestions


def checkpoint_for(path: Path, fingerprint: str, issue: dict, commit: str) -> dict | None:
    try:
        entry = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(entry, dict) or entry.get("fingerprint") != fingerprint:
            return None
        if entry.get("sonar_key") != issue["key"] or entry.get("commit") != commit:
            return None
        if entry.get("status") == "succeeded":
            verify_suggestions({"tool": "CodeGuardian", "suggestions": entry.get("suggestions"),
                                "summary": {"total_suggestions": len(entry.get("suggestions") or [])}},
                               issue["key"], issue["component"])
        elif entry.get("status") != "failed":
            return None
        if type(entry.get("attempts")) is not int or entry["attempts"] <= 0:
            return None
        return entry
    except (OSError, ValueError, TypeError, KeyError, AttributeError):
        return None


def render_html(agent: Path, combined: dict, output: Path) -> None:
    renderer = agent.parent / "codeguardian" / "report_html.py"
    if not renderer.is_file():
        raise ValueError("Cannot find CodeGuardian's HTML report renderer")
    spec = importlib.util.spec_from_file_location("codeguardian_review_report_html", renderer)
    if spec is None or spec.loader is None:
        raise ValueError("Cannot load CodeGuardian's HTML report renderer")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    atomic_text(output, module.render_html_report(combined))


def review_issue(
    issue: dict, metadata: dict, agent: Path, repo: Path, project_key: str,
    timeout: float,
) -> list[dict]:
    source = repo / issue["component"].split(":", 1)[-1]
    text_range = issue.get("textRange") or {}
    line = text_range.get("startLine", issue.get("line")) if isinstance(text_range, dict) else None
    if not source.is_file() or type(line) is not int or line <= 0:
        raise ValueError("Sonar finding cannot be reviewed against an existing source line")
    with tempfile.TemporaryDirectory(prefix="cg-sonar-issue-") as temporary:
        folder = Path(temporary)
        source = folder / "original-issue.json"
        output = folder / "validated-results.json"
        subset_metadata = {
            **metadata, "kind": "live_sonarqube_api_filtered_subreview",
            "reviewed_count": 1, "preserved_original_sonar_keys": [issue["key"]],
        }
        source.write_text(json.dumps({"issues": [issue], "export_metadata": subset_metadata},
                                     ensure_ascii=False), encoding="utf-8")
        environment = dict(os.environ)
        environment["CODEGUARDIAN_MAX_ISSUES"] = "1"
        command = [
            sys.executable, str(agent), "--sonar-json", str(source),
            "--project-key", project_key, "--preview-output", str(output),
            "--preview-html", str(folder / "validated-report.html"),
        ]
        completed = subprocess.run(
            command, cwd=repo, env=environment,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            timeout=timeout, check=False,
        )
        if completed.returncode != 0:
            raise RuntimeError("agent_exit_%d" % completed.returncode)
        if not output.is_file():
            raise ValueError("Agent completed without a results file")
        payload = json.loads(output.read_text(encoding="utf-8"))
        if payload.get("project_key") != project_key:
            raise ValueError("Agent result project key does not match input")
        return verify_suggestions(payload, issue["key"], issue["component"])


def make_export(issues: list[dict], entries: dict, project_key: str, repo: Path,
                commit: str, model_identity: dict) -> dict:
    suggestions = []
    for issue in issues:
        entry = entries.get(issue["key"])
        if entry and entry.get("status") == "succeeded":
            suggestions.extend(entry["suggestions"])
    # Validated proposals retain their stable IDs in the format consumed by
    # verify_patch.py, the production HTML renderer and downstream CI readers.
    by_severity = Counter(item["severity"] for item in suggestions if item.get("severity"))
    by_source = Counter(item["source"] for item in suggestions if item.get("source"))
    return {
        "schema_version": "1.0", "tool": "CodeGuardian",
        "run_id": os.getenv("BUILD_TAG", os.getenv("BUILD_ID", "")),
        "project_key": project_key, "repository": repo.name,
        "workspace": "local", "pull_request": "local-preview",
        "build_number": os.getenv("BUILD_NUMBER", ""),
        "head_commit": commit, "generated_at": now_utc(),
        "review_model": model_identity,
        "summary": {
            "total_suggestions": len(suggestions), "by_severity": dict(by_severity),
            "by_source": dict(by_source),
            "blocking_findings": any(str(item.get("severity", "")).upper() in {"BLOCKER", "CRITICAL"}
                                     for item in issues),
        },
        "suggestions": suggestions,
    }


def make_progress(issues: list[dict], entries: dict, commit: str, model_identity: dict,
                  *, started_at: str, processed_this_run: int, cached_this_run: int,
                  deadline_reached: bool) -> dict:
    succeeded = sum(entries.get(issue["key"], {}).get("status") == "succeeded" for issue in issues)
    failures = sum(entries.get(issue["key"], {}).get("status") == "failed" for issue in issues)
    return {
        "schema_version": "1.0", "kind": "codeguardian_multi_issue_progress",
        "started_at": started_at, "updated_at": now_utc(), "head_commit": commit,
        "review_model": model_identity,
        "total": len(issues), "attempted": succeeded + failures,
        "succeeded": succeeded, "failures": failures,
        "remaining": len(issues) - succeeded - failures,
        "suggestions": sum(len(entries.get(issue["key"], {}).get("suggestions", []))
                           for issue in issues if entries.get(issue["key"], {}).get("status") == "succeeded"),
        "processed_this_run": processed_this_run, "cached_this_run": cached_this_run,
        "budget_exhausted": deadline_reached,
        "issues": [
            {"sonar_key": issue["key"],
             "status": entries.get(issue["key"], {}).get("status", "pending"),
             "attempts": entries.get(issue["key"], {}).get("attempts", 0),
             "suggestions": len(entries.get(issue["key"], {}).get("suggestions", [])),
             **({"failure_reason": entries[issue["key"]]["failure_reason"]}
                if entries.get(issue["key"], {}).get("status") == "failed" else {})}
            for issue in issues
        ],
    }


def run(args: argparse.Namespace) -> dict:
    if args.limit_seconds <= 0 or args.issue_timeout_seconds <= 0 or args.max_attempts < 0:
        raise ValueError("Review budgets must be positive; --max-attempts must be >= 0")
    repo, agent = args.repo.resolve(), args.agent.resolve()
    if not repo.is_dir() or not agent.is_file():
        raise ValueError("--repo must be a directory and --agent a readable Python file")
    targets = [args.output.resolve(), args.html.resolve(), args.progress.resolve(), args.summary.resolve()]
    if len(set(targets)) != len(targets):
        raise ValueError("--output, --html, --progress and --summary must be different files")
    commit = git_head(repo)
    issues, metadata = verify_input(args.input, args.project_key, commit)
    model_identity = identity(agent, args.model)
    checkpoint_dir = args.progress.resolve().parent / (args.progress.stem + ".checkpoints")
    started_at = now_utc()
    stop_at = time.monotonic() + args.limit_seconds
    entries = {}
    checkpoint_paths = {}
    for issue in issues:
        fingerprint = issue_fingerprint(
            issue, commit, model_identity, args.project_key, source_hash(issue, repo),
        )
        checkpoint = checkpoint_dir / (fingerprint + ".json")
        checkpoint_paths[issue["key"]] = (fingerprint, checkpoint)
        saved = checkpoint_for(checkpoint, fingerprint, issue, commit)
        if saved:
            entries[issue["key"]] = saved

    processed_this_run = 0
    cached_this_run = 0
    deadline_reached = False
    attempted_sonar_keys = []
    retries = 0
    queue_count = sum(
        not entry or (entry["status"] == "failed" and args.retry_failed
                      and (args.max_attempts == 0 or entry["attempts"] < args.max_attempts))
        for issue in issues
        for entry in [entries.get(issue["key"])]
    )

    def persist() -> dict:
        combined = make_export(issues, entries, args.project_key, repo, commit, model_identity)
        atomic_json(args.output, combined)
        render_html(agent, combined, args.html)
        progress = make_progress(
            issues, entries, commit, model_identity, started_at=started_at,
            processed_this_run=processed_this_run, cached_this_run=cached_this_run,
            deadline_reached=deadline_reached,
        )
        progress["checkpoint_directory"] = str(checkpoint_dir)
        atomic_json(args.progress, progress)
        atomic_json(args.summary, {
            "generated_at": now_utc(), "project_key": args.project_key,
            "head_commit": commit, "review_model": model_identity,
            "eligible_count": len(issues), "queue_count": queue_count,
            "attempted_count": progress["attempted"],
            "success_count": progress["succeeded"],
            "failed_count": progress["failures"],
            "remaining_count": progress["remaining"],
            "validated_suggestions_count": progress["suggestions"],
            "attempted_sonar_keys": [issue["key"] for issue in issues
                                     if entries.get(issue["key"], {}).get("status") in {"succeeded", "failed"}],
            "attempted_this_run_sonar_keys": list(attempted_sonar_keys),
            "accepted_sonar_keys": [issue["key"] for issue in issues
                                    if entries.get(issue["key"], {}).get("status") == "succeeded"
                                    and entries[issue["key"]]["suggestions"]],
            "stops_due_to_budget": deadline_reached,
            "retries": retries,
            "total": progress["total"], "attempted": progress["attempted"],
            "succeeded": progress["succeeded"], "failures": progress["failures"],
            "remaining": progress["remaining"], "suggestions": progress["suggestions"],
            "processed_this_run": processed_this_run,
            "cached_this_run": cached_this_run,
            "budget_exhausted": deadline_reached,
        })
        return progress

    persist()  # Outputs exist even if the time budget is exhausted immediately.
    for issue in issues:
        key = issue["key"]
        previous = entries.get(key)
        if previous and previous["status"] == "succeeded":
            cached_this_run += 1
            continue
        if previous and previous["status"] == "failed" and not args.retry_failed:
            continue
        attempts = previous["attempts"] if previous else 0
        if args.max_attempts and attempts >= args.max_attempts:
            continue
        remaining = stop_at - time.monotonic()
        if remaining < 0.1:
            deadline_reached = True
            break
        fingerprint, checkpoint_path = checkpoint_paths[key]
        record = {
            "schema_version": "1.0", "sonar_key": key,
            "fingerprint": fingerprint, "commit": commit,
            "model_identity": model_identity, "attempts": attempts + 1,
            "updated_at": now_utc(),
        }
        if attempts:
            retries += 1
        attempted_sonar_keys.append(key)
        try:
            suggestions = review_issue(
                issue, metadata, agent, repo, args.project_key,
                timeout=min(args.issue_timeout_seconds, remaining),
            )
            record.update({"status": "succeeded", "suggestions": suggestions})
        except subprocess.TimeoutExpired:
            record.update({"status": "failed", "failure_reason": "agent_timeout"})
        except (OSError, RuntimeError, ValueError, TypeError, KeyError, json.JSONDecodeError) as exc:
            # Deliberately exclude subprocess stderr, model payloads and exception
            # text: they can contain secrets or arbitrary source/model data.
            reason = str(exc) if isinstance(exc, RuntimeError) and str(exc).startswith("agent_exit_") else type(exc).__name__
            record.update({"status": "failed", "failure_reason": reason})
        entries[key] = record
        atomic_json(checkpoint_path, record)
        processed_this_run += 1
        progress = persist()
        print("LIVE_SONAR_REVIEW key={key} status={status} proposals={proposals} "
              "attempted={attempted}/{total} failures={failures} remaining={remaining}".format(
                  key=key, status=record["status"],
                  proposals=len(record.get("suggestions", [])),
                  attempted=progress["attempted"], total=progress["total"],
                  failures=progress["failures"], remaining=progress["remaining"]
              ), flush=True)

    progress = persist()
    print("CodeGuardian genuine Sonar review: total={total} attempted={attempted} "
          "succeeded={succeeded} failures={failures} remaining={remaining} "
          "suggestions={suggestions} processed_this_run={processed_this_run} "
          "cached={cached_this_run}".format(**progress))
    return progress


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, required=True, help="Authentic filtered Sonar selection JSON")
    parser.add_argument("--repo", type=Path, required=True, help="Exact scanned Apache Git checkout")
    parser.add_argument("--agent", type=Path, required=True, help="CodeGuardian agent.py")
    parser.add_argument("--project-key", required=True, help="SonarQube project key")
    parser.add_argument("--output", type=Path, required=True, help="Merged CodeGuardian results JSON")
    parser.add_argument("--html", type=Path, required=True, help="Merged self-contained HTML report")
    parser.add_argument("--progress", type=Path, required=True, help="Progress JSON; checkpoints beside it")
    parser.add_argument("--summary", type=Path, required=True, help="Compact machine-readable JSON summary")
    parser.add_argument("--limit-seconds", type=float, default=2400)
    parser.add_argument("--issue-timeout-seconds", type=float, default=180)
    parser.add_argument("--max-attempts", type=int, default=0,
                        help="Maximum attempts per fingerprint across runs; 0 means unlimited")
    parser.add_argument("--retry-failed", action="store_true",
                        help="Retry failed checkpoints, preserving all completed reviews")
    parser.add_argument("--model", help="Override Ollama/OpenAI model for this run")
    args = parser.parse_args(argv)
    try:
        run(args)
    except (OSError, ValueError, TypeError, json.JSONDecodeError) as exc:
        print("CodeGuardian review setup failed: %s" % type(exc).__name__, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
