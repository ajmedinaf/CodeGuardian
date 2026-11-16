#!/usr/bin/env python3
"""Run a real, bounded local CodeGuardian Ollama review on pinned Apache source.

Reproduction from the CodeGuardian repository root:
    python scripts/showcase_infer.py

The script performs at most one ollama pull for qwen2.5-coder:3b when missing.
It records failed pulls, failed model calls and successful schema-validated
model output alike. This never calls a paid API or produces SonarQube findings.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "codeguardian-core"))
from showcase_demo import EXPECTED_COMMIT, SOURCE_FILE, prepare_checkout  # noqa: E402

MODEL = "qwen2.5-coder:3b"
LOCAL_ENDPOINT = os.getenv("OLLAMA_BASE_URL", "http://127.0.0.1:11434").rstrip("/")
if LOCAL_ENDPOINT not in {"http://127.0.0.1:11434", "http://127.0.0.1:11435"}:
    raise RuntimeError("Showcase inference must target an explicitly allowed local Ollama endpoint")
FIRST_LINE = 471
LAST_LINE = 486
INFERENCE_TIMEOUT = 60
PULL_TIMEOUT = 240


def local_models() -> list[dict]:
    """Read the actual local Ollama model inventory, without starting a model."""
    request = urllib.request.Request(f"{LOCAL_ENDPOINT}/api/tags")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(request, timeout=6) as response:
        body = json.load(response)
    if not isinstance(body, dict) or not isinstance(body.get("models"), list):
        raise ValueError("Ollama returned an invalid model inventory")
    return [model for model in body["models"] if isinstance(model, dict)]


def find_model(models: list[dict]) -> dict | None:
    return next((model for model in models if model.get("name") == MODEL), None)


def pull_once(timeout_seconds: int) -> dict:
    """Run one download command with a finite timeout; never retry automatically."""
    result = {
        "needed": True,
        "attempted": False,
        "command": f"ollama pull {MODEL}",
        "timeout_seconds": timeout_seconds,
        "status": "blocked",
    }
    if not shutil.which("ollama"):
        result["error"] = "Ollama CLI not on PATH"
        return result
    started = time.perf_counter()
    result["attempted"] = True
    try:
        completed = subprocess.run(
            ["ollama", "pull", MODEL],
            cwd=ROOT,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout_seconds,
            check=False,
        )
        result["elapsed_seconds"] = round(time.perf_counter() - started, 3)
        result["exit_code"] = completed.returncode
        result["status"] = "completed" if completed.returncode == 0 else "blocked"
        # The CLI shows progress via repeated CRs; preserve only the final lines.
        progress = (completed.stdout + "\n" + completed.stderr).replace("\r", "\n")
        result["output_tail"] = "\n".join(progress.strip().splitlines()[-8:])[-1400:]
        if completed.returncode:
            result["error"] = f"Ollama CLI returned exit code {completed.returncode}"
    except subprocess.TimeoutExpired:
        result["elapsed_seconds"] = round(time.perf_counter() - started, 3)
        result["status"] = "timed_out"
        result["error"] = f"Single model download exceeded {timeout_seconds}s"
    except OSError as exc:
        result["elapsed_seconds"] = round(time.perf_counter() - started, 3)
        result["status"] = "blocked"
        result["error"] = f"Ollama CLI invocation failed: {type(exc).__name__}: {exc}"
    return result


def source_context(checkout: Path) -> tuple[dict, str]:
    source = checkout / SOURCE_FILE
    before = hashlib.sha256(source.read_bytes()).hexdigest()
    lines = source.read_text(encoding="utf-8").splitlines()
    if len(lines) < LAST_LINE or "private void closeEntry() throws IOException {" not in lines[FIRST_LINE - 1]:
        raise RuntimeError("Pinned Apache excerpt differs from documented lines 471-486")
    extracted = "\n".join(
        f"{line_number}: {lines[line_number - 1]}"
        for line_number in range(FIRST_LINE, LAST_LINE + 1)
    )
    return {
        "path": SOURCE_FILE,
        "line_start": FIRST_LINE,
        "line_end": LAST_LINE,
        "sha256_before": before,
        "sha256_after": None,
        "unchanged": None,
    }, extracted


def prompts(context: str) -> tuple[str, str]:
    instructions = (
        "You are a Java code reviewer. Return a JSON object conforming exactly "
        "to the supplied IssueBatchDecision schema. Review only the supplied "
        "source excerpt. Do not invent defects, SonarQube results or external "
        "evidence. Return an empty issues list when no concrete defect is "
        "established. Any nonempty issue must use a real source line, a "
        "verbatim original_code snippet and a meaningful proposed_code. "
        "Source for proposed issues is 'ollama_experimental'."
    )
    user_prompt = (
        "Perform one conservative review of a real Java excerpt, looking for "
        "a clear correctness or maintainability defect supported by this code. "
        "Do not propose merely cosmetic edits. There may be no actionable issues.\n"
        f"Project: Apache Commons Compress, release commit {EXPECTED_COMMIT}\n"
        f"File: {SOURCE_FILE}\n"
        "Line-numbered source excerpt (line numbers are not part of Java code):\n"
        f"{context}\n"
        "If an issue is fully supported by these lines, return at most one. "
        "Otherwise return {\"issues\": []}. This is an independent local LLM "
        "experiment, with no SonarQube data."
    )
    return instructions, user_prompt


def make_record(pull_timeout: int, inference_timeout: int) -> dict:
    return {
        "schema_version": "1.0",
        "generated_at_utc": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "status": "blocked",
        "run_type": "live_local_ollama_through_codeguardian_llm_generate_review",
        "provider": "ollama",
        "endpoint": LOCAL_ENDPOINT,
        "paid_api_called": False,
        "source_kind": "upstream_apache_commons_compress",
        "sonarqube_findings_used": 0,
        "manual_scenario_proposals_used": 0,
        "model_requested": MODEL,
        "model_installed": None,
        "download": {
            "needed": None,
            "attempted": False,
            "timeout_seconds": pull_timeout,
            "status": "not_checked",
        },
        "inference": {
            "function": "codeguardian.llm.generate_review",
            "attempted": False,
            "completed": False,
            "request_timeout_seconds": inference_timeout,
            "output_token_limit": 128,
            "context_token_limit": 1024,
            "temperature": 0,
            "num_gpu": 0,
            "wall_seconds": None,
            "validated_schema": None,
            "token_usage": None,
            "response_parsed": None,
            "issue_count": None,
        },
        "caveats": [
            "An actual model-generated issue is not evidence of a SonarQube finding.",
            "A valid JSON schema alone does not establish patch applicability, Java compilation or behavioral correctness.",
            "The production CodeGuardian adapter returns a parsed Pydantic model; raw Ollama wire response is not exposed by generate_review.",
            "No Jenkins, Bitbucket, SonarQube scan or paid inference API is invoked.",
        ],
    }


def run(checkout: Path, *, pull_timeout: int, inference_timeout: int, pull_enabled: bool) -> dict:
    record = make_record(pull_timeout, inference_timeout)
    try:
        if not (checkout / ".git").is_dir():
            raise RuntimeError("Pinned Apache checkout absent; prepare it with python scripts/showcase_demo.py")
        record["upstream"] = prepare_checkout(checkout, allow_clone=False)
        source, excerpt = source_context(checkout)
        record["source"] = source
        instructions, user_prompt = prompts(excerpt)
        record["input"] = {
            "source_excerpt": excerpt,
            "system_instructions": instructions,
            "user_prompt": user_prompt,
            "sha256": hashlib.sha256(
                (instructions + "\n" + user_prompt).encode("utf-8")
            ).hexdigest(),
        }

        models = local_models()
        installed = find_model(models)
        if installed is None:
            if not pull_enabled:
                raise RuntimeError(f"{MODEL} is not installed and download is disabled")
            record["download"] = pull_once(pull_timeout)
            if record["download"]["status"] != "completed":
                raise RuntimeError(
                    f"Model download {record['download']['status']}: "
                    f"{record['download'].get('error', 'unknown error')}"
                )
            models = local_models()
            installed = find_model(models)
            if installed is None:
                raise RuntimeError("Ollama pull exited successfully but model tag is absent from /api/tags")
        else:
            record["download"] = {
                "needed": False, "attempted": False, "timeout_seconds": pull_timeout,
                "status": "already_installed",
            }

        record["model_installed"] = {
            "name": installed.get("name"),
            "digest": installed.get("digest"),
            "size_bytes": installed.get("size"),
            "modified_at": installed.get("modified_at"),
        }

        # Force local Ollama even if user environment normally selects OpenAI.
        # Set env before importing the production provider, which caches its model.
        os.environ["CODEGUARDIAN_LLM_PROVIDER"] = "ollama"
        os.environ["OLLAMA_MODEL"] = MODEL
        os.environ["OLLAMA_BASE_URL"] = LOCAL_ENDPOINT
        os.environ["OLLAMA_NO_CLOUD"] = "1"
        os.environ["OLLAMA_THINK"] = "false"
        os.environ["OLLAMA_TIMEOUT_SECONDS"] = str(inference_timeout)
        os.environ["OLLAMA_MAX_OUTPUT_TOKENS"] = "128"
        os.environ["OLLAMA_NUM_CTX"] = "1024"
        os.environ["OLLAMA_NUM_GPU"] = "0"

        from codeguardian import llm

        llm.OLLAMA_MODEL = MODEL
        record["inference"]["attempted"] = True
        started = time.perf_counter()
        try:
            decision, metrics = llm.generate_review(user_prompt, instructions)
        finally:
            record["inference"]["wall_seconds"] = round(time.perf_counter() - started, 3)
        record["inference"].update({
            "completed": True,
            "validated_schema": "codeguardian.models.IssueBatchDecision",
            "token_usage": {
                "prompt": metrics.prompt_tokens,
                "completion": metrics.response_tokens,
                "total": metrics.total_tokens,
                "provider_source": "Ollama /api/chat prompt_eval_count and eval_count via production CodeGuardian adapter",
            },
            "response_parsed": decision.model_dump(exclude_unset=True),
            "issue_count": len(decision.issues),
        })
        record["status"] = "completed"
    except Exception as exc:
        record["status"] = "blocked"
        record["blocker"] = f"{type(exc).__name__}: {exc}"
    finally:
        if isinstance(record.get("source"), dict):
            source_file = checkout / SOURCE_FILE
            if source_file.is_file():
                after = hashlib.sha256(source_file.read_bytes()).hexdigest()
                record["source"]["sha256_after"] = after
                record["source"]["unchanged"] = (after == record["source"]["sha256_before"])
                if not record["source"]["unchanged"]:
                    record["status"] = "blocked"
                    record["blocker"] = "Original upstream file changed during inference"
    return record


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--checkout", type=Path, default=ROOT / ".showcase_tmp/commons-compress")
    parser.add_argument(
        "--output", type=Path, default=ROOT / "docs/showcase/evidence/ollama-inference.json",
    )
    parser.add_argument(
        "--no-pull", action="store_true",
        help="Use an already installed model, without downloading",
    )
    parser.add_argument("--pull-timeout", type=int, default=PULL_TIMEOUT)
    parser.add_argument("--inference-timeout", type=int, default=INFERENCE_TIMEOUT)
    args = parser.parse_args()
    if not (1 <= args.pull_timeout <= 900 and 1 <= args.inference_timeout <= 900):
        parser.error("Both timeouts must be between 1 and 900 seconds")
    record = run(
        args.checkout.resolve(), pull_timeout=args.pull_timeout,
        inference_timeout=args.inference_timeout, pull_enabled=not args.no_pull,
    )
    output = args.output.resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(record, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    if record["status"] == "completed":
        metrics = record["inference"]["token_usage"]
        print(
            "LOCAL OLLAMA INFERENCE PASS: "
            f"{MODEL}, {record['inference']['wall_seconds']}s, "
            f"tokens={metrics['prompt']}+{metrics['completion']}, "
            f"schema=IssueBatchDecision, issues={record['inference']['issue_count']}"
        )
        print(f"Evidence: {output}")
        return 0
    print(f"LOCAL OLLAMA INFERENCE BLOCKED: {record.get('blocker')}", file=sys.stderr)
    print(f"Evidence: {output}")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
