#!/usr/bin/env python3
"""Real model-generated, controlled-diagnostic Apache Commons Compress showcase.

Run from CodeGuardian root:
    .\.venv\Scripts\python.exe scripts\showcase_model_proposal.py

Requires the existing pinned Apache checkout and a local CPU Ollama server on
127.0.0.1:11435 with qwen2.5-coder:3b installed. Makes <=2 real schema-bound
calls to codeguardian.llm.generate_review, never to a paid inference API.
"""

from __future__ import annotations

import argparse
import hashlib
import html
import json
import os
import re
import sys
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "codeguardian-core"))

from showcase_demo import EXPECTED_COMMIT, SOURCE_FILE, OLD_LINE, prepare_checkout  # noqa: E402
from codeguardian.models import Decision  # noqa: E402
from codeguardian.results_export import build_results_export  # noqa: E402
from codeguardian.validation import filter_valid_issues, normalize_issues, validate_issue  # noqa: E402

MODEL = "qwen2.5-coder:3b"
ENDPOINT = os.getenv("OLLAMA_BASE_URL", "http://127.0.0.1:11435").strip().rstrip("/")
if ENDPOINT not in {"http://127.0.0.1:11434", "http://127.0.0.1:11435"}:
    raise RuntimeError("Only local Ollama endpoints 127.0.0.1:11434 or :11435 are supported")
LINE = 473
MAX_ATTEMPTS = 2
MAX_TIMEOUT = 90
OUTPUT_TOKENS = 640
NUM_CTX = 2048
SOURCE_LABEL = "ollama_controlled_prompt"


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def model_metadata() -> dict:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(f"{ENDPOINT}/api/tags", timeout=5) as response:
        payload = json.load(response)
    models = payload.get("models") if isinstance(payload, dict) else None
    if not isinstance(models, list):
        raise RuntimeError("Local Ollama model list is malformed")
    for model in models:
        if isinstance(model, dict) and model.get("name") == MODEL:
            return {key: model.get(key) for key in ("name", "digest", "size", "modified_at")}
    raise RuntimeError(f"{MODEL} not installed in local Ollama; this script never downloads models")


def make_prompt(source_lines: list[str], attempt: int) -> tuple[str, str]:
    excerpt = "\n".join(
        f"{i}: {source_lines[i - 1]}" for i in range(471, 477)
    )
    instructions = (
        "You are editing a Java error message for a CONTROLLED DEMONSTRATION. "
        "The diagnostic is manually written by the showcase author, NOT produced "
        "by SonarQube, and it is NOT a claim that Apache's original line is defective. "
        "Return one JSON object conforming exactly to IssueBatchDecision schema, "
        "containing one Issue with all required fields. Do not explain outside JSON. "
        "Use only the exact source and source location provided. "
        "Make one small, useful error-message improvement, preserving IOException, "
        "the throw statement and Java behavior except for the diagnostic text. "
        "Do not introduce imports, auxiliary edits, code beyond one line or other changes."
    )
    user_prompt = (
        "MANUALLY-AUTHORED CONTROLLED DIAGNOSTIC (not SonarQube): "
        "When closing a ZIP archive entry after the stream is closed, the message "
        "'The stream is closed' could mention the ZIP archive context. "
        "Generate one model-authored candidate with a clearer error message.\n"
        f"Upstream: Apache Commons Compress {EXPECTED_COMMIT}\n"
        f"Required relative file: {SOURCE_FILE}\n"
        f"Exact target line: {LINE}\n"
        "Source excerpt (numbers not part of code):\n"
        f"{excerpt}\n"
        "Return issues as an array of EXACTLY one Issue with:\n"
        f"- sonar_key: empty string (NO SonarQube finding)\n"
        f"- source: {SOURCE_LABEL}\n"
        f"- file: {SOURCE_FILE}\n"
        "- target_type: method; target_name: closeEntry\n"
        f"- line: {LINE}; original_start_line: {LINE}; original_end_line: {LINE}\n"
        "- severity: INFO\n"
        "- problem: describe the manually supplied diagnostic, explicitly say controlled demonstration\n"
        "- solution: describe only the message improvement\n"
        f"- original_code (exact one Java line, NO line number): {OLD_LINE.strip()}\n"
        "- proposed_code: one full Java throw statement, same IOException type and "
        "same control flow, with ONLY the string literal message improved\n"
        "- required_imports: []; optional_removed_imports: []; auxiliary_edits: []\n"
        "Do not copy any example replacement from a reference: invent your own improved wording."
    )
    if attempt == 2:
        user_prompt += (
            "\nSecond and final attempt: the previous generation returned no "
            "accepted patch. Follow the exact single-line and IssueBatchDecision "
            "requirements, ensuring proposed_code differs from original_code."
        )
    return instructions, user_prompt


def validate_model_candidate(issues: list, source_path: Path) -> tuple[list, list]:
    accepted = []
    observations = []
    for original_issue in issues:
        # Preserve the actual model response separately. Do not fill missing
        # proposal fields or alter code; only label exported provenance.
        issue = original_issue.model_copy(deep=True)
        original_file = issue.file
        issue.file = issue.file.replace("\\", "/")
        gates = []
        if issue.file != SOURCE_FILE:
            gates.append("file must be the exact pinned upstream source path")
        if (
            issue.line != LINE
            or (issue.original_start_line is not None and issue.original_start_line != LINE)
            or (issue.original_end_line is not None and issue.original_end_line != LINE)
        ):
            gates.append("patch must target the single source line 473")
        if issue.required_imports or issue.optional_removed_imports or issue.auxiliary_edits:
            gates.append("message-only scenario forbids additional edits and imports")
        # Supplement CodeGuardian's applicability checks with this showcase's
        # narrow one-line/no-change-of-exception requirement.
        if not re.fullmatch(r'\s*throw new IOException\("(?:[^"\\]|\\.)*"\);\s*', issue.proposed_code):
            gates.append("proposed_code must be one Java IOException throw with only the message edited")
        if gates:
            observations.append({
                "model_file": original_file,
                "model_proposed_code": original_issue.proposed_code,
                "accepted": False,
                "reason": "; ".join(gates),
                "gate": "showcase_scenario_constraints",
                "production_validation_called": False,
            })
            continue
        normalized, dropped = normalize_issues([issue])
        if not normalized:
            observations.append({
                "model_file": original_file,
                "accepted": False,
                "reason": "normalize_issues rejected the proposal (empty, no-op or incomplete)",
                "gate": "codeguardian.validation.normalize_issues",
                "normalization_rejected": dropped,
                "production_validation_called": True,
            })
            continue
        validated, filtered = filter_valid_issues(normalized)
        valid, reason = validate_issue(normalized[0])
        if not validated or not valid:
            observations.append({
                "model_file": original_file,
                "accepted": False,
                "reason": reason or "filter_valid_issues rejected",
                "gate": "codeguardian.validation.filter_valid_issues/validate_issue",
                "patch_rejected": filtered,
                "production_validation_called": True,
            })
            continue
        # Deliberate label assigned by this harness to the model-produced
        # candidate, not a claim that SonarQube authored its contents.
        exported = validated[0].model_copy(update={"source": SOURCE_LABEL})
        accepted.append(exported)
        observations.append({
            "model_file": original_file,
            "accepted": True,
            "reason": "normalize_issues, filter_valid_issues and validate_issue passed",
            "gate": "codeguardian.production_validation",
            "production_validation_called": True,
            "source_label_assigned_by_harness": SOURCE_LABEL,
        })
    return accepted, observations


def initial_record(timeout: int) -> dict:
    return {
        "schema_version": "1.0",
        "recorded_at_utc": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "status": "blocked",
        "classification": "manually_authored_diagnostic_model_generated_proposal",
        "model_backend": "local_ollama",
        "model": MODEL,
        "endpoint": ENDPOINT,
        "model_metadata": None,
        "no_paid_api_calls": True,
        "sonarqube_analysis_performed": False,
        "sonarqube_issues": 0,
        "original_source_edited": False,
        "manual_diagnostic": (
            "The existing IOException message at Apache Commons Compress "
            "ZipArchiveInputStream.closeEntry() line 473 could mention ZIP entry context. "
            "This diagnostic was authored by the demonstration, not SonarQube."
        ),
        "source": {
            "repository": "https://github.com/apache/commons-compress.git",
            "expected_commit": EXPECTED_COMMIT,
            "path": SOURCE_FILE,
            "line": LINE,
            "sha256_before": None,
            "sha256_after": None,
            "unchanged": None,
        },
        "llm": {
            "function": "codeguardian.llm.generate_review",
            "request_timeout_seconds": timeout,
            "num_gpu": 0,
            "num_ctx": NUM_CTX,
            "num_predict": OUTPUT_TOKENS,
            "temperature": 0,
            "schema": "codeguardian.models.IssueBatchDecision",
            "schema_validated_response": False,
            "max_calls": MAX_ATTEMPTS,
            "calls": [],
        },
        "validation": {
            "functions": [
                "codeguardian.validation.normalize_issues",
                "codeguardian.validation.filter_valid_issues",
                "codeguardian.validation.validate_issue",
            ],
            "observations": [],
            "accepted_count": 0,
        },
        "accepted_results": None,
        "caveats": [
            "The diagnostic is manual, controlled and illustrative, not a SonarQube finding.",
            "Only the returned IssueBatchDecision is model-generated; export source labels are assigned by this script.",
            "Schema validity and CodeGuardian applicability checks do not prove compile success, semantic equivalence, or production suitability.",
            "A changed exception message is observable to consumers that inspect exception text.",
            "No source code was edited, no paid API was called and no pull request comments were published.",
        ],
    }


def run(checkout: Path, timeout: int) -> dict:
    record = initial_record(timeout)
    source = checkout / SOURCE_FILE
    try:
        record["upstream_verification"] = prepare_checkout(checkout, allow_clone=False)
        data = source.read_bytes()
        record["source"]["sha256_before"] = sha256(data)
        source_lines = data.decode("utf-8").splitlines()
        if source_lines[LINE - 1] != OLD_LINE:
            raise RuntimeError("Source line 473 is not the expected genuine Apache code")
        record["model_metadata"] = model_metadata()

        os.environ.update({
            "CODEGUARDIAN_LLM_PROVIDER": "ollama",
            "OLLAMA_MODEL": MODEL,
            "OLLAMA_BASE_URL": ENDPOINT,
            "OLLAMA_NO_CLOUD": "1",
            "OLLAMA_THINK": "false",
            "OLLAMA_TIMEOUT_SECONDS": str(timeout),
            "OLLAMA_NUM_GPU": "0",
            "OLLAMA_NUM_CTX": str(NUM_CTX),
            "OLLAMA_MAX_OUTPUT_TOKENS": str(OUTPUT_TOKENS),
        })
        from codeguardian import llm

        llm.OLLAMA_MODEL = MODEL
        previous_cwd = Path.cwd()
        os.chdir(checkout)
        try:
            for call_number in range(1, MAX_ATTEMPTS + 1):
                instructions, prompt = make_prompt(source_lines, call_number)
                call = {
                    "number": call_number,
                    "instructions": instructions,
                    "prompt": prompt,
                    "input_sha256": sha256((instructions + "\n" + prompt).encode("utf-8")),
                    "completed": False,
                    "elapsed_seconds": None,
                    "model_response": None,
                    "tokens": None,
                }
                record["llm"]["calls"].append(call)
                started = time.perf_counter()
                try:
                    response, metrics = llm.generate_review(prompt, instructions)
                    call["completed"] = True
                    call["model_response"] = response.model_dump(exclude_unset=True)
                    call["model_response_sha256"] = sha256(json.dumps(
                        call["model_response"], ensure_ascii=False,
                        sort_keys=True, separators=(",", ":"),
                    ).encode("utf-8"))
                    call["tokens"] = {
                        "prompt": metrics.prompt_tokens,
                        "completion": metrics.response_tokens,
                        "total": metrics.total_tokens,
                    }
                    record["llm"]["schema_validated_response"] = True
                    accepted, observations = validate_model_candidate(response.issues, source)
                    record["validation"]["observations"].extend(
                        [{"call_number": call_number, **observation} for observation in observations]
                    )
                    if accepted:
                        record["validation"]["accepted_count"] = len(accepted)
                        record["accepted_results"] = build_results_export(
                            Decision(issues=accepted),
                            project_key="apache-commons-compress-controlled-ollama",
                            repository="apache/commons-compress",
                            workspace="local-showcase",
                            pull_request="none",
                        )
                        record["status"] = "validated_model_proposal"
                        break
                    record["status"] = "model_returned_no_accepted_proposal"
                except Exception as exc:
                    call["error"] = f"{type(exc).__name__}: {exc}"
                    record["status"] = "inference_error"
                    # One bounded call failure is a blocker: do not repeat a
                    # stalled request with the same model configuration.
                    break
                finally:
                    call["elapsed_seconds"] = round(time.perf_counter() - started, 3)
        finally:
            os.chdir(previous_cwd)
    except Exception as exc:
        record["status"] = "blocked"
        record["error"] = f"{type(exc).__name__}: {exc}"
    finally:
        if source.exists():
            final_hash = sha256(source.read_bytes())
            record["source"]["sha256_after"] = final_hash
            record["source"]["unchanged"] = (
                record["source"]["sha256_before"] == final_hash
                if record["source"]["sha256_before"] is not None else None
            )
            record["original_source_edited"] = record["source"]["unchanged"] is False
            if record["original_source_edited"]:
                record["status"] = "source_modified_unexpectedly"
                record["accepted_results"] = None
    return record


def render_html(record: dict) -> str:
    """Offline evidence plate. The source of every finding is explicit."""
    escape = lambda value: html.escape(str(value), quote=True)
    calls = record["llm"]["calls"]
    last = calls[-1] if calls else {}
    usage = last.get("tokens") or {}
    exported = record.get("accepted_results") or {}
    suggestions = exported.get("suggestions") or []
    candidate = suggestions[0] if suggestions else {}
    before = candidate.get("original_code") or OLD_LINE.strip()
    after = candidate.get("proposed_code") or "No model-generated proposal passed validation."
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>CodeGuardian | Real local LLM proposal evidence</title>
<style>
*{{box-sizing:border-box}}:root{{color-scheme:dark}}body{{margin:0;background:#091321;color:#ecf3fc;font:15px/1.62 system-ui,sans-serif}}
main{{max-width:1150px;margin:auto;padding:56px 28px 80px}}header{{display:flex;align-items:center;justify-content:space-between;border-bottom:1px solid #31475e;padding-bottom:22px}}
.brand{{font-weight:900;letter-spacing:.08em;color:#85e8d6}}.caption{{font-size:11px;letter-spacing:.18em;color:#b4c5d9}}
h1{{font-size:clamp(38px,5.6vw,70px);line-height:1.08;letter-spacing:-.045em;max-width:850px;margin:44px 0 18px}}
.lede{{color:#b8ccda;font-size:18px;max-width:800px}}h2{{margin-top:42px;font-size:24px;letter-spacing:-.015em}}
.notice{{padding:20px 23px;border-radius:13px;border:1px solid #50657c;background:#13263d;margin:30px 0}}.notice b{{color:#ffe0a3}}
.metrics{{display:grid;grid-template-columns:repeat(4,1fr);gap:13px;margin:28px 0}}.metric{{border:1px solid #2d495a;background:#152c3f;border-radius:14px;padding:21px}}
.metric strong{{display:block;font-size:30px;color:#8fe6d6}}.metric span{{font-size:12px;color:#b6c9db}}
.two{{display:grid;grid-template-columns:1fr 1fr;gap:16px}}.pane{{border:1px solid #375368;border-radius:12px;background:#0e1e30;min-width:0}}
.pane h3{{margin:0;padding:16px 20px;border-bottom:1px solid #375368;font-size:11px;letter-spacing:.14em;color:#b1d7e1}}
pre{{margin:0;padding:18px 20px;color:#e3f1f6;font:13px/1.7 Consolas,monospace;white-space:pre-wrap;overflow-wrap:anywhere;overflow:auto}}
table{{width:100%;border-collapse:collapse}}th,td{{padding:12px 14px;border-bottom:1px solid #34495b;text-align:left;vertical-align:top}}
th{{font-size:11px;color:#9dbad2;text-transform:uppercase;letter-spacing:.11em}}code{{color:#97e5d5;overflow-wrap:anywhere}}
details{{border:1px solid #365064;border-radius:12px;margin-top:16px;padding:16px 20px}}summary{{cursor:pointer;color:#8edddd}}
footer{{margin-top:44px;border-top:1px solid #365064;padding-top:26px;font-size:12px;color:#92a6bb}}
@media(max-width:780px){{.metrics{{grid-template-columns:1fr 1fr}}.two{{grid-template-columns:1fr}}main{{padding:28px 16px}}}}
</style></head><body><main>
<header><div class="brand">CODEGUARDIAN</div><div class="caption">REPRODUCIBLE MODEL EVIDENCE</div></header>
<h1>One real model proposal.<br>Verified against real source.</h1>
<p class="lede">CodeGuardian called a local Qwen model through its production
LLM adapter, parsed the returned schema and checked the candidate against
the untouched Apache Commons Compress release checkout.</p>
<div class="notice"><b>Provenance:</b> A human-authored controlled diagnostic
requested a clearer IOException message. The candidate below is actual
model output. This is not a SonarQube finding, a discovered vulnerability,
or a change applied to Apache source code.</div>
<section class="metrics">
<div class="metric"><strong>{escape(last.get("elapsed_seconds", "–"))}s</strong><span>Measured inference time</span></div>
<div class="metric"><strong>{escape(usage.get("prompt", "–"))}</strong><span>Prompt tokens</span></div>
<div class="metric"><strong>{escape(usage.get("completion", "–"))}</strong><span>Completion tokens</span></div>
<div class="metric"><strong>{escape(record["validation"]["accepted_count"])}</strong><span>Accepted model candidates</span></div>
</section>
<h2>Source and proposed edit</h2>
<p><code>{escape(SOURCE_FILE)}:{LINE}</code> · method <code>closeEntry()</code></p>
<div class="two">
<section class="pane"><h3>01 / ORIGINAL UPSTREAM</h3><pre>{escape(before)}</pre></section>
<section class="pane"><h3>02 / MODEL-GENERATED PROPOSAL</h3><pre>{escape(after)}</pre></section>
</div>
<h2>Traceability and checks</h2>
<table><tr><th>Evidence</th><th>Actual record</th></tr>
<tr><td>Classification</td><td>Manual controlled diagnostic → local Ollama model-generated candidate</td></tr>
<tr><td>Validation status</td><td>{escape(record["status"])}</td></tr>
<tr><td>Provider</td><td>Ollama CPU, <code>{escape(record["model"])}</code>, {escape(record["endpoint"])}</td></tr>
<tr><td>Model digest</td><td><code>{escape((record.get("model_metadata") or {}).get("digest", ""))}</code></td></tr>
<tr><td>Apache commit</td><td><code>{escape(EXPECTED_COMMIT)}</code></td></tr>
<tr><td>CodeGuardian checks</td><td>normalize_issues · filter_valid_issues · validate_issue</td></tr>
<tr><td>Source unchanged</td><td>{escape(record["source"]["unchanged"])}</td></tr>
<tr><td>Accepted export source label</td><td><code>{escape(SOURCE_LABEL)}</code> (assigned by demonstration)</td></tr>
</table>
<details><summary>View exact schema-parsed model response</summary>
<pre>{escape(json.dumps(last.get("model_response"), indent=2, ensure_ascii=False))}</pre></details>
<details><summary>View original controlled diagnostic and model instructions</summary>
<pre>{escape(last.get("instructions", ""))}</pre>
<pre>{escape(last.get("prompt", ""))}</pre></details>
<footer>Generated locally {escape(record["recorded_at_utc"])}.
Applicability validation does not prove semantic equivalence or Java compilation.
Changing exception text can affect consumers that inspect messages.
No paid API calls, no source edits, no SonarQube analysis, no PR publication.</footer>
</main></body></html>"""


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--checkout", type=Path, default=ROOT / ".showcase_tmp/commons-compress")
    parser.add_argument("--output", type=Path, default=ROOT / "docs/showcase/evidence/ollama-proposal.json")
    parser.add_argument("--timeout", type=int, default=90)
    args = parser.parse_args()
    if not (1 <= args.timeout <= MAX_TIMEOUT):
        parser.error("Timeout must be between 1 and 90 seconds")
    result = run(args.checkout.resolve(), args.timeout)
    output = args.output.resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    output.with_suffix(".html").write_text(render_html(result), encoding="utf-8")
    print(
        f"MODEL PROPOSAL STATUS={result['status']} accepted={result['validation']['accepted_count']} "
        f"calls={len(result['llm']['calls'])} source_unchanged={result['source']['unchanged']}"
    )
    print(f"Evidence: {output}")
    print(f"Offline report: {output.with_suffix('.html')}")
    return 0 if result["status"] == "validated_model_proposal" else 1


if __name__ == "__main__":
    raise SystemExit(main())
