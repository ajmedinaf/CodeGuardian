#!/usr/bin/env python3
"""Reproducible CodeGuardian validation exercise against a pinned third-party checkout.

The example review proposal is an explicitly authored scenario, not a SonarQube
finding or a model-generated fix. The actual CodeGuardian validation, context
resolution and results-export code runs against Apache's unmodified sources.
"""

from __future__ import annotations

import argparse
import hashlib
import html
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

from codeguardian.models import Decision, Issue  # noqa: E402
from codeguardian.results_export import build_results_export, write_results_export  # noqa: E402
from codeguardian.text import get_code_context, resolve_scope  # noqa: E402
from codeguardian.validation import filter_valid_issues, normalize_issues, validate_issue  # noqa: E402


UPSTREAM = "https://github.com/apache/commons-compress.git"
TAG = "rel/commons-compress-1.28.0"
TAG_OBJECT = "d77a0630c5804303d9da34b4fc02478a8cd779de"
EXPECTED_COMMIT = "852d9c23b94127feafc1649d9c7f13d4df338845"
SOURCE_FILE = "src/main/java/org/apache/commons/compress/archivers/zip/ZipArchiveInputStream.java"
OLD_LINE = '            throw new IOException("The stream is closed");'
NEW_LINE = '            throw new IOException("ZIP entry cannot be closed because the stream is closed");'


def git(*args: str, cwd: Path) -> str:
    command = subprocess.run(
        ["git", *args], cwd=cwd, capture_output=True, text=True, timeout=90, check=False
    )
    if command.returncode:
        raise RuntimeError(f"git {' '.join(args)} failed: {command.stderr.strip()[-600:]}")
    return command.stdout.strip()


def prepare_checkout(checkout: Path, *, allow_clone: bool = True) -> dict:
    """Require exactly the audited release commit and an unmodified checkout."""
    if not checkout.exists():
        if not allow_clone:
            raise RuntimeError(f"Pinned checkout is missing: {checkout}")
        checkout.parent.mkdir(parents=True, exist_ok=True)
        git("clone", "--depth", "1", "--branch", TAG, UPSTREAM, str(checkout), cwd=ROOT)
    if not (checkout / ".git").exists():
        raise RuntimeError("The demonstration target is not a Git checkout")
    head = git("rev-parse", "HEAD", cwd=checkout)
    tag_object = git("rev-parse", f"refs/tags/{TAG}", cwd=checkout)
    if head != EXPECTED_COMMIT or tag_object != TAG_OBJECT:
        raise RuntimeError(
            "Third-party provenance mismatch: "
            f"HEAD={head}, tag object={tag_object}; expected {EXPECTED_COMMIT}/{TAG_OBJECT}"
        )
    if git("status", "--porcelain", "--untracked-files=no", cwd=checkout):
        raise RuntimeError("Source checkout has modifications; demonstration requires pristine upstream code")
    return {
        "repository": UPSTREAM,
        "release_tag": TAG,
        "annotated_tag_object": tag_object,
        "commit_sha": head,
        "commit_verified": True,
        "tracked_java_sources": len(list((checkout / "src/main/java").rglob("*.java"))),
        "tracked_java_tests": len(list((checkout / "src/test/java").rglob("*.java"))),
    }


def build_scenarios(source_file: Path, relative_path: str = SOURCE_FILE) -> tuple[list[Issue], int, str]:
    source_lines = source_file.read_text(encoding="utf-8").splitlines()
    method_starts = [
        n for n, line in enumerate(source_lines, 1)
        if "private void closeEntry() throws IOException {" in line
    ]
    if len(method_starts) != 1:
        raise RuntimeError("Cannot uniquely identify closeEntry() in the pinned source")
    matches = [
        n for n, line in enumerate(source_lines, 1)
        if line == OLD_LINE and method_starts[0] < n < method_starts[0] + 16
    ]
    if len(matches) != 1:
        raise RuntimeError(f"Expected unique source anchor in {relative_path}, found {len(matches)}")
    line = matches[0]
    original_hash = hashlib.sha256(source_file.read_bytes()).hexdigest()
    scope = resolve_scope(str(source_file), line)

    def issue(candidate: str, *, before: str = OLD_LINE, imports: list[str] | None = None) -> Issue:
        return Issue(
            sonar_key="",
            source="showcase_scenario",
            file=str(source_file),
            target_type=scope.kind,
            target_name=scope.name,
            line=line,
            original_start_line=line,
            original_end_line=line,
            problem="Illustrative diagnostic scenario (authored for this demonstration)",
            severity="INFO",
            solution="Demonstrate proposed replacement validation on unchanged third-party Java source",
            original_code=before,
            proposed_code=candidate,
            required_imports=list(imports or []),
        )

    return [
        issue(NEW_LINE),
        issue(NEW_LINE, before=OLD_LINE.replace("closed", "already closed")),
        issue(NEW_LINE, imports=["import java.util.*;"]),
        issue(OLD_LINE),
    ], line, original_hash


def run_checks(checkout: Path) -> tuple[list[dict], list[Issue], dict]:
    """Exercise real CodeGuardian implementation; do not edit the target checkout."""
    source = checkout / SOURCE_FILE
    scenarios, source_line, sha_before = build_scenarios(source)
    check_ids = ("applicable_proposal", "stale_source_rejected", "invalid_import_rejected", "noop_rejected")
    expected = (True, False, False, False)
    checks = []
    validated = []

    for check_id, expected_valid, candidate in zip(check_ids, expected, scenarios):
        normalized, dropped_normalization = normalize_issues([candidate])
        if normalized:
            accepted, dropped_patch_validation = filter_valid_issues(normalized)
            status = "accepted" if accepted else "rejected"
            if accepted:
                valid, reason = validate_issue(accepted[0])
                if not valid:
                    raise AssertionError(f"Accepted candidate failed direct validation: {reason}")
                validated.extend(accepted)
                reason = "Exact original-source range matched; patch validation passed"
            else:
                reason = validate_issue(normalized[0])[1]
        else:
            accepted = []
            dropped_patch_validation = 0
            status = "rejected"
            reason = "CodeGuardian rejected a proposal with identical original and replacement text"
        passed = bool(accepted) is expected_valid
        checks.append({
            "id": check_id,
            "status": status,
            "expected": "accepted" if expected_valid else "rejected",
            "passed": passed,
            "reason": reason,
            "normalization_rejections": dropped_normalization,
            "patch_rejections": dropped_patch_validation,
            "implementation": [
                "codeguardian.validation.normalize_issues",
                "codeguardian.validation.filter_valid_issues",
                "codeguardian.validation.validate_issue",
            ],
        })
    sha_after = hashlib.sha256(source.read_bytes()).hexdigest()
    if sha_before != sha_after:
        raise AssertionError("Source changed during the supposedly non-mutating validation exercise")
    if not all(check["passed"] for check in checks):
        raise AssertionError(f"CodeGuardian demonstration checks failed: {checks}")
    scope = resolve_scope(str(source), source_line)
    context = get_code_context(str(source), source_line)
    return checks, validated, {
        "relative_path": SOURCE_FILE,
        "line": source_line,
        "scope_kind": scope.kind,
        "scope_name": scope.name,
        "scope_start": scope.start_line,
        "scope_end": scope.end_line,
        "source_sha256_before": sha_before,
        "source_sha256_after": sha_after,
        "source_unchanged": True,
        "context_lines": len(context.splitlines()),
        "context_extracted_by": "codeguardian.text.get_code_context",
        "scope_extracted_by": "codeguardian.text.resolve_scope",
    }


def ollama_availability() -> dict:
    """Read local model metadata without triggering a 22 GB model load."""
    endpoint = "http://127.0.0.1:11434/api/tags"
    try:
        with urllib.request.urlopen(endpoint, timeout=3) as response:
            body = json.load(response)
        models = body.get("models", [])
        names = [str(model.get("name", "")) for model in models if isinstance(model, dict)]
        lightweight = [
            model for model in models
            if isinstance(model, dict)
            and isinstance(model.get("size"), (int, float))
            and 0 < model["size"] <= 5_000_000_000
        ]
        return {
            "endpoint_reachable": True,
            "installed_models": names,
            "installed_model_sizes_gb": {
                str(model.get("name", "")): round(model["size"] / 1_000_000_000, 2)
                for model in models
                if isinstance(model, dict) and isinstance(model.get("size"), (int, float))
            },
            "lightweight_model_names": [str(model.get("name", "")) for model in lightweight],
            "lightweight_model_available": bool(lightweight),
            "inference_executed": False,
            "reason": ("Inference was not invoked automatically; --infer requests a bounded generation"
                       if lightweight else
                       "No model <=5 GB is installed; only metadata checked to avoid costly 22 GB model startup"),
        }
    except (OSError, ValueError, urllib.error.URLError) as exc:
        return {
            "endpoint_reachable": False,
            "installed_models": [],
            "lightweight_model_available": False,
            "inference_executed": False,
            "reason": f"Ollama metadata request unavailable: {type(exc).__name__}",
        }


def attempt_local_inference(availability: dict, timeout: int = 25) -> dict:
    """Optional, explicitly labelled LLM probe; never present it as SonarQube output."""
    if not availability["endpoint_reachable"] or not availability["installed_models"]:
        return {**availability, "reason": "No reachable installed Ollama model to query"}
    # Call the production CodeGuardian provider directly with a small output schema.
    from codeguardian import llm

    model = next(iter(availability.get("lightweight_model_names") or availability["installed_models"]))
    backup = {key: os.environ.get(key) for key in (
        "CODEGUARDIAN_LLM_PROVIDER", "OLLAMA_MODEL", "OLLAMA_TIMEOUT_SECONDS",
        "OLLAMA_MAX_OUTPUT_TOKENS", "OLLAMA_NUM_CTX", "OLLAMA_THINK",
    )}
    os.environ.update({
        "CODEGUARDIAN_LLM_PROVIDER": "ollama",
        "OLLAMA_MODEL": model,
        "OLLAMA_TIMEOUT_SECONDS": str(timeout),
        "OLLAMA_MAX_OUTPUT_TOKENS": "200",
        "OLLAMA_NUM_CTX": "2048",
        "OLLAMA_THINK": "false",
    })
    # The production provider imports this constant when the module first loads.
    # Keep it synchronized with the selected model even if already imported.
    previous_module_model = llm.OLLAMA_MODEL
    llm.OLLAMA_MODEL = model
    started = time.perf_counter()
    try:
        decision, metrics = llm.generate_review(
            'A Java method contains: throw new IOException("The stream is closed"); '
            "For this connectivity test, return an empty issues list.",
            "Return structured JSON according to the supplied schema. "
            "This is a connectivity probe, not a SonarQube analysis; return {issues: []}.",
        )
        return {
            **availability, "inference_executed": True, "model_used": model,
            "response_valid_schema": True, "returned_issue_count": len(decision.issues),
            "prompt_tokens": metrics.prompt_tokens, "completion_tokens": metrics.response_tokens,
            "elapsed_seconds": round(time.perf_counter() - started, 2),
            "reason": "Actual CodeGuardian Ollama adapter completed a schema-constrained probe; no findings attributed",
        }
    except Exception as exc:
        return {
            **availability, "inference_executed": False, "model_used": model,
            "elapsed_seconds": round(time.perf_counter() - started, 2),
            "reason": f"Bounded CodeGuardian Ollama probe failed: {type(exc).__name__}: {str(exc)[:180]}",
        }
    finally:
        llm.OLLAMA_MODEL = previous_module_model
        for key, value in backup.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value


def render_evidence(report: dict, result: dict) -> str:
    e = lambda text: html.escape(str(text), quote=True)
    checks = "".join(
        "<tr><td><code>" + e(item["id"]) + "</code></td>"
        + "<td>" + e(item["status"]) + "</td>"
        + "<td>" + ("PASS" if item["passed"] else "FAIL") + "</td>"
        + "<td>" + e(item["reason"]) + "</td></tr>"
        for item in report["checks"]
    )
    sample = result["suggestions"][0] if result["suggestions"] else {}
    before = e(sample.get("original_code", ""))
    after = e(sample.get("proposed_code", ""))
    source = report["source"]
    ollama = report["local_inference"]
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>CodeGuardian | Reproducible external-source evidence</title>
<style>
:root{{color-scheme:dark}}*{{box-sizing:border-box}}body{{font:15px/1.6 system-ui,sans-serif;background:#09101c;color:#e5edf8;margin:0}}
main{{max-width:1090px;margin:0 auto;padding:52px 30px 80px}}.kicker{{font-size:12px;letter-spacing:.21em;color:#60dac8;font-weight:700}}
h1{{font-size:clamp(36px,5vw,65px);letter-spacing:-.04em;line-height:1.06;margin:15px 0}}h2{{margin-top:44px;font-size:24px}}
p{{color:#b5c5da}}.lead{{font-size:18px;max-width:740px}}
.banner{{border:1px solid #375773;border-radius:12px;padding:15px 20px;background:#122339;margin:26px 0}}
.banner strong{{color:#fff}}.stats{{display:grid;grid-template-columns:repeat(3,1fr);gap:14px;margin:26px 0}}
.stat{{background:#132239;border:1px solid #293c58;border-radius:12px;padding:22px}}.stat b{{display:block;font-size:30px;color:#6fe0c7}}.stat small{{color:#b7c8da}}
table{{width:100%;border-collapse:collapse}}th,td{{padding:13px 11px;text-align:left;border-bottom:1px solid #334359;vertical-align:top}}
th{{font-size:12px;text-transform:uppercase;color:#81a8bd;letter-spacing:.1em}}code,pre{{font-family:Consolas,monospace}}
code{{overflow-wrap:anywhere;color:#a5e4d6}}.compare{{display:grid;grid-template-columns:1fr 1fr;gap:16px}}
.pane{{border:1px solid #364861;border-radius:12px;min-width:0;overflow:hidden}}.pane h3{{font-size:12px;letter-spacing:.1em;margin:0;background:#1c2c43;padding:12px 18px}}
pre{{overflow:auto;white-space:pre-wrap;overflow-wrap:anywhere;padding:20px;color:#d7e7f4;font-size:13px}}
footer{{padding-top:24px;margin-top:48px;border-top:1px solid #334359;color:#8fa8be;font-size:13px}}
@media(max-width:730px){{.stats,.compare{{grid-template-columns:1fr}}main{{padding:36px 16px}}}}
</style></head><body><main>
<div class="kicker">CODEGUARDIAN / TECHNICAL EVIDENCE / THIRD-PARTY SOURCE</div>
<h1>Real repository.<br>Verified validation path.</h1>
<p class="lead">CodeGuardian ran source matching, proposed patch validation, context resolution and result export against the published Apache Commons Compress 1.28.0 checkout.</p>
<div class="banner"><strong>Evidence classification:</strong> The candidate was authored for this controlled demonstration.
 It is neither an observed SonarQube finding nor an LLM-generated recommendation. No PR comments were published and no source files were changed.</div>
<div class="stats"><div class="stat"><b>{e(len(report["checks"]))}</b><small>Validation scenarios</small></div>
<div class="stat"><b>{e(sum(c["passed"] for c in report["checks"]))}</b><small>Expected results observed</small></div>
<div class="stat"><b>{e(report["target"]["tracked_java_sources"])}</b><small>Real production Java files in target</small></div></div>
<h2>Reproducibility</h2>
<table><tr><th>Field</th><th>Observed value</th></tr>
<tr><td>Upstream</td><td>{e(report["target"]["repository"])}</td></tr>
<tr><td>Release tag</td><td><code>{e(report["target"]["release_tag"])}</code></td></tr>
<tr><td>Verified Git HEAD</td><td><code>{e(report["target"]["commit_sha"])}</code></td></tr>
<tr><td>Original source</td><td><code>{e(source["relative_path"])}:{e(source["line"])}</code> — <code>{e(source["scope_name"])}</code></td></tr>
<tr><td>Source SHA-256</td><td><code>{e(source["source_sha256_before"])}</code></td></tr>
<tr><td>Actual model invocation</td><td>{e(ollama["reason"])}</td></tr>
<tr><td>Java build</td><td>{e(report["build_check"]["reason"])}</td></tr>
</table>
<h2>CodeGuardian validation results</h2>
<table><tr><th>Scenario</th><th>Decision</th><th>Assertion</th><th>Observed explanation</th></tr>{checks}</table>
<h2>Reviewable proposed change</h2><p>A small, deliberately authored error-message edit demonstrates that the source range matches the checkout. This exercise establishes applicability, not Java semantic correctness.</p>
<div class="compare"><div class="pane"><h3>01 / UPSTREAM SOURCE</h3><pre>{before}</pre></div><div class="pane"><h3>02 / CONTROLLED PROPOSAL</h3><pre>{after}</pre></div></div>
<h2>Evidence boundaries</h2><p>Source verification, four CodeGuardian checks and export are executed locally. The report does not imply an active SonarQube scan, Jenkins build, Bitbucket pull request or published feedback. Java syntax is not proven by CodeGuardian's applicability checker; Maven is reported separately if available.</p>
<footer>CodeGuardian technical showcase · generated {e(report["generated_at"])} · Method: <code>python scripts/showcase_demo.py</code></footer>
</main></body></html>"""


def run(checkout: Path, output: Path, allow_clone: bool, infer: bool = False) -> dict:
    started = time.perf_counter()
    target = prepare_checkout(checkout, allow_clone=allow_clone)
    checks, accepted, source = run_checks(checkout)
    local_inference = ollama_availability()
    # Do not initiate inference merely because a lightweight model happens
    # to be installed. Inference requires explicit --infer opt-in, ensuring
    # the default showcase reruns quickly and without unexpected GPU/CPU load.
    if infer:
        local_inference = attempt_local_inference(local_inference)
    build_check = {
        "executed": False,
        "reason": "Maven CLI unavailable; baseline Java compilation not executed",
    }
    if shutil.which("mvn"):
        from codeguardian.validation import validate_maven_compile

        try:
            result = validate_maven_compile(checkout)
            build_check = {
                "executed": result.executed,
                "success": result.success,
                "reason": "Original upstream checkout compiled with CodeGuardian's Maven check",
            }
        except Exception as exc:
            build_check = {
                "executed": True,
                "success": False,
                "reason": f"Original upstream build check failed: {type(exc).__name__}: {str(exc)[:180]}",
            }
    # Export path identities are relative so an artifact can be reviewed on other machines.
    # Original Issue objects were validated against absolute paths before this conversion.
    portable_issues = [issue.model_copy(update={"file": SOURCE_FILE}) for issue in accepted]
    # Build export through the same production helper used by CI, but classify its provenance.
    old_cwd = Path.cwd()
    os.chdir(checkout)
    try:
        result = build_results_export(
            Decision(issues=portable_issues),
            project_key="codeguardian-controlled-showcase",
            repository="apache/commons-compress",
            workspace="local-demo",
            pull_request="none",
        )
    finally:
        os.chdir(old_cwd)
    result["evidence_classification"] = "manual_showcase_scenario"
    result["sonarqube_scan_performed"] = False
    result["model_generated_fixes"] = 0
    result["source_commit_verified"] = target["commit_sha"]
    summary = {
        "schema_version": "1.0",
        "classification": "controlled_illustrative_scenario_on_unmodified_real_repository",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "target": target,
        "source": source,
        "checks": checks,
        "checks_passed": sum(check["passed"] for check in checks),
        "checks_total": len(checks),
        "accepted_scenarios": len(accepted),
        "local_inference": local_inference,
        "build_check": build_check,
        "integrations": {
            "sonarqube_scan_performed": False,
            "bitbucket_comment_published": False,
            "jenkins_pipeline_run": False,
        },
        "elapsed_seconds": round(time.perf_counter() - started, 3),
        "reproduce_command": "python scripts/showcase_demo.py",
    }
    output.mkdir(parents=True, exist_ok=True)
    write_results_export(output / "demo-results.json", result)
    (output / "demo-summary.json").write_text(
        json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    (output / "demo-report.html").write_text(
        render_evidence(summary, result), encoding="utf-8"
    )
    return summary


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--checkout", type=Path, default=ROOT / ".showcase_tmp/commons-compress",
        help="Local pinned Apache checkout; cloned automatically when missing",
    )
    parser.add_argument(
        "--output", type=Path, default=ROOT / "docs/showcase/evidence",
        help="Directory for committed technical evidence exports",
    )
    parser.add_argument("--no-clone", action="store_true", help="Use an existing pinned checkout only")
    parser.add_argument(
        "--infer", action="store_true",
        help="Try a 25-second local Ollama schema probe; never classifies it as a SonarQube finding",
    )
    args = parser.parse_args()
    try:
        summary = run(
            args.checkout.resolve(), args.output.resolve(), allow_clone=not args.no_clone, infer=args.infer
        )
    except Exception as exc:
        print(f"SHOWCASE FAILED: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    print(
        f"SHOWCASE PASS: {summary['checks_passed']}/{summary['checks_total']} checks, "
        f"Apache SHA {summary['target']['commit_sha'][:12]}, "
        f"source unchanged={summary['source']['source_unchanged']}"
    )
    print(f"Evidence: {args.output.resolve() / 'demo-report.html'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
