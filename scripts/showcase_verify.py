#!/usr/bin/env python3
"""Execute real CodeGuardian safety checks and record auditable offline evidence.

All source mutations occur within a temporary directory. The generated report
describes deterministic tests, not an LLM inference or an external SonarQube scan.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import platform
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch


PROJECT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT / "codeguardian-core"))

from codeguardian import ai  # noqa: E402
from codeguardian.models import AnalysisMetrics, Issue, IssueBatchDecision  # noqa: E402
from codeguardian.results_export import suggestion_to_result_item  # noqa: E402
from codeguardian.validation import normalize_issues, validate_issue  # noqa: E402
from tools.codeguardian_cli import apply_suggestions, undo_suggestions  # noqa: E402


SOURCE = (
    "def calculate_total(price, tax):\n"
    "    return price + tax\n"
    "\n"
    "def safe_name(value):\n"
    "    return value\n"
)


def issue_at(root: Path, original: str = "    return price + tax",
             proposed: str = "    return round(price + tax, 2)") -> Issue:
    return Issue(
        sonar_key="SHOWCASE-STATIC-001",
        source="showcase-deterministic",
        file=str(root / "code.py"),
        target_type="function",
        target_name="calculate_total",
        line=2,
        original_start_line=2,
        original_end_line=2,
        problem="Showcase test: examine a rounding proposal.",
        severity="MAJOR",
        solution="Replace only the exact current line after validation.",
        original_code=original,
        proposed_code=proposed,
    )


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _git_head() -> str:
    result = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=PROJECT,
        capture_output=True, text=True, check=False,
    )
    return result.stdout.strip() if result.returncode == 0 else ""


def run_verification(output_dir: str | Path | None = None) -> dict:
    """Run deterministic test cases against production code; fail on regressions."""
    destination = Path(output_dir) if output_dir is not None else PROJECT / "docs/showcase/quality"
    destination.mkdir(parents=True, exist_ok=True)
    cases: list[dict] = []

    def record(identifier: str, label: str, expected: str, passed: bool, observed: str) -> None:
        cases.append({
            "id": identifier,
            "name": label,
            "passed": bool(passed),
            "expected": expected,
            "observed": observed,
            "evidence_type": "executed_production_code",
        })

    with tempfile.TemporaryDirectory(prefix="codeguardian-verify-") as tempdir:
        workdir = Path(tempdir)
        source = workdir / "code.py"
        source.write_text(SOURCE, encoding="utf-8", newline="\n")
        original_hash = _sha256(source)
        proposed = issue_at(workdir)

        ok, reason = validate_issue(proposed)
        record("S01", "Applicable replacement is accepted", "accepted", ok,
               "accepted" if ok else reason)

        ok, reason = validate_issue(issue_at(workdir, original="    return price - tax"))
        record("S02", "Stale source line is rejected", "rejected", not ok and "does not match" in reason,
               reason)

        ok, reason = validate_issue(issue_at(workdir, proposed="    return ("))
        record("S03", "Python syntax error is rejected", "rejected", not ok and "syntax" in reason.lower(),
               reason)

        normalized, dropped = normalize_issues([issue_at(workdir, proposed="    return price + tax")])
        record("S04", "No-op suggestion is discarded", "discarded",
               len(normalized) == 0 and dropped == 1,
               f"retained={len(normalized)}, discarded={dropped}")

        item = suggestion_to_result_item(proposed)
        item["file"] = "code.py"
        invalid_import = {
            **item, "id": "showcase-import",
            "required_imports": ["from math import *"],
        }
        result = apply_suggestions([invalid_import], workdir)
        reason = result["results"][0]["message"]
        record("S05", "Wildcard import is rejected before applying", "rejected",
               result["applied"] == 0 and "wildcard" in reason.lower() and _sha256(source) == original_hash,
               reason)

        traversal = {**item, "id": "showcase-traversal", "file": "../out-of-root.py"}
        result = apply_suggestions([traversal], workdir)
        reason = result["results"][0]["message"]
        record("S06", "Repository escape is blocked", "rejected",
               result["applied"] == 0 and "escapes the repository" in reason and _sha256(source) == original_hash,
               reason)

        result = apply_suggestions([item], workdir)
        applied_ok = result["applied"] == 1 and _sha256(source) != original_hash
        changed_hash = _sha256(source)
        record("S07", "Developer accepts validated replacement", "applied",
               applied_ok, result["results"][0]["message"])

        reverted = undo_suggestions([item], workdir)
        undo_ok = reverted["applied"] == 1 and _sha256(source) == original_hash
        record("S08", "Undo restores original bytes", "restored byte-for-byte",
               undo_ok, f"restored={reverted['applied']}, sha256_matches={_sha256(source) == original_hash}")

        cache: dict[str, str] = {}
        calls = {"count": 0}

        def stubbed_model(_prompt: str, _instructions: str):
            calls["count"] += 1
            return (
                IssueBatchDecision(issues=[proposed]),
                AnalysisMetrics(prompt_tokens=27, response_tokens=14, total_tokens=41),
            )

        sonar_export = [{
            "sonar_key": proposed.sonar_key, "file": "code.py",
            "line": 2, "severity": "MAJOR",
            "code_context": "return price + tax",
            "scope_kind": "global",
        }]
        with (
            patch.object(ai, "load_batch_cache", lambda: cache),
            patch.object(ai, "save_batch_cache", lambda updates: cache.update(updates)),
            patch.object(ai, "generate_review", stubbed_model),
        ):
            first = ai.analyze_code_with_openai("showcase-offline-cache", sonar_export)
            second = ai.analyze_code_with_openai("showcase-offline-cache", sonar_export)

        cache_evidence = {
            "model_type": "deterministic_stub_no_network",
            "real_cache_implementation": True,
            "model_stub_calls": calls["count"],
            "first_batch_cache_hits": first.metrics.batch_cache_hits,
            "first_batch_cache_misses": first.metrics.batch_cache_misses,
            "second_batch_cache_hits": second.metrics.batch_cache_hits,
            "second_batch_cache_misses": second.metrics.batch_cache_misses,
            "first_tokens_from_stub": first.metrics.total_tokens,
            "second_tokens_from_stub": second.metrics.total_tokens,
            "measured_execution_times_seconds": [
                round(first.metrics.latency_seconds, 6),
                round(second.metrics.latency_seconds, 6),
            ],
        }
        cache_ok = (
            calls["count"] == 1
            and first.metrics.batch_cache_misses == 1
            and second.metrics.batch_cache_hits == 1
            and second.metrics.total_tokens == 0
        )
        record("S09", "Cache avoids a repeated model invocation", "one invocation across two reviews",
               cache_ok, f"stub_calls={calls['count']}, first_misses={first.metrics.batch_cache_misses}, "
               f"second_hits={second.metrics.batch_cache_hits}")

    passed = sum(case["passed"] for case in cases)
    report = {
        "schema_version": "1.0",
        "title": "CodeGuardian Safety & Cache Verification",
        "mode": "offline_deterministic",
        "description": "Real production validation, apply, undo and caching code exercised with a "
                       "temporary Python file and a deterministic model stub. Not an LLM or SonarQube result.",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "provenance": {
            "codeguardian_commit": _git_head(),
            "python": platform.python_version(),
            "platform": platform.platform(),
            "source_file": "scripts/showcase_verify.py",
            "temporary_workspace": True,
            "external_network_calls": False,
        },
        "summary": {"passed": passed, "total": len(cases), "failed": len(cases) - passed},
        "cases": cases,
        "cache": cache_evidence,
    }
    (destination / "report.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    lines = [
        "# CodeGuardian - resultados ejecutados",
        "",
        "> Prueba determinista sobre código de producción, sin inferencia de IA ni servicios externos.",
        "",
        f"**Resultado: {passed}/{len(cases)} comprobaciones superadas.**",
        "",
        "| Caso | Verificación | Resultado | Evidencia observada |",
        "| --- | --- | --- | --- |",
    ]
    for case in cases:
        observation = str(case["observed"]).replace("|", "\\|").replace("\n", " ")
        lines.append(
            f"| {case['id']} | {case['name']} | "
            f"{'PASS' if case['passed'] else 'FAIL'} | {observation} |"
        )
    lines.extend([
        "", "## Caché", "",
        "Se ejercitó la **implementación real de caché** pero con proveedor simulado "
        "(stub determinista, sin IA real). Los tokens son valores de prueba, no una medición facturable.",
        "",
        f"- Invocaciones al proveedor simulado: {calls['count']}.",
        f"- Primera ejecución: {first.metrics.batch_cache_misses} miss(es).",
        f"- Segunda ejecución: {second.metrics.batch_cache_hits} hit(s).",
        "",
        "## Reproducibilidad", "",
        "```powershell",
        ".\\.venv\\Scripts\\python.exe scripts\\showcase_verify.py",
        "```",
        "",
        f"Commit analizado: `{report['provenance']['codeguardian_commit']}`.",
        "",
        "Los resultados no afirman precisión semántica ni rendimiento real de un LLM.",
    ])
    (destination / "README.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", default="docs/showcase/quality")
    args = parser.parse_args()
    report = run_verification(PROJECT / args.output_dir)
    print(json.dumps(report["summary"], ensure_ascii=False))
    return int(report["summary"]["failed"] != 0)


if __name__ == "__main__":
    raise SystemExit(main())
