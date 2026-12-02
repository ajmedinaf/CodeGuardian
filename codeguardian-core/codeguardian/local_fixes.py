"""Extremely narrow, semantics-preserving formatting fixes without an LLM."""

from __future__ import annotations

from .service import GuardianError


RULE = "cg.python.trailing-whitespace"


def fix(issue: dict, source: dict) -> dict | None:
    if issue.get("rule") != RULE or not source["file"].endswith(".py"):
        return None
    original = source["original"]
    lines = original.split("\n")
    index = issue["line"] - source["start_line"]
    if not 0 <= index < len(lines):
        raise GuardianError("Deterministic finding is outside the source scope")
    changed = lines[index].rstrip(" \t")
    if not changed.strip() or changed == lines[index]:
        raise GuardianError("Deterministic finding no longer matches the code")
    lines[index] = changed
    return {
        "proposed_code": "\n".join(lines),
        "rationale": "Removed trailing whitespace outside a string token.",
        "model": "deterministic", "provider": "builtin",
        "inference_seconds": 0.0, "input_tokens": None, "output_tokens": None,
    }
