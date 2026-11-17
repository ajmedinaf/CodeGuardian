#!/usr/bin/env python3
"""Order ALL reviewable REAL Sonar findings, prioritizing actionable rules.

Input issues are the original objects emitted by SonarQube /api/issues/search.
No issue body, key, rule, severity, message, path or source line is rewritten.
The full export is retained separately for independent auditing. A zero limit
means no arbitrary issue-count cap; downstream review time is bounded instead.
"""

from __future__ import annotations

import argparse
from collections import Counter
import json
from pathlib import Path


DEFAULT_RULE_PRIORITY = (
    "java:S9354",  # integer comparison overflow
    "java:S1656",  # self-assignment
    "java:S4973",  # reference equality vs value equality
    "java:S1872",  # avoid class-name checks
    "java:S3984",  # unused exception
    "java:S5164",  # ThreadLocal cleanup
    "java:S9130",  # ignored read values
    "java:S2677",  # ignored return values
    "java:S1314",  # octal literal notation
    "java:S1845",  # confusing method/field names
)


def select(source: Path, output: Path, preferred_rules: tuple[str, ...], limit: int) -> dict:
    payload = json.loads(source.read_text(encoding="utf-8"))
    metadata = payload.get("export_metadata", {})
    if metadata.get("kind") != "live_sonarqube_api_export":
        raise ValueError("Input is not an authenticated real SonarQube API export")
    original = payload.get("issues")
    if not isinstance(original, list) or not original:
        raise ValueError("No real issues available for review")
    if limit < 0:
        raise ValueError("Review limit must be 0 (unlimited) or positive")
    eligible: list[dict] = []
    seen_keys: set[str] = set()
    for issue in original:
        if not isinstance(issue, dict):
            continue
        path = str(issue.get("component", "")).split(":", 1)[-1]
        text_range = issue.get("textRange") or {}
        line = text_range.get("startLine", issue.get("line")) if isinstance(text_range, dict) else issue.get("line")
        key = issue.get("key")
        if (isinstance(key, str) and key and key not in seen_keys
                and path.startswith("src/main/java/") and path.endswith(".java")
                and isinstance(line, int) and not isinstance(line, bool) and line > 0):
            eligible.append(issue)
            seen_keys.add(key)
    if not eligible:
        raise ValueError("No line-addressable Java production issues in SonarQube export")

    rule_frequency = Counter(issue.get("rule", "") for issue in eligible)
    rule_ranks = {rule: idx for idx, rule in enumerate(preferred_rules)}
    severity_ranks = {"BLOCKER": 0, "CRITICAL": 1, "MAJOR": 2, "MINOR": 3, "INFO": 4}
    eligible.sort(key=lambda issue: (
        0 if issue.get("rule") in rule_ranks else 1,
        rule_ranks.get(issue.get("rule"), 0),
        rule_frequency[issue.get("rule", "")],
        severity_ranks.get(str(issue.get("severity", "")), 9),
        str(issue.get("rule", "")),
        str(issue.get("component", "")),
        (issue.get("textRange") or {}).get("startLine", issue.get("line", 0)),
        issue["key"],
    ))
    selected = eligible[:limit] if limit else eligible
    result = {
        "issues": selected,
        "export_metadata": {
            **metadata,
            "kind": "live_sonarqube_api_filtered_subreview",
            "selection_method": "priority_rules_followed_by_all_other_line_addressable_java_findings",
            "rule_priority": list(preferred_rules),
            "review_limit": limit or None,
            "selected_count": len(selected),
            "eligible_count": len(eligible),
            "deferred_count": len(eligible) - len(selected),
            "excluded_unaddressable_count": len(original) - len(eligible),
            "original_exported_java_issues": len(original),
            "preserved_original_sonar_keys": [issue["key"] for issue in selected],
            "note": "Ordered genuine Sonar issues, not manually authored findings; selection is not proof that the LLM reviewed them",
        },
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--max", type=int, default=0, help="Maximum eligible issues (0=all; default)")
    parser.add_argument("--rules", default=",".join(DEFAULT_RULE_PRIORITY),
                        help="Priority order; other rules are still included")
    args = parser.parse_args()
    chosen = select(args.input, args.output,
                    tuple(x.strip() for x in args.rules.split(",") if x.strip()), args.max)
    for issue in chosen["issues"][:12]:
        print("LIVE_SONAR_SELECTED %s %s %s" % (
            issue["key"], issue["rule"], issue.get("component", "")
        ))
    if len(chosen["issues"]) > 12:
        print("... %d additional real SonarQube issues remain queued" % (len(chosen["issues"]) - 12))
    print("Selected %d of %d genuine SonarQube Java issues for progressive review" % (
        len(chosen["issues"]), chosen["export_metadata"]["original_exported_java_issues"]
    ))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
