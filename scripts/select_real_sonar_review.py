#!/usr/bin/env python3
"""Choose explicitly documented, low-risk review targets from REAL Sonar data.

Input issues are the original objects emitted by SonarQube /api/issues/search.
No issue body, key, rule, severity, message, path or source line is rewritten.
The full export is retained separately for independent auditing.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path


def select(source: Path, output: Path, preferred_rules: tuple[str, ...], limit: int) -> dict:
    payload = json.loads(source.read_text(encoding="utf-8"))
    metadata = payload.get("export_metadata", {})
    if metadata.get("kind") != "live_sonarqube_api_export":
        raise ValueError("Input is not an authenticated real SonarQube API export")
    original = payload.get("issues")
    if not isinstance(original, list) or not original:
        raise ValueError("No real issues available for review")
    if limit < 1 or limit > 20 or not preferred_rules:
        raise ValueError("Invalid review selection configuration")
    selected = []
    for rule in preferred_rules:
        for issue in original:
            path = str(issue.get("component", "")).split(":", 1)[-1]
            text_range = issue.get("textRange") or {}
            line = text_range.get("startLine", issue.get("line"))
            if (
                issue.get("rule") == rule
                and path.startswith("src/main/java/")
                and path.endswith(".java")
                and isinstance(line, int) and line > 0
                and issue not in selected
            ):
                selected.append(issue)
                if len(selected) >= limit:
                    break
        if len(selected) >= limit:
            break
    if not selected:
        raise ValueError("None of the chosen static-analysis rules was present")
    result = {
        "issues": selected,
        "export_metadata": {
            **metadata,
            "kind": "live_sonarqube_api_filtered_subreview",
            "selection_method": "explicit_source_rules_in_priority_order",
            "rule_priority": list(preferred_rules),
            "review_limit": limit,
            "reviewed_count": len(selected),
            "original_exported_java_issues": len(original),
            "preserved_original_sonar_keys": [issue["key"] for issue in selected],
            "note": "Subset of genuine Sonar issues, not manually authored findings",
        },
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--max", type=int, default=1)
    parser.add_argument("--rules", default="java:S9354,java:S3984,java:S1656")
    args = parser.parse_args()
    chosen = select(args.input, args.output,
                    tuple(x.strip() for x in args.rules.split(",") if x.strip()), args.max)
    for issue in chosen["issues"]:
        print("LIVE_SONAR_SELECTED %s %s %s" % (
            issue["key"], issue["rule"], issue.get("component", "")
        ))
    print("Reviewed %d of %d genuine SonarQube Java issues" % (
        len(chosen["issues"]), chosen["export_metadata"]["original_exported_java_issues"]
    ))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
