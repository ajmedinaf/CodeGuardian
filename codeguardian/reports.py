"""Findings reports: import SARIF/SonarQube exports, export SARIF 2.1.0.

The export targets GitHub code scanning (Security tab): one run, the rules
that actually fired, relative artifact URIs and a stable partial fingerprint
per result (the baseline identity), so alerts survive line movement.
"""

from __future__ import annotations

import itertools
import json
import re
from collections.abc import Iterable, Iterator, Mapping
from pathlib import Path
from typing import Any
from urllib.parse import quote, unquote, urlsplit

from . import __version__
from .baseline import fingerprint
from .errors import GuardianError
from .files import redact, write_text_atomic

_SEVERITY = {
    "error": "high", "warning": "medium", "note": "low", "none": "low",
    "BLOCKER": "high", "CRITICAL": "high", "MAJOR": "medium", "MINOR": "low", "INFO": "low",
}


def _relative(uri: str, root: Path) -> str | None:
    parsed = urlsplit(uri)
    if parsed.scheme not in {"", "file"}:
        return None
    path = Path(unquote(parsed.path))
    if path.is_absolute():
        try:
            path = path.relative_to(root.resolve())
        except ValueError:
            return None
    return None if ".." in path.parts else path.as_posix()


def _sarif(data: dict[str, Any], root: Path) -> Iterator[tuple[str, str, Any, str | None, Any]]:
    for run in data["runs"]:
        driver = run.get("tool", {}).get("driver", {})
        tool = driver.get("name", "SARIF")
        defaults = {rule.get("id"): rule.get("defaultConfiguration", {}).get("level")
                    for rule in driver.get("rules", []) if isinstance(rule, dict)}
        for result in run.get("results", []):
            try:
                location = result["locations"][0]["physicalLocation"]
                uri = location["artifactLocation"]["uri"]
                line = location.get("region", {}).get("startLine")
            except (KeyError, IndexError, TypeError, AttributeError):
                continue  # one malformed result must not lose the whole report
            level = (result.get("level")
                     or defaults.get(str(result.get("ruleId") or "")) or "warning")
            message = result.get("message", {})
            yield (
                f"{tool}: {result.get('ruleId', 'finding')}",
                _SEVERITY.get(str(level).lower(), "medium"),
                message.get("text", "") if isinstance(message, dict) else "",
                _relative(uri, root),
                line,
            )


def _sonar(data: dict[str, Any], root: Path) -> Iterator[tuple[str, str, Any, str | None, Any]]:
    for issue in data["issues"]:
        if not isinstance(issue, dict):
            continue
        component = str(issue.get("component") or "")
        severity = issue.get("severity")
        if severity is None:  # newer exports carry it under impacts
            impacts = issue.get("impacts")
            first = impacts[0] if isinstance(impacts, list) and impacts else {}
            severity = {"HIGH": "CRITICAL", "MEDIUM": "MAJOR", "LOW": "MINOR"}.get(
                str(first.get("severity") or "") if isinstance(first, dict) else "")
        yield (
            "Sonar: " + str(issue.get("rule") or "finding"),
            _SEVERITY.get(str(severity or ""), "medium"),
            issue.get("message", ""),
            _relative(component.split(":", 1)[-1], root),
            (issue.get("textRange") or {}).get("startLine", issue.get("line")),
        )


def load_report(report: Path, root: Path) -> list[dict[str, Any]]:
    """Normalise a report. Entries without a file and line are skipped."""
    if not report.is_file():
        raise GuardianError(
            f"Findings report not found: {report}. Pass a SARIF or SonarQube "
            "issues JSON file with --findings.")
    try:
        if report.stat().st_size > 24 * 1024 * 1024:
            raise GuardianError("Findings report is larger than 24 MiB")
        # The path is the user's own --findings argument and is only read.
        data = json.loads(report.read_text(encoding="utf-8-sig"))  # NOSONAR
        reader = _sarif if "runs" in data else _sonar
        rows = list(itertools.islice(reader(data, root), 5000))
    except (OSError, ValueError, KeyError, IndexError, TypeError, AttributeError) as exc:
        raise GuardianError("Could not read the report. Use SARIF or a SonarQube "
                            "/api/issues/search export.") from exc
    return [
        {"rule": str(rule)[:200], "severity": severity, "message": str(message)[:1000],
         "path": path, "line": line}
        for rule, severity, message, path, line in rows
        if path and type(line) is int and line > 0
    ]


# -- SARIF export -----------------------------------------------------------

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"

_LEVEL = {"high": "error", "medium": "warning", "low": "note"}
# Coarse scores for GitHub's security-severity ordering; not a CVSS claim.
_SECURITY_SEVERITY = {"high": "8.0", "medium": "5.0", "low": "2.0"}
_RULE_ID_OK = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/-]*")


def _sarif_rule_id(rule: str) -> str:
    """A SARIF-safe rule id. Imported rules ("Sonar: java:S123") are slugified."""
    if _RULE_ID_OK.fullmatch(rule):
        return rule
    slug = re.sub(r"[^A-Za-z0-9._/-]+", "-", rule).strip("-/.")
    slug = re.sub(r"-{2,}", "-", slug)
    return slug or "finding"


def _rule_name(rule_id: str) -> str:
    """PascalCase display name, as SARIF reportingDescriptor.name expects."""
    words = re.split(r"[^A-Za-z0-9]+", rule_id)
    return "".join(word[:1].upper() + word[1:] for word in words if word) or "Finding"


def _sarif_uri(path: object, root: Path | None) -> str:
    """A relative, percent-encoded artifact URI; absolute paths never leak."""
    text = str(path or "").replace("\\", "/")
    if not text:
        raise GuardianError("Cannot export a finding without a file path to SARIF.")
    if re.match(r"[A-Za-z]:/", text):
        raise GuardianError(f"Cannot export {text} to SARIF: not a project-relative path.")
    candidate = Path(text)
    if candidate.is_absolute():
        if root is None:
            raise GuardianError(
                f"Cannot export {text} to SARIF: pass the project root so the "
                "path can be made relative.")
        try:
            candidate = candidate.relative_to(Path(root).resolve())
        except ValueError:
            raise GuardianError(
                f"Cannot export {text} to SARIF: it is outside the project root.") from None
        text = candidate.as_posix()
    while text.startswith("./"):
        text = text[2:]
    if not text or ".." in Path(text).parts:
        raise GuardianError(f"Cannot export {path!r} to SARIF: not a project-relative path.")
    return quote(text, safe="/._-~")


def _rule_metadata(rule: str, finding: Mapping[str, Any],
                   known: Mapping[str, Any]) -> dict[str, Any]:
    """Driver metadata for one rule: built-in text, or generic for imported rules."""
    rule_id = _sarif_rule_id(rule)
    if rule in known:
        severity, title, why = known[rule]
    else:  # imported from SARIF/Sonar: only the finding itself describes it
        severity = str(finding.get("severity") or "medium")
        title = str(finding.get("title") or rule)
        why = str(finding.get("message") or title)
    return {
        "id": rule_id,
        "name": _rule_name(rule_id),
        "shortDescription": {"text": title},
        "fullDescription": {"text": why},
        "help": {"text": why},
        "defaultConfiguration": {"level": _LEVEL.get(severity, "warning")},
        "properties": {
            "tags": ["security"],
            "security-severity": _SECURITY_SEVERITY.get(severity, "5.0"),
        },
    }


def to_sarif(findings: Iterable[Mapping[str, Any]], root: Path | None = None, *,
             tool_name: str = "CodeGuardian",
             tool_version: str | None = None) -> dict[str, Any]:
    """Build a SARIF 2.1.0 log from Project findings, ready for GitHub Security.

    Only open findings are exported (status absent counts as open). Results
    are sorted by file, line and rule so repeated exports diff cleanly. Each
    result carries the baseline fingerprint as a partial fingerprint, which is
    what keeps a GitHub alert the same alert when lines move. ``root`` is only
    needed when a finding's path is absolute; Project paths are relative.
    """
    from .rules import RULES  # deferred: importing a report must stay light

    rows = [finding for finding in findings
            if finding.get("status") in (None, "open")]
    def order(finding: Mapping[str, Any]) -> tuple[str, int, str]:
        path = str(finding.get("path") or "").replace("\\", "/")
        while path.startswith("./"):
            path = path[2:]
        line = finding.get("line")
        return path, line if type(line) is int else 0, str(finding.get("rule") or "")

    rows.sort(key=order)
    rules: dict[str, dict[str, Any]] = {}
    results = []
    for finding in rows:
        rule = str(finding.get("rule") or "")
        if not rule:
            raise GuardianError("Cannot export a finding without a rule to SARIF.")
        line = finding.get("line")
        if type(line) is not int or line < 1:
            raise GuardianError(
                f"Cannot export {rule} in {finding.get('path')!r} to SARIF: "
                "it has no valid line number.")
        if rule not in rules:
            metadata = _rule_metadata(rule, finding, RULES)
            taken = {other["id"] for other in rules.values()}
            suffix = 2
            while metadata["id"] in taken:  # two imported ids slugified alike
                metadata["id"] = f"{_sarif_rule_id(rule)}-{suffix}"
                suffix += 1
            rules[rule] = metadata
        title = str(finding.get("title") or "")
        message = str(finding.get("message") or "")
        text = message or title or rule
        if title and title not in text:
            text = f"{title}. {text}"
        region: dict[str, Any] = {"startLine": line}
        snippet = str(finding.get("snippet") or "").strip()
        if snippet:
            region["snippet"] = {"text": redact(snippet)[:200]}
        result = {
            "ruleId": rules[rule]["id"],
            "level": _LEVEL.get(str(finding.get("severity") or ""), "warning"),
            "message": {"text": text},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": _sarif_uri(finding.get("path"), root)},
                    "region": region,
                },
            }],
            "partialFingerprints": {"codeguardian/v1": fingerprint(finding)},
        }
        properties = {key: finding[key] for key in ("severity", "confidence", "area")
                      if isinstance(finding.get(key), str) and finding[key]}
        if properties:
            result["properties"] = properties
        results.append(result)
    ordered_rules = [rules[rule] for rule in sorted(rules, key=lambda r: rules[r]["id"])]
    index = {rule["id"]: n for n, rule in enumerate(ordered_rules)}
    for result in results:
        result["ruleIndex"] = index[result["ruleId"]]
    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [{
            "tool": {"driver": {
                "name": tool_name,
                "version": tool_version or __version__,
                "informationUri": "https://github.com/ajmedinaf/CodeGuardian",
                "rules": ordered_rules,
            }},
            "automationDetails": {"id": "codeguardian"},
            "results": results,
        }],
    }


def write_sarif(findings: Iterable[Mapping[str, Any]], path: Path, root: Path | None = None,
                **options: Any) -> Path:
    """Export findings to a SARIF file (see to_sarif for the options)."""
    path = Path(path)
    document = to_sarif(findings, root, **options)
    try:
        write_text_atomic(path, json.dumps(document, indent=2, ensure_ascii=False) + "\n")
    except OSError as exc:
        raise GuardianError(f"Could not write the SARIF report {path}: {exc}") from exc
    return path
