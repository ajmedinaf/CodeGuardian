"""Import findings from other analysers: SARIF 2.1 or a SonarQube issues export."""

from __future__ import annotations

import json
from pathlib import Path
from urllib.parse import unquote, urlsplit

from .errors import GuardianError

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


def _sarif(data: dict, root: Path):
    for run in data["runs"]:
        tool = run.get("tool", {}).get("driver", {}).get("name", "SARIF")
        for result in run.get("results", []):
            location = result["locations"][0]["physicalLocation"]
            yield (
                f"{tool}: {result.get('ruleId', 'finding')}",
                _SEVERITY.get(result.get("level", "warning"), "medium"),
                result.get("message", {}).get("text", ""),
                _relative(location["artifactLocation"]["uri"], root),
                location.get("region", {}).get("startLine"),
            )


def _sonar(data: dict, root: Path):
    for issue in data["issues"]:
        component = issue.get("component", "")
        yield (
            "Sonar: " + issue.get("rule", "finding"),
            _SEVERITY.get(issue.get("severity"), "medium"),
            issue.get("message", ""),
            _relative(component.split(":", 1)[-1], root),
            (issue.get("textRange") or {}).get("startLine", issue.get("line")),
        )


def load_report(report: Path, root: Path) -> list[dict]:
    """Normalise a report. Entries without a file and line are skipped."""
    try:
        if report.stat().st_size > 24 * 1024 * 1024:
            raise GuardianError("Findings report is larger than 24 MiB")
        # The path is the user's own --findings argument and is only read.
        data = json.loads(report.read_text(encoding="utf-8-sig"))  # NOSONAR
        reader = _sarif if "runs" in data else _sonar
        rows = list(reader(data, root))[:5000]
    except (OSError, ValueError, KeyError, IndexError, TypeError, AttributeError) as exc:
        raise GuardianError("Could not read the report. Use SARIF or a SonarQube "
                            "/api/issues/search export.") from exc
    return [
        {"rule": str(rule)[:200], "severity": severity, "message": str(message)[:1000],
         "path": path, "line": line}
        for rule, severity, message, path, line in rows
        if path and type(line) is int and line > 0
    ]
