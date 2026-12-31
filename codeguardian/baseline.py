"""A committed baseline of known findings, so CI only fails on new ones.

A finding is identified by a stable fingerprint: its rule, its file and the
(redacted, whitespace-normalised) text of the offending line. The line number
is deliberately not part of the identity, so inserting code above a known
finding does not resurrect it as "new". Editing the line itself does change
the fingerprint, which is the point: changed code gets reviewed again.

Identical findings (same rule, same file, same line text) share a fingerprint
and are tracked by count: if the baseline holds two copies and the scan finds
three, exactly one is new.

The baseline file is plain, versioned JSON meant to be committed next to the
code it describes, by default as ``.codeguardian-baseline.json`` in the
project root.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .errors import GuardianError
from .files import redact, write_text_atomic

BASELINE_FILENAME = ".codeguardian-baseline.json"
BASELINE_VERSION = 1

_MAX_BASELINE_BYTES = 24 * 1024 * 1024
_FINGERPRINT = re.compile(r"[0-9a-f]{64}")


class BaselineError(GuardianError):
    """The baseline file is missing, unreadable or not a valid baseline."""


def _normalise_path(path: object) -> str:
    text = str(path or "").replace("\\", "/")
    while text.startswith("./"):
        text = text[2:]
    return text


def _line_text(finding: Mapping[str, Any]) -> str:
    """The text that identifies a finding, redacted and whitespace-normalised.

    Project findings carry it as ``snippet`` (already redacted). The fallbacks
    keep raw imported rows usable, at the cost of coarser identity.
    """
    for key in ("snippet", "context", "message", "title"):
        value = finding.get(key)
        if isinstance(value, str) and value.strip():
            return " ".join(redact(value).split())
    return ""


def fingerprint(finding: Mapping[str, Any]) -> str:
    """Stable identity of one finding: rule + file + line text, never the line number."""
    identity = "\0".join((
        "codeguardian-baseline/v1",
        str(finding.get("rule") or ""),
        _normalise_path(finding.get("path")),
        _line_text(finding),
    ))
    return hashlib.sha256(identity.encode("utf-8")).hexdigest()


def _eligible(finding: Mapping[str, Any]) -> bool:
    """Only open findings belong in a baseline; decided ones are already handled."""
    return finding.get("status") in (None, "open")


@dataclass(frozen=True)
class BaselineComparison:
    """One scan measured against a baseline."""

    new: list[dict[str, Any]]
    known: list[dict[str, Any]]
    # Baseline entries (copies) whose "count" is how many copies disappeared.
    resolved: list[dict[str, Any]]

    @property
    def summary(self) -> dict[str, int]:
        return {
            "new": len(self.new),
            "known": len(self.known),
            "resolved": sum(entry["count"] for entry in self.resolved),
        }


class Baseline:
    """The known findings of one project, loaded from or ready to save to JSON."""

    def __init__(self, entries: Iterable[Mapping[str, Any]]):
        self._entries: dict[str, dict[str, Any]] = {}
        for entry in entries:
            checked = self._check_entry(entry)
            if checked["fingerprint"] in self._entries:
                raise BaselineError(
                    "Corrupt baseline: duplicate fingerprint "
                    + checked["fingerprint"][:12] + "…; regenerate the baseline.")
            self._entries[checked["fingerprint"]] = checked

    # -- construction ------------------------------------------------------

    @classmethod
    def from_findings(cls, findings: Iterable[Mapping[str, Any]]) -> Baseline:
        """Build a baseline from a scan's findings (open ones; others are skipped)."""
        grouped: dict[str, dict[str, Any]] = {}
        for finding in findings:
            if not _eligible(finding):
                continue
            mark = fingerprint(finding)
            entry = grouped.get(mark)
            if entry is None:
                line = finding.get("line")
                entry = grouped[mark] = {
                    "fingerprint": mark,
                    "rule": str(finding.get("rule") or ""),
                    "path": _normalise_path(finding.get("path")),
                    "severity": str(finding.get("severity") or ""),
                    "count": 0,
                    # Informational only, to help a human find it; never identity.
                    "line": line if type(line) is int and line > 0 else None,
                    "snippet": redact(str(finding.get("snippet") or "").strip())[:200],
                }
            entry["count"] += 1
            line = finding.get("line")
            if type(line) is int and line > 0 and (entry["line"] is None or line < entry["line"]):
                entry["line"] = line
        return cls(grouped.values())

    @classmethod
    def load(cls, path: Path) -> Baseline:
        """Read a baseline file. Missing or corrupt files raise BaselineError."""
        path = Path(path)
        if not path.is_file():
            raise BaselineError(
                f"Baseline file not found: {path}. Create one first "
                "(e.g. `codeguardian scan --write-baseline`), then commit it.")
        try:
            if path.stat().st_size > _MAX_BASELINE_BYTES:
                raise BaselineError(f"Baseline file is larger than 24 MiB: {path}")
            data = json.loads(path.read_text(encoding="utf-8-sig"))
        except BaselineError:
            raise
        except (OSError, ValueError) as exc:
            raise BaselineError(
                f"Could not read the baseline {path}: {exc}. "
                "Fix it or regenerate it with `codeguardian scan --write-baseline`.") from exc
        if not isinstance(data, dict):
            raise BaselineError(f"Corrupt baseline {path}: expected a JSON object.")
        version = data.get("version")
        if version != BASELINE_VERSION:
            raise BaselineError(
                f"Unsupported baseline version {version!r} in {path} "
                f"(this CodeGuardian reads version {BASELINE_VERSION}); "
                "regenerate it with `codeguardian scan --write-baseline`.")
        entries = data.get("entries")
        if not isinstance(entries, list):
            raise BaselineError(f"Corrupt baseline {path}: \"entries\" must be a list.")
        try:
            return cls(entries)
        except BaselineError as exc:
            raise BaselineError(f"Corrupt baseline {path}: {exc}") from exc

    @staticmethod
    def _check_entry(entry: Mapping[str, Any]) -> dict[str, Any]:
        if not isinstance(entry, Mapping):
            raise BaselineError("each entry must be an object")
        mark = entry.get("fingerprint")
        if not isinstance(mark, str) or not _FINGERPRINT.fullmatch(mark):
            raise BaselineError("an entry has no valid fingerprint")
        rule, path = entry.get("rule"), entry.get("path")
        if not isinstance(rule, str) or not isinstance(path, str):
            raise BaselineError(f"entry {mark[:12]}… needs string \"rule\" and \"path\"")
        count = entry.get("count", 1)
        if type(count) is not int or count < 1:
            raise BaselineError(f"entry {mark[:12]}… has an invalid \"count\"")
        line = entry.get("line")
        return {
            "fingerprint": mark,
            "rule": rule,
            "path": _normalise_path(path),
            "severity": entry.get("severity") if isinstance(entry.get("severity"), str) else "",
            "count": count,
            "line": line if type(line) is int and line > 0 else None,
            "snippet": entry.get("snippet") if isinstance(entry.get("snippet"), str) else "",
        }

    # -- use ---------------------------------------------------------------

    def __len__(self) -> int:
        """Total known findings, counting identical copies."""
        return sum(entry["count"] for entry in self._entries.values())

    @property
    def entries(self) -> list[dict[str, Any]]:
        """Copies of the entries, sorted for stable diffs in version control."""
        rows = [dict(entry) for entry in self._entries.values()]
        return sorted(rows, key=lambda e: (e["path"], e["rule"], e["fingerprint"]))

    def to_dict(self) -> dict[str, Any]:
        # No timestamp: regenerating an unchanged baseline must be a no-op diff.
        return {"version": BASELINE_VERSION, "tool": "codeguardian", "entries": self.entries}

    def save(self, path: Path) -> Path:
        """Write the baseline as JSON. The parent folder must already exist."""
        path = Path(path)
        try:
            write_text_atomic(
                path, json.dumps(self.to_dict(), indent=2, ensure_ascii=False) + "\n")
        except OSError as exc:
            raise BaselineError(f"Could not write the baseline {path}: {exc}") from exc
        return path

    def compare(self, findings: Iterable[Mapping[str, Any]]) -> BaselineComparison:
        """Split a scan into new and known findings, and list what was resolved.

        Copies are matched by count: with two identical known findings and
        three in the scan, two are known and one is new. Non-open findings
        (accepted/rejected) are ignored, as in from_findings().
        """
        remaining: Counter[str] = Counter(
            {mark: entry["count"] for mark, entry in self._entries.items()})
        new, known = [], []
        for finding in findings:
            if not _eligible(finding):
                continue
            mark = fingerprint(finding)
            if remaining[mark] > 0:
                remaining[mark] -= 1
                known.append(dict(finding))
            else:
                new.append(dict(finding))
        resolved = [
            dict(self._entries[mark], count=left)
            for mark, left in remaining.items() if left > 0
        ]
        resolved.sort(key=lambda e: (e["path"], e["rule"], e["fingerprint"]))
        return BaselineComparison(new=new, known=known, resolved=resolved)


def default_baseline_path(root: Path) -> Path:
    """Where a project's baseline lives unless told otherwise."""
    return Path(root) / BASELINE_FILENAME


def build_baseline(findings: Iterable[Mapping[str, Any]]) -> Baseline:
    return Baseline.from_findings(findings)


def load_baseline(path: Path) -> Baseline:
    return Baseline.load(path)


def write_baseline(findings: Iterable[Mapping[str, Any]], path: Path) -> Baseline:
    """Create a baseline from findings and write it to path in one step."""
    baseline = Baseline.from_findings(findings)
    baseline.save(path)
    return baseline


def filter_findings(findings: Iterable[Mapping[str, Any]],
                    baseline: Baseline) -> BaselineComparison:
    """compare() as a free function, for callers that prefer that style."""
    return baseline.compare(findings)
