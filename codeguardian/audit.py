"""Append-only decision log with a hash chain.

Every accept/reject/undo is recorded as one JSON line in
``.codeguardian/audit.jsonl`` inside the reviewed project. Each line
carries the hash of the previous line, so edits or deletions break the
chain and ``codeguardian audit verify`` can prove it. Only rule ids,
paths, line numbers and hashes are stored: never code, prompts or secrets.
"""

from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path

AUDIT_DIR = ".codeguardian"
AUDIT_FILE = "audit.jsonl"
GENESIS = "0" * 64


def audit_path(root: Path) -> Path:
    return root / AUDIT_DIR / AUDIT_FILE


def _entry_hash(entry: dict) -> str:
    payload = json.dumps(entry, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(payload.encode()).hexdigest()


def record(root: Path, event: str, finding: dict) -> None:
    """Append one decision. Best effort: auditing must never break review."""
    try:
        path = audit_path(root)
        path.parent.mkdir(exist_ok=True)
        previous = GENESIS
        if path.exists():
            lines = path.read_text(encoding="utf-8").strip().splitlines()
            if lines:
                previous = json.loads(lines[-1]).get("hash", GENESIS)
        entry = {
            "time": int(time.time()),
            "event": event,
            "rule": finding.get("rule", ""),
            "path": finding.get("path", ""),
            "line": finding.get("line", 0),
            "severity": finding.get("severity", ""),
            "file_sha256": finding.get("sha", ""),
            "previous": previous,
        }
        entry["hash"] = _entry_hash(entry)
        with path.open("a", encoding="utf-8") as stream:
            stream.write(json.dumps(entry, sort_keys=True) + "\n")
    except (OSError, ValueError):
        pass


def verify(root: Path) -> tuple[bool, int, str]:
    """(ok, entries, problem) for the project's audit chain."""
    path = audit_path(root)
    if not path.exists():
        return True, 0, ""
    previous = GENESIS
    count = 0
    for number, line in enumerate(
            path.read_text(encoding="utf-8").strip().splitlines(), 1):
        if not line.strip():
            continue
        try:
            entry = json.loads(line)
        except ValueError:
            return False, count, f"line {number} is not valid JSON"
        claimed = entry.pop("hash", "")
        if entry.get("previous") != previous:
            return False, count, f"line {number} does not chain to the previous entry"
        if _entry_hash(entry) != claimed:
            return False, count, f"line {number} was modified after it was written"
        previous = claimed
        count += 1
    return True, count, ""
