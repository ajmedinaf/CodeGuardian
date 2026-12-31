"""Append-only decision log with a hash chain.

Every accept/reject/undo is recorded as one JSON line in
``.codeguardian/audit.jsonl`` inside the reviewed project. Each line
carries the hash of the previous line, so edits or deletions break the
chain and ``codeguardian audit verify`` can prove it. Only rule ids,
paths, line numbers and hashes are stored: never code, prompts or secrets.

The reviewed project is untrusted input, so a ``.codeguardian`` directory or
``audit.jsonl`` that is a symlink is refused: following it would let a
hostile repository redirect our appends (or reads) outside the project.
Reads are size-capped so a planted giant log cannot exhaust memory.
"""

from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path
from typing import Any

AUDIT_DIR = ".codeguardian"
AUDIT_FILE = "audit.jsonl"
GENESIS = "0" * 64
# ~50k decisions at ~300 bytes each; far beyond any real review session.
MAX_AUDIT_BYTES = 16 * 1024 * 1024


def audit_path(root: Path) -> Path:
    return root / AUDIT_DIR / AUDIT_FILE


def _safe_path(root: Path) -> Path | None:
    """The audit path, or None if any component is a symlink."""
    folder = root / AUDIT_DIR
    path = folder / AUDIT_FILE
    if folder.is_symlink() or path.is_symlink():
        return None
    return path


def _read_lines(path: Path) -> list[str] | None:
    """Log lines, or None if the file is implausibly large or not UTF-8."""
    if path.stat().st_size > MAX_AUDIT_BYTES:
        return None
    with path.open("rb") as stream:
        raw = stream.read(MAX_AUDIT_BYTES + 1)
    if len(raw) > MAX_AUDIT_BYTES:
        return None
    try:
        return raw.decode("utf-8").strip().splitlines()
    except UnicodeDecodeError:
        return None


def _entry_hash(entry: dict[str, Any]) -> str:
    payload = json.dumps(entry, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(payload.encode()).hexdigest()


def record(root: Path, event: str, finding: dict[str, Any]) -> None:
    """Append one decision. Best effort: auditing must never break review."""
    try:
        path = _safe_path(root)
        if path is None:
            return
        path.parent.mkdir(exist_ok=True)
        if path.parent.is_symlink() or path.is_symlink():
            return
        previous = GENESIS
        if path.exists():
            lines = _read_lines(path)
            if lines is None:
                return  # oversized planted log: do not grow it further
            if lines:
                last = json.loads(lines[-1])
                claimed = last.get("hash") if isinstance(last, dict) else None
                previous = claimed if isinstance(claimed, str) else GENESIS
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
    except (OSError, ValueError, AttributeError, TypeError):
        pass


def verify(root: Path) -> tuple[bool, int, str]:
    """(ok, entries, problem) for the project's audit chain."""
    path = _safe_path(root)
    if path is None:
        return False, 0, ".codeguardian/audit.jsonl is a symlink; not followed"
    if not path.exists():
        return True, 0, ""
    try:
        lines = _read_lines(path)
    except OSError:
        return False, 0, "audit log could not be read"
    if lines is None:
        return False, 0, "audit log is larger than 16 MiB or not UTF-8; not read"
    previous = GENESIS
    count = 0
    for number, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            entry = json.loads(line)
        except ValueError:
            return False, count, f"line {number} is not valid JSON"
        if not isinstance(entry, dict):
            return False, count, f"line {number} is not a JSON object"
        claimed = entry.pop("hash", "")
        if entry.get("previous") != previous:
            return False, count, f"line {number} does not chain to the previous entry"
        if _entry_hash(entry) != claimed:
            return False, count, f"line {number} was modified after it was written"
        previous = claimed
        count += 1
    return True, count, ""
