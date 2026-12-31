"""Turn a Fix into new file content, a reviewable diff and automatic checks."""

from __future__ import annotations

import ast
import codecs
import difflib
from collections import Counter
from typing import Any

from .errors import GuardianError
from .rules import Fix, analyze


def _add_imports(data: bytes, statements: list[str]) -> bytes:
    """Insert missing imports after the module docstring and existing imports."""
    try:
        tree = ast.parse(data)
    except (SyntaxError, ValueError, RecursionError) as exc:
        raise GuardianError("The patched file would not be valid Python") from exc
    present = {ast.unparse(n) for n in tree.body if isinstance(n, (ast.Import, ast.ImportFrom))}
    missing = [s for s in dict.fromkeys(statements) if s not in present]
    if not missing:
        return data
    mark = codecs.BOM_UTF8 if data.startswith(codecs.BOM_UTF8) else b""
    lines = data[len(mark):].splitlines(keepends=True)
    eol = b"\r\n" if b"\r\n" in data else b"\n"
    index = 0
    while index < len(lines) and lines[index].startswith(b"#"):
        index += 1
    # Walk the leading docstring and import block; insert right after it.
    for position, node in enumerate(tree.body):
        docstring = position == 0 and isinstance(node, ast.Expr) and isinstance(
            getattr(node.value, "value", None), str)
        if not (docstring or isinstance(node, (ast.Import, ast.ImportFrom))):
            break
        index = node.end_lineno or index
    lines[index:index] = [s.encode() + eol for s in missing]
    return mark + b"".join(lines)


def apply_fix(path: str, data: bytes, fix: Fix) -> bytes:
    result, previous = data, len(data) + 1
    for start, end, text in sorted(fix.spans, reverse=True):
        if not 0 <= start <= end <= len(data) or end > previous:
            raise GuardianError("Proposed edits overlap or fall outside the file")
        result = result[:start] + text.encode("utf-8") + result[end:]
        previous = start
    if path.endswith(".py"):
        if fix.imports:
            result = _add_imports(result, fix.imports)
        try:
            ast.parse(result)
        except (SyntaxError, ValueError, RecursionError) as exc:
            raise GuardianError("The patched file would not be valid Python") from exc
    if result == data:
        raise GuardianError("The proposal does not change anything")
    return result


def unified_diff(path: str, before: bytes, after: bytes) -> str:
    return "".join(
        line if line.endswith("\n") else line + "\n"
        for line in difflib.unified_diff(
            before.decode("utf-8").splitlines(keepends=True),
            after.decode("utf-8").splitlines(keepends=True),
            "a/" + path, "b/" + path,
        )
    )


def check_patch(path: str, before: bytes, after: bytes, rule: str) -> list[dict[str, Any]]:
    """Re-run the built-in rules on the result. These inform; the human decides."""
    old = Counter(hit.rule for hit in analyze(path, before))
    new = Counter(hit.rule for hit in analyze(path, after))
    checks = []
    if path.endswith(".py"):
        checks.append({"ok": True, "label": "Python syntax is valid"})
    if old[rule]:
        fixed = new[rule] < old[rule]
        checks.append({"ok": fixed, "label":
                       "Re-scan: this finding is gone" if fixed else
                       "Re-scan: this finding is still there"})
        added = sorted((new - old).elements())
        checks.append({"ok": not added, "label":
                       "New findings: " + ", ".join(added) if added else
                       "No new findings introduced"})
    else:
        checks.append({"ok": None, "label": "Imported finding: re-run your analyser to confirm"})
    return checks
