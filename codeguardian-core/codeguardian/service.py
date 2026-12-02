"""CodeGuardian core: bounded SonarQube findings -> verified, read-only AI proposals.

Every source path and model response is untrusted. This process never executes
repository code, applies changes, publishes PR comments or approves releases.
"""

from __future__ import annotations

import ast
import difflib
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time
from urllib.parse import urlsplit

import httpx


class GuardianError(RuntimeError):
    """A safe, operator-facing failure without credential disclosure."""


# Keep function-sized prompts bounded; this is not a whole-file rewrite tool.
MAX_FUNCTION_LINES = 180
MAX_FUNCTION_CHARS = 16_000


def _python_function(content: str, line: int):
    """Find the smallest Python function containing the Sonar line."""
    try:
        tree = ast.parse(content)
    except SyntaxError:
        return None
    candidates = [
        node for node in ast.walk(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        and node.lineno <= line <= node.end_lineno
    ]
    return min(candidates, key=lambda node: node.end_lineno - node.lineno) if candidates else None


def _mask_java(content: str) -> str:
    """Mask comments and string/char/text-block literals before matching braces."""
    result = list(content)
    state = "code"
    i = 0
    while i < len(content):
        if state == "code":
            if content.startswith("//", i):
                state, count = "line", 2
            elif content.startswith("/*", i):
                state, count = "block", 2
            elif content.startswith('"""', i):
                state, count = "text", 3
            elif content[i] in ("'", '"'):
                state, count = content[i], 1
            else:
                i += 1
                continue
            for j in range(i, min(i + count, len(content))):
                if content[j] != "\n":
                    result[j] = " "
            i += count
        elif state == "line":
            if content[i] == "\n":
                state = "code"
            else:
                result[i] = " "
            i += 1
        elif state == "block" and content.startswith("*/", i):
            result[i:i + 2] = [" ", " "]
            i += 2
            state = "code"
        elif state == "text" and content.startswith('"""', i) and (i == 0 or content[i - 1] != "\\"):
            result[i:i + 3] = [" ", " ", " "]
            i += 3
            state = "code"
        elif state in ("'", '"') and content[i] == "\\":
            result[i] = " "
            if i + 1 < len(content):
                result[i + 1] = " "
            i += 2
        elif state in ("'", '"') and content[i] == state:
            result[i] = " "
            i += 1
            state = "code"
        else:
            if content[i] != "\n":
                result[i] = " "
            i += 1
    return "".join(result)


def _java_function(content: str, line: int) -> tuple[int, int, str] | None:
    """Recognize a Java method/constructor conservatively; never guess file ranges."""
    masked = _mask_java(content)
    openings = []
    blocks = []
    for i, char in enumerate(masked):
        if char == "{":
            openings.append(i)
        elif char == "}":
            if not openings:
                return None
            blocks.append((openings.pop(), i))
    if openings:
        return None
    candidate_spans = []
    for opening, closing in blocks:
        preceding = max(masked.rfind(token, 0, opening) for token in (";", "{", "}"))
        fragment = masked[preceding + 1:opening]
        if len(fragment) > 800:
            continue
        declaration = fragment.strip()
        match = re.search(
            r"([A-Za-z_$][\w$]*)\s*\([^()]*\)\s*(?:throws\s+[\w.$,<>?]+(?:\s+[\w.$,<>?]+)*)?\s*$",
            declaration,
        )
        if not match:
            continue
        name = match.group(1)
        prefix = declaration[:match.start(1)]
        if (name in {"if", "for", "while", "switch", "catch", "try", "synchronized", "new"}
                or re.search(r"\b(class|interface|enum|record|new|return)\b", prefix)
                or "=" in prefix or "->" in prefix
                or (not prefix.strip() and not name[:1].isupper())):
            continue
        indent_offset = len(fragment) - len(fragment.lstrip())
        start_offset = preceding + 1 + indent_offset
        start_line = masked.count("\n", 0, start_offset) + 1
        end_line = masked.count("\n", 0, closing) + 1
        if not start_line <= line <= end_line:
            continue
        start_of_line = masked.rfind("\n", 0, start_offset) + 1
        end_of_line = masked.find("\n", closing)
        if end_of_line < 0:
            end_of_line = len(masked)
        if masked[start_of_line:start_offset].strip() or masked[closing + 1:end_of_line].strip():
            continue
        candidate_spans.append((start_line, end_line, content[start_of_line:opening + 1]))
    return min(candidate_spans, key=lambda span: span[1] - span[0]) if candidate_spans else None


def _function_scope(content: str, path: str, line: int) -> tuple[int, int, str | None] | None:
    if path.endswith(".py"):
        node = _python_function(content, line)
        return (node.lineno, node.end_lineno, None) if node else None
    return _java_function(content, line)


def sha256(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def git_commit(repo: Path) -> str:
    try:
        head = subprocess.check_output(
            ["git", "-C", str(repo), "rev-parse", "HEAD"],
            text=True, stderr=subprocess.DEVNULL, timeout=5,
        ).strip().lower()
    except (subprocess.SubprocessError, OSError) as exc:
        raise GuardianError("Repository must be a valid Git checkout") from exc
    if not re.fullmatch(r"[a-f0-9]{40}", head):
        raise GuardianError("Cannot pin repository to a full Git commit")
    return head


def secure_endpoint(value: str, *, allow_hosts: str = "", loopback: bool = False) -> str:
    """Accept HTTPS on approved hosts; HTTP only on explicitly local loopback."""
    parsed = urlsplit(value)
    host = (parsed.hostname or "").lower()
    permitted = {part.strip().lower() for part in allow_hosts.split(",") if part.strip()}
    local = loopback and parsed.scheme == "http" and host in {"127.0.0.1", "localhost", "::1"}
    if not local and (parsed.scheme != "https" or host not in permitted):
        raise GuardianError("Endpoint must use TLS and an approved hostname (or Ollama loopback)")
    if (not host or parsed.username or parsed.password or parsed.query or parsed.fragment
            or parsed.path not in {"", "/"} or (not local and parsed.port not in {None, 443})):
        raise GuardianError("Endpoint has unsupported or unsafe URL components")
    return value.rstrip("/")


def _parse_issue(payload: dict, project: str) -> dict | None:
    if not isinstance(payload, dict):
        raise GuardianError("Malformed SonarQube issue")
    component = payload.get("component", "")
    if not isinstance(component, str) or not component.startswith(project + ":"):
        raise GuardianError("SonarQube returned an issue outside the requested project")
    relative = component[len(project) + 1:]
    key = payload.get("key", "")
    rule = payload.get("rule", "")
    if not isinstance(key, str) or not 0 < len(key) <= 128 or not isinstance(rule, str):
        raise GuardianError("SonarQube issue missing identity or rule")
    text_range = payload.get("textRange") or {}
    if not isinstance(text_range, dict):
        raise GuardianError("Malformed SonarQube issue range")
    line = text_range.get("startLine", payload.get("line", 0))
    if type(line) is not int or line < 1:
        return None  # File-level findings cannot be safely patched on a single line.
    return {
        "sonar_key": key,
        "rule": rule,
        "file": relative,
        "line": line,
        "severity": str(payload.get("severity") or "UNKNOWN")[:32],
        "message": str(payload.get("message") or "")[:1500],
    }


def read_sonar_json(raw: dict, project: str) -> list[dict]:
    issues = raw.get("issues") if isinstance(raw, dict) else None
    if not isinstance(issues, list) or len(issues) > 10_000:
        raise GuardianError("Invalid or oversized SonarQube issue inventory")
    result = []
    known = set()
    for issue in issues:
        item = _parse_issue(issue, project)
        if item and item["sonar_key"] in known:
            raise GuardianError("Duplicate SonarQube key in the issue inventory")
        if item:
            result.append(item)
            known.add(item["sonar_key"])
    rank = {"BLOCKER": 0, "CRITICAL": 1, "MAJOR": 2, "MINOR": 3}
    return sorted(result, key=lambda i: (rank.get(i["severity"], 4), i["sonar_key"]))


def fetch_sonar(project: str, endpoint: str, token: str, allowed_hosts: str) -> list[dict]:
    # Local SonarQube often uses HTTP port 9000. Never permit remote cleartext.
    base = secure_endpoint(endpoint, allow_hosts=allowed_hosts, loopback=True)
    if not token:
        raise GuardianError("SONAR_TOKEN is required for live SonarQube access")
    found = []
    with httpx.Client(timeout=30, follow_redirects=False, trust_env=False) as client:
        for page in range(1, 22):
            try:
                response = client.get(  # NOSONAR: endpoint allowlisted by secure_endpoint
                    base + "/api/issues/search", auth=httpx.BasicAuth(token, ""),
                    params={"projects": project, "resolved": "false", "p": page, "ps": 500},
                )
                response.raise_for_status()
                payload = response.json()
            except (httpx.HTTPError, ValueError) as exc:
                raise GuardianError("SonarQube request failed (see service availability)") from exc
            if not isinstance(payload, dict) or not isinstance(payload.get("issues"), list):
                raise GuardianError("Malformed SonarQube response")
            total = (payload.get("paging") or {}).get("total", payload.get("total"))
            if type(total) is not int or total < 0 or total > 10_000:
                raise GuardianError("SonarQube total is missing or above the safety limit")
            issues = payload["issues"]
            if len(issues) > 500 or len(found) + len(issues) > total:
                raise GuardianError("Inconsistent SonarQube pagination")
            found.extend(issues)
            if len(found) == total:
                return read_sonar_json({"issues": found}, project)
            if not issues:
                raise GuardianError("SonarQube pagination ended prematurely")
    raise GuardianError("SonarQube pagination exceeded 21 pages")


def safe_source(repo: Path, relative: str, line: int, scope: str = "auto") -> dict:
    """Read a tracked source line or its enclosing function, never an arbitrary model range."""
    if scope not in {"auto", "line", "function"}:
        raise GuardianError("Unsupported review scope")
    if not isinstance(relative, str) or len(relative) > 300 or not relative:
        raise GuardianError("Unsafe source path")
    path = Path(relative)
    if (path.is_absolute() or ".." in path.parts or "\\" in relative
            or re.match(r"^[A-Za-z]:", relative) or path.suffix.lower() not in {".java", ".py"}):
        raise GuardianError("Unsafe or unsupported source path")
    try:
        tracked = subprocess.run(
            ["git", "-C", str(repo), "ls-files", "--error-unmatch", "--", relative],
            capture_output=True, timeout=5,
        )
    except (subprocess.SubprocessError, OSError) as exc:
        raise GuardianError("Could not verify source against Git index") from exc
    if tracked.returncode != 0:
        raise GuardianError("Source is not tracked in the Git repository")
    target = repo / path
    try:
        root = repo.resolve(strict=True)
        resolved = target.resolve(strict=True)
        if not resolved.is_relative_to(root) or not target.is_file() or target.is_symlink():
            raise GuardianError("Source path escapes repository or is a symlink")
        # Files inside a symlinked directory are equally unsafe.
        if any((root.joinpath(*path.parts[:index])).is_symlink() for index in range(1, len(path.parts))):
            raise GuardianError("Source path traverses a symlinked directory")
        if target.stat().st_size > 512 * 1024:
            raise GuardianError("Source file exceeds 512 KiB safety budget")
        raw = target.read_bytes()
        content = raw.decode("utf-8")
    except (OSError, UnicodeError) as exc:
        raise GuardianError("Source file is unavailable or not UTF-8") from exc
    if b"\x00" in raw:
        raise GuardianError("Binary source file is unsupported")
    lines = content.splitlines(keepends=True)
    if type(line) is not int or line < 1 or line > len(lines) or len(lines) > 10_000:
        raise GuardianError("Finding does not refer to an existing source line")
    original_line = lines[line - 1].rstrip("\r\n")
    if not original_line.strip() or len(original_line) > 2000:
        raise GuardianError("Cannot propose a safe, bounded single-line replacement")
    chosen = _function_scope(content, relative, line) if scope != "line" else None
    if scope == "function" and chosen is None:
        raise GuardianError("Cannot locate a safely bounded function for this finding")
    start, end, signature = (line, line, None)
    kind = "line"
    if chosen is not None and (chosen[1] > chosen[0] or scope == "function"):
        start, end, signature = chosen
        original_text = "\n".join(part.rstrip("\r\n") for part in lines[start - 1:end])
        if (end - start + 1 > MAX_FUNCTION_LINES or len(original_text) > MAX_FUNCTION_CHARS):
            if scope == "function":
                raise GuardianError("Enclosing function exceeds the bounded review budget")
        else:
            kind = "function"
    if kind == "line":
        start, end, signature = line, line, None
    original = "\n".join(part.rstrip("\r\n") for part in lines[start - 1:end])
    context_start, context_end = (
        (start - 1, end) if kind == "function" else
        (max(0, line - 5), min(len(lines), line + 4))
    )
    context = "".join(f"{index + 1:5d}: {lines[index]}"
                      for index in range(context_start, context_end))
    return {"file": relative, "line": line, "start_line": start, "end_line": end,
            "scope_kind": kind, "signature_prefix": signature, "original": original,
            "sha256": sha256(raw), "context": context, "raw": raw, "lines": lines}


def validate_change(source: dict, proposed: str) -> dict:
    original = source["original"]
    kind = source.get("scope_kind", "line")
    if not isinstance(proposed, str) or not proposed.strip() or "\x00" in proposed:
        raise GuardianError("Invalid or empty model replacement")
    replacement = proposed.replace("\r\n", "\n").rstrip("\n")
    if ("\r" in replacement or original.strip() == replacement.strip()
            or len(replacement) > (MAX_FUNCTION_CHARS + 4000 if kind == "function" else 2500)
            or replacement.count("\n") + 1 > (MAX_FUNCTION_LINES + 40 if kind == "function" else 1)
            or len(replacement) - len(replacement.lstrip()) != len(original) - len(original.lstrip())):
        raise GuardianError("Model output is unchanged, oversized, out of scope or shifts indentation")
    if kind not in {"line", "function"}:
        raise GuardianError("Invalid source scope")
    # Reject imports and obvious placeholder contamination on every replacement line.
    if re.search(r"\b(TODO|FIXME|PLACEHOLDER)\b|^\s*(?:import|from|package)\b",
                 replacement, re.MULTILINE):
        raise GuardianError("Model output contains placeholders or unsafe imports")
    lines = source["lines"].copy()
    start = source.get("start_line", source["line"]) - 1
    end = source.get("end_line", source["line"])
    previous = lines[start:end]
    if not previous or original != "\n".join(part.rstrip("\r\n") for part in previous):
        raise GuardianError("Source scope no longer matches the reviewed text")
    endings = {"\r\n" if part.endswith("\r\n") else "\n" for part in previous if part.endswith("\n")}
    if len(endings) > 1:
        raise GuardianError("Mixed line endings inside a function are unsupported")
    newline = next(iter(endings), "\n")
    ending = "\r\n" if previous[-1].endswith("\r\n") else "\n" if previous[-1].endswith("\n") else ""
    parts = replacement.split("\n")
    lines[start:end] = [part + (ending if i == len(parts) - 1 else newline)
                        for i, part in enumerate(parts)]
    patched = "".join(lines)
    if source["file"].endswith(".py"):
        try:
            ast.parse(patched)
        except SyntaxError as exc:
            raise GuardianError("Proposed Python code fails AST validation") from exc
    if kind == "function":
        expected_end = source["start_line"] + len(parts) - 1
        if source["file"].endswith(".py"):
            before = _python_function(source["raw"].decode("utf-8"), source["line"])
            after = _python_function(patched, source["start_line"])
            if (before is None or after is None or type(before) is not type(after)
                    or after.lineno != source["start_line"] or after.end_lineno != expected_end
                    or before.name != after.name
                    or ast.dump(before.args) != ast.dump(after.args)
                    or (ast.dump(before.returns) if before.returns is not None else None)
                    != (ast.dump(after.returns) if after.returns is not None else None)
                    or ast.dump(ast.Tuple(elts=before.decorator_list, ctx=ast.Load()))
                    != ast.dump(ast.Tuple(elts=after.decorator_list, ctx=ast.Load()))):
                raise GuardianError("Proposed Python replacement escapes or changes the function declaration")
        else:
            after = _java_function(patched, source["start_line"])
            signature = (source["signature_prefix"] or "\x00").replace("\r\n", "\n")
            if (not replacement.startswith(signature)
                    or after is None or after[0] != source["start_line"]
                    or after[1] != expected_end):
                raise GuardianError("Proposed Java replacement changes the method boundary or signature")
    diff = "".join(difflib.unified_diff(
        source["lines"], lines, fromfile="a/" + source["file"],
        tofile="b/" + source["file"],
    ))
    return {"proposed_code": replacement, "diff": diff,
            "patched_sha256": sha256(patched.encode("utf-8")), "static_validation": "passed",
            "compilation": "not_run", "tests": "not_run", "approved": False}


def atomic_json(target: Path, report: dict) -> None:
    if target.is_symlink() or not target.parent.is_dir():
        raise GuardianError("Output parent must exist and destination must not be a symlink")
    handle, path = tempfile.mkstemp(prefix=".codeguardian-", suffix=".json", dir=str(target.parent))
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as out:
            json.dump(report, out, indent=2, ensure_ascii=False)
            out.write("\n")
            out.flush()
            os.fsync(out.fileno())
        os.replace(path, target)  # NOSONAR: atomic write to validated CLI output path
    finally:
        if os.path.exists(path):
            os.unlink(path)
