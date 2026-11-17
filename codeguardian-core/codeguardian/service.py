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
    base = secure_endpoint(endpoint, allow_hosts=allowed_hosts)
    if not token:
        raise GuardianError("SONAR_TOKEN is required for live SonarQube access")
    found = []
    with httpx.Client(timeout=30, follow_redirects=False, trust_env=False) as client:
        for page in range(1, 22):
            try:
                response = client.get(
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


def safe_source(repo: Path, relative: str, line: int) -> dict:
    """Read only a regular tracked file under the requested Git checkout."""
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
    snippet = "".join(f"{index + 1:5d}: {lines[index]}" for index in range(max(0, line - 5), min(len(lines), line + 4)))
    return {"file": relative, "line": line, "original": original_line, "sha256": sha256(raw),
            "context": snippet, "raw": raw, "lines": lines}


def validate_change(source: dict, proposed: str) -> dict:
    original = source["original"]
    if (not isinstance(proposed, str) or not proposed.strip()
            or "\n" in proposed or "\r" in proposed or "\x00" in proposed
            or len(proposed) > 2500 or original.strip() == proposed.strip()
            or len(proposed) - len(proposed.lstrip()) != len(original) - len(original.lstrip())):
        raise GuardianError("Model output is unchanged, multiline, oversized or shifts indentation")
    # Reject importing new symbols and obvious instruction-contamination.
    if re.search(r"\b(TODO|FIXME|PLACEHOLDER)\b|^\s*(?:import|from|package)\b", proposed):
        raise GuardianError("Model output contains placeholders or unsafe imports")
    lines = source["lines"].copy()
    target = source["line"] - 1
    old = lines[target]
    ending = "\r\n" if old.endswith("\r\n") else "\n" if old.endswith("\n") else ""
    lines[target] = proposed + ending
    patched = "".join(lines)
    if source["file"].endswith(".py"):
        try:
            ast.parse(patched)
        except SyntaxError as exc:
            raise GuardianError("Proposed Python code fails AST validation") from exc
    diff = "".join(difflib.unified_diff(
        [original + "\n"], [proposed + "\n"],
        fromfile="a/" + source["file"], tofile="b/" + source["file"],
    ))
    return {"proposed_code": proposed, "diff": diff,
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
        os.replace(path, target)
    finally:
        if os.path.exists(path):
            os.unlink(path)
