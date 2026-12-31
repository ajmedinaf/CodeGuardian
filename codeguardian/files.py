"""Safe access to the project being reviewed, plus secret redaction."""

from __future__ import annotations

import hashlib
import os
import re
import subprocess
import tempfile
from pathlib import Path

from .errors import GuardianError

SOURCE_SUFFIXES = {".py", ".java", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue",
                   ".go", ".rb", ".erb", ".php", ".cs", ".c", ".h", ".cpp", ".cc", ".cxx",
                   ".hpp", ".hh", ".sh", ".bash", ".yml", ".yaml", ".tf", ".md", ".json",
                   ".toml"}
# Files scanned by name, whatever their suffix: CI, containers, agent
# configuration and dependency manifests are attack surface too.
SOURCE_NAMES = {"Dockerfile", "docker-compose.yml", "docker-compose.yaml", "package.json",
                "pyproject.toml", ".npmrc", ".mcp.json", ".cursorrules", "AGENTS.md",
                "CLAUDE.md", "GEMINI.md", "SKILL.md"}
SOURCE_PREFIXES = ("Dockerfile.", "docker-compose.", "requirements", ".env")
# Lockfiles are machine-generated and huge; their integrity is checked by
# the package manager, not by reading them here.
SKIP_NAMES = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "Cargo.lock",
              "poetry.lock", "uv.lock", "composer.lock", "Gemfile.lock"}
SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", "build", "dist", "target",
             ".tox", ".nox", ".eggs", "htmlcov", ".mypy_cache", ".pytest_cache", ".ruff_cache"}
MAX_FILE_BYTES = 512 * 1024
MAX_FILES = 5000

REDACTED = "***REDACTED***"
_ASSIGNED_SECRET = re.compile(
    r"""(?ix)((?:password|passwd|secret|token|api_?key|private_?key)\w*["']?\s*[:=]\s*)
        (["'])(?:(?!\2).){4,}\2"""
)
KNOWN_KEY = re.compile(
    r"\b(?:sk-[A-Za-z0-9_-]{20,}|sk-ant-[A-Za-z0-9_-]{20,}|AKIA[0-9A-Z]{16}"
    r"|ASIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{20,}"
    r"|AIza[A-Za-z0-9_-]{35}|xox[baprs]-[A-Za-z0-9-]{10,}"
    r"|glpat-[A-Za-z0-9_-]{20,}|npm_[A-Za-z0-9]{36})\b"
    r"|-----BEGIN [A-Z ]*PRIVATE KEY-----"
    r"|\bBearer\s+[A-Za-z0-9._~+/=-]{16,}"
    r"|\b(?:postgres|postgresql|mysql|mongodb|redis|amqp)://[^\s:/@]+:"
    r"(?!(?:pass|password|changeme|example|secret|xxx+)@)[^\s/@$]+@"
    r"|\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}\b"
)


def redact(text: str) -> str:
    text = _ASSIGNED_SECRET.sub(lambda m: m[1] + m[2] + REDACTED + m[2], text)
    return KNOWN_KEY.sub(REDACTED, text)


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def resolve_inside(root: Path, relative: str) -> Path:
    """Return root/relative, refusing traversal and symlinks at any level."""
    path = Path(relative)
    if not relative or path.is_absolute() or ".." in path.parts or "\\" in relative:
        raise GuardianError("Unsafe file path: " + relative[:200])
    current = root
    for part in path.parts:
        current = current / part
        if current.is_symlink():
            raise GuardianError("Symlinks are not followed: " + relative[:200])
    if not current.is_file() or not current.resolve().is_relative_to(root.resolve()):
        raise GuardianError("File is not part of the project: " + relative[:200])
    return current


def read_source(root: Path, relative: str) -> bytes:
    path = resolve_inside(root, relative)
    if path.stat().st_size > MAX_FILE_BYTES:
        raise GuardianError("File is larger than 512 KiB: " + relative)
    data = path.read_bytes()
    if re.search(rb"\r(?!\n)", data):  # line numbers would not match the parser's
        raise GuardianError("Unsupported line endings: " + relative)
    try:
        data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise GuardianError("File is not UTF-8 text: " + relative) from exc
    return data


def write_source(root: Path, relative: str, data: bytes) -> None:
    """Atomically replace one project file, keeping its permissions."""
    path = resolve_inside(root, relative)
    mode = path.stat().st_mode
    handle, temporary = tempfile.mkstemp(prefix=".codeguardian-", dir=path.parent)
    try:
        with os.fdopen(handle, "wb") as stream:
            stream.write(data)
        os.chmod(temporary, mode)
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def _git_files(root: Path) -> list[str] | None:
    # The reviewed repository is untrusted input: its .git/config must not be
    # able to make git execute anything (core.fsmonitor, hooks, credential
    # helpers, external diff) just because we list its files, and inherited
    # GIT_* variables must not redirect git at a different repository.
    # Command-line -c values override the repository config.
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env["GIT_TERMINAL_PROMPT"] = "0"
    try:
        output = subprocess.run(
            ["git", "-C", str(root),
             "-c", "core.fsmonitor=false",
             "-c", f"core.hooksPath={os.devnull}",
             "-c", "core.untrackedCache=false",
             "-c", "credential.helper=",
             "-c", "protocol.allow=never",
             "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
            capture_output=True, timeout=30, check=True, env=env,
        ).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    return [name.decode("utf-8", "surrogateescape") for name in output.split(b"\0") if name]


def source_files(root: Path) -> list[str]:
    """Source files to scan. Honors .gitignore inside Git repositories."""
    names = _git_files(root)
    if names is None:
        names = []
        for folder, subfolders, filenames in os.walk(root):
            subfolders[:] = [d for d in subfolders if d not in SKIP_DIRS]
            names += [(Path(folder) / f).relative_to(root).as_posix() for f in filenames]
    selected = []
    for name in sorted(set(names)):
        path = Path(name)
        if SKIP_DIRS & set(path.parts) or path.name in SKIP_NAMES:
            continue
        if (path.suffix.lower() not in SOURCE_SUFFIXES and path.name not in SOURCE_NAMES
                and not path.name.startswith(SOURCE_PREFIXES)):
            continue
        try:
            resolve_inside(root, name)
        except GuardianError:
            continue
        selected.append(name)
    if len(selected) > MAX_FILES:
        raise GuardianError(f"More than {MAX_FILES} source files; point at a subfolder")
    return selected


def escaping_symlinks(root: Path) -> list[str]:
    """Tracked-looking symlinks whose target leaves the project or is secret.

    Agents follow links when gathering context, so a link to ~/.ssh or an
    absolute path outside the repo is a finding, not just a skipped file.
    """
    names = _git_files(root)
    if names is None:
        names = []
        for folder, subfolders, filenames in os.walk(root):
            subfolders[:] = [d for d in subfolders if d not in SKIP_DIRS]
            names += [(Path(folder) / f).relative_to(root).as_posix() for f in filenames]
    found = []
    root_resolved = root.resolve()
    for name in sorted(set(names)):
        path = root / name
        if not path.is_symlink():
            continue
        target = os.readlink(path)
        resolved = (path.parent / target).resolve() if not os.path.isabs(target) \
            else Path(target)
        secretish = any(part in target for part in
                        (".ssh", ".aws", ".env", "id_rsa", ".pem", ".key"))
        if secretish or not resolved.is_relative_to(root_resolved):
            found.append(name)
    return found
