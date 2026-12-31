"""Safe access to the project being reviewed, plus secret redaction."""

from __future__ import annotations

import hashlib
import os
import re
import subprocess
import sys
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
# Listing a hostile or gigantic tree must stay bounded too: the scan only
# ever reads MAX_FILES files, so collecting unbounded names first would let
# a huge repository exhaust memory before the limit is even checked.
MAX_LISTED_NAMES = 200_000
MAX_LISTING_BYTES = 32 * 1024 * 1024

REDACTED = "***REDACTED***"
_ASSIGNED_SECRET = re.compile(
    r"""(?ix)((?:password|passwd|secret|token|api_?key|private_?key)\w*["']?\s*[:=]\s*)
        (["'])(?:(?!\2).){4,}\2"""
)
# Unquoted assignments are how .env files, YAML and shell scripts actually
# store secrets (``API_KEY=...``, ``password: ...``). The value must look
# like a literal, not code: references (``os.environ[...]``, ``get_token()``,
# ``${VAR}``, ``process.env.X``) and placeholders stay visible, because
# redacting them only hides how the code is supposed to work. The pattern
# matches any assignment and the callback checks the name, which keeps it
# linear on hostile text (a name pattern with the secret word in the middle
# backtracks catastrophically on long word-character runs).
_UNQUOTED_ASSIGNMENT = re.compile(
    r"(?ix)(?<![\w.\-])([A-Za-z_][\w.\-]{0,80}[\"']?\s*[:=]\s*)"
    r"(?![\"'`$({<]|[A-Za-z_][\w.]*\s*\(|[\w.]+\[|"
    r"(?:os|process|env|config|settings|self|this)\.)"
    r"(?!(?:none|true|false|null|undefined|changeme|example|placeholder|"
    r"your[-_\w]*|xxx+|redacted|\.\.\.)\b)"
    r"([^\s\"',;\]}#]{6,})"
)
_SECRET_WORD = re.compile(r"(?i)password|passwd|secret|token|api_?key|private_?key|access_?key")


def _redact_unquoted(match: re.Match[str]) -> str:
    return match[1] + REDACTED if _SECRET_WORD.search(match[1]) else match[0]


_PRIVATE_KEY_BLOCK = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----.{0,20000}?-----END [A-Z ]*PRIVATE KEY-----",
    re.DOTALL,
)
KNOWN_KEY = re.compile(
    r"\b(?:sk-[A-Za-z0-9_-]{20,}|sk-ant-[A-Za-z0-9_-]{20,}|AKIA[0-9A-Z]{16}"
    r"|ASIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{20,}"
    r"|AIza[A-Za-z0-9_-]{35}|xox[baprs]-[A-Za-z0-9-]{10,}"
    r"|glpat-[A-Za-z0-9_-]{20,}|npm_[A-Za-z0-9]{36})\b"
    r"|-----BEGIN [A-Z ]*PRIVATE KEY-----"
    r"|\b(?:Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}"
    r"|\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}\b"
)
# Credentials embedded in any URL, not just database URLs.
_URL_CREDENTIALS = re.compile(
    r"(?i)(?<![\w+.-])([a-z][a-z0-9+.-]{0,31}://[^\s:/@]+:)"
    r"(?!(?:pass|password|changeme|example|secret|xxx+)@)[^\s/@$]+@"
)


def redact(text: str) -> str:
    text = _PRIVATE_KEY_BLOCK.sub(REDACTED, text)
    text = _URL_CREDENTIALS.sub(lambda m: m[1] + REDACTED + "@", text)
    text = _ASSIGNED_SECRET.sub(lambda m: m[1] + m[2] + REDACTED + m[2], text)
    text = _UNQUOTED_ASSIGNMENT.sub(_redact_unquoted, text)
    return KNOWN_KEY.sub(REDACTED, text)


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def resolve_inside(root: Path, relative: str) -> Path:
    """Return root/relative, refusing traversal and symlinks at any level.

    Containment is lexical once traversal is refused and no component is a
    symlink: the physical path is then root-resolved/relative by
    construction, so there is no need to resolve() both paths for every
    file in a scan (that was two realpath walks per file, twice per scan).
    A symlinked root itself is fine: it resolves once, outside here, and
    every component below it is still checked.
    """
    path = Path(relative)
    if not relative or path.is_absolute() or ".." in path.parts or "\\" in relative:
        raise GuardianError("Unsafe file path: " + relative[:200])
    current = root
    for part in path.parts:
        current = current / part
        if current.is_symlink():
            raise GuardianError("Symlinks are not followed: " + relative[:200])
    if not current.is_file():
        raise GuardianError("File is not part of the project: " + relative[:200])
    if sys.platform == "win32" and not current.resolve().is_relative_to(root.resolve()):
        # Windows junctions are reparse points, not symlinks, so the check
        # above cannot see them; keep the resolving check there.
        raise GuardianError("File is not part of the project: " + relative[:200])
    return current


def read_source(root: Path, relative: str) -> bytes:
    path = resolve_inside(root, relative)
    if path.stat().st_size > MAX_FILE_BYTES:
        raise GuardianError("File is larger than 512 KiB: " + relative)
    # Bounded read, not read_bytes(): the file may grow (or be swapped for a
    # FIFO/device) between the size check and the read.
    with path.open("rb") as stream:
        data = stream.read(MAX_FILE_BYTES + 1)
    if len(data) > MAX_FILE_BYTES:
        raise GuardianError("File is larger than 512 KiB: " + relative)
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
        proc = subprocess.Popen(
            ["git", "-C", str(root),
             "-c", "core.fsmonitor=false",
             "-c", f"core.hooksPath={os.devnull}",
             "-c", "core.untrackedCache=false",
             "-c", "credential.helper=",
             "-c", "protocol.allow=never",
             "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=env,
        )
    except OSError:
        return None
    try:
        assert proc.stdout is not None
        # Bounded read: a gigantic index must not exhaust memory. Output
        # beyond the cap means "too many files", reported by the caller.
        output = proc.stdout.read(MAX_LISTING_BYTES + 1)
        if len(output) > MAX_LISTING_BYTES:
            proc.kill()
            proc.wait(timeout=10)
            raise GuardianError(
                "This repository lists an implausible number of files; "
                "point CodeGuardian at a subfolder instead.")
        proc.wait(timeout=30)
    except GuardianError:
        raise
    except (OSError, subprocess.SubprocessError):
        proc.kill()
        return None
    if proc.returncode != 0:
        return None
    return [name.decode("utf-8", "surrogateescape") for name in output.split(b"\0") if name]


def _walk_names(root: Path, skipped: dict[str, str] | None = None) -> list[str]:
    """All file names under root (no symlink dirs followed), bounded.

    Unreadable folders are recorded in *skipped* when given: silently
    omitting them would make the scan look complete when it is not.
    """
    names: list[str] = []

    def onerror(exc: OSError) -> None:
        if skipped is not None and exc.filename:
            try:
                relative = Path(exc.filename).relative_to(root).as_posix()
            except ValueError:
                relative = str(exc.filename)
            skipped[relative] = (
                f"Folder could not be read ({exc.strerror or exc}): {relative}")

    for folder, subfolders, filenames in os.walk(root, onerror=onerror):
        subfolders[:] = [d for d in subfolders if d not in SKIP_DIRS]
        for filename in filenames:
            names.append((Path(folder) / filename).relative_to(root).as_posix())
            if len(names) > MAX_LISTED_NAMES:
                raise GuardianError(
                    f"More than {MAX_LISTED_NAMES} files under {root}; "
                    "point CodeGuardian at a subfolder instead.")
    return names


def write_text_atomic(path: Path, text: str) -> Path:
    """Write *text* to *path* atomically, refusing a planted symlink.

    Report/baseline/SARIF outputs often land inside the reviewed (untrusted)
    repository under a predictable name; following a symlink there would let
    the repository redirect the write over an arbitrary user file.
    """
    path = Path(path)
    if path.is_symlink():
        raise GuardianError(
            f"Refusing to write through the symlink {path}. Remove the link "
            "or choose a different output path.")
    path.parent.mkdir(parents=True, exist_ok=True)
    handle, temporary = tempfile.mkstemp(prefix=".codeguardian-", dir=path.parent)
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as stream:
            stream.write(text)
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)
    return path



def _all_names(root: Path, skipped: dict[str, str] | None = None) -> list[str]:
    """Every candidate relative path, from Git when available, else a walk.

    Bounded either way, and unreadable folders are recorded in *skipped*
    when given (see _walk_names).
    """
    names = _git_files(root)
    if names is None:
        return _walk_names(root, skipped)
    if len(names) > MAX_LISTED_NAMES:
        raise GuardianError(
            f"More than {MAX_LISTED_NAMES} files in this repository; "
            "point CodeGuardian at a subfolder instead.")
    return names


def _selected(root: Path, names: list[str]) -> list[str]:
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


def source_files(root: Path, skipped: dict[str, str] | None = None) -> list[str]:
    """Source files to scan. Honors .gitignore inside Git repositories."""
    return _selected(root, _all_names(root, skipped))


def _escaping(root: Path, names: list[str]) -> list[str]:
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


def escaping_symlinks(root: Path) -> list[str]:
    """Tracked-looking symlinks whose target leaves the project or is secret.

    Agents follow links when gathering context, so a link to ~/.ssh or an
    absolute path outside the repo is a finding, not just a skipped file.
    """
    return _escaping(root, _all_names(root))


def discover(root: Path, skipped: dict[str, str] | None = None) -> tuple[list[str], list[str]]:
    """(source files, escaping symlinks) from one listing of the project.

    A scan needs both; listing twice meant two `git ls-files` subprocesses
    (or two full walks) per scan.
    """
    names = _all_names(root, skipped)
    return _selected(root, names), _escaping(root, names)
