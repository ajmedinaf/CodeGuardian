"""Safe access to the project being reviewed, plus secret redaction."""

from __future__ import annotations

import hashlib
import os
import re
import subprocess
import tempfile
from pathlib import Path

from .errors import GuardianError

SOURCE_SUFFIXES = {".py", ".java", ".js", ".jsx", ".ts", ".tsx", ".go", ".rb", ".php", ".cs"}
SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", "build", "dist", "target"}
MAX_FILE_BYTES = 512 * 1024
MAX_FILES = 5000

REDACTED = "***REDACTED***"
_ASSIGNED_SECRET = re.compile(
    r"""(?ix)((?:password|passwd|secret|token|api_?key|private_?key)\w*["']?\s*[:=]\s*)
        (["'])(?:(?!\2).){4,}\2"""
)
KNOWN_KEY = re.compile(
    r"\b(?:sk-[A-Za-z0-9_-]{20,}|AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{36,})\b"
    r"|-----BEGIN [A-Z ]*PRIVATE KEY-----"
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
    try:
        output = subprocess.run(
            ["git", "-C", str(root), "ls-files", "-z", "--cached", "--others",
             "--exclude-standard"],
            capture_output=True, timeout=30, check=True,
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
        if path.suffix.lower() not in SOURCE_SUFFIXES or SKIP_DIRS & set(path.parts):
            continue
        try:
            resolve_inside(root, name)
        except GuardianError:
            continue
        selected.append(name)
    if len(selected) > MAX_FILES:
        raise GuardianError(f"More than {MAX_FILES} source files; point at a subfolder")
    return selected
