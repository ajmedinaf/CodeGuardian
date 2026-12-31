"""Clone a remote repository into a temporary folder for review.

First use should be one command: ``codeguardian https://github.com/owner/repo``
clones shallowly into a private temporary folder, the review runs there, and
the folder is deleted on exit unless the user asks to keep it -- or unless
fixes were applied inside it, in which case it is kept and the user is told
where, instead of silently destroying their changes.

Security posture: the URL is user input that ends up as a git argument, so
validation is strict. Only ``https://`` URLs without embedded credentials are
accepted, the clone URL is rebuilt from validated parts (never passed through
verbatim), git runs with an isolated configuration (no user/system config, so
no ``url.insteadOf`` rewrites, credential helpers or template hooks), only the
https transport is allowed, and submodules are never fetched. Hooks from the
repository are not cloned by git, and template hooks are disabled with
``--template=`` so nothing from the repository executes during the clone.
"""

from __future__ import annotations

import ipaddress
import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from types import TracebackType
from typing import Any, Literal
from urllib.parse import unquote, urlsplit

from .errors import GuardianError

__all__ = [
    "DEFAULT_CLONE_TIMEOUT",
    "CleanupResult",
    "RepoUrl",
    "TemporaryClone",
    "clone_repo",
    "folder_picker_available",
    "looks_like_repo_url",
    "parse_repo_url",
    "pick_folder",
    "try_parse_repo_url",
]

DEFAULT_CLONE_TIMEOUT = 300.0
# A shallow clone of a gigantic repository must not fill the disk: the scan
# only reads a bounded subset anyway. 2 GiB is far beyond a reviewable repo.
MAX_CLONE_BYTES = 2 * 1024 ** 3
_MAX_GIT_OUTPUT = 4 * 1024 * 1024  # stdout/stderr kept per git invocation
_STATUS_TIMEOUT = 30.0

# Hosts whose URL layout we know. Other https hosts are accepted too (GitLab
# self-managed, Gitea, company servers) with a generic owner/repo layout.
_GITHUB = "github.com"
_GITLAB = "gitlab.com"
_KNOWN_HOSTS = {_GITHUB, _GITLAB, "bitbucket.org", "codeberg.org"}

_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]{1,}:(//|::)")
_BARE_HOST_RE = re.compile(
    r"^(?:www\.)?(github\.com|gitlab\.com|bitbucket\.org|codeberg\.org)/", re.IGNORECASE)
_SEGMENT_RE = re.compile(r"^\.?[A-Za-z0-9][A-Za-z0-9._-]*$")
_GITHUB_OWNER_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$")
_HOST_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$")
_CREDENTIALS_IN_TEXT_RE = re.compile(r"(https://)[^/@\s]+@")


@dataclass(frozen=True)
class RepoUrl:
    """A validated repository URL, rebuilt from checked parts.

    Instances are trusted input for :func:`clone_repo`; build them with
    :func:`parse_repo_url`, which enforces https and rejects credentials.
    """

    clone_url: str
    host: str
    path: str  # "owner/repo" (or group/subgroup/repo), without ".git"
    branch: str | None = None

    @property
    def name(self) -> str:
        return self.path.rsplit("/", 1)[-1]

    @property
    def display(self) -> str:
        text = f"{self.host}/{self.path}"
        return f"{text} (branch {self.branch})" if self.branch else text


@dataclass(frozen=True)
class CleanupResult:
    action: Literal["deleted", "kept", "kept-changes", "failed"]
    path: Path
    changed_files: tuple[str, ...] = ()


# --------------------------------------------------------------------------
# URL detection and validation
# --------------------------------------------------------------------------

def looks_like_repo_url(text: str) -> bool:
    """True if the argument is meant as a URL (valid or not), not a folder.

    Lets the CLI tell "review this folder" apart from "clone this", while
    still erroring clearly on a malformed URL instead of treating it as a
    missing folder.
    """
    text = text.strip()
    return bool(
        "://" in text
        or text.startswith("git@")
        or _SCHEME_RE.match(text)
        or _BARE_HOST_RE.match(text)
    )


def try_parse_repo_url(text: str) -> RepoUrl | None:
    """Parse *text* as a repository URL, or return None if it is a path.

    Raises GuardianError if it looks like a URL but is not an acceptable one.
    """
    if not looks_like_repo_url(text):
        return None
    return parse_repo_url(text)


def parse_repo_url(text: str) -> RepoUrl:
    """Validate a repository URL and return its normalized form.

    Accepts https URLs for GitHub (including ``/tree/<branch>``), GitLab
    (including nested groups and ``/-/tree/<branch>``), Bitbucket, Codeberg
    and other https git hosts with an ``owner/repo`` layout, with or without
    a ``.git`` suffix. Bare ``github.com/owner/repo`` is accepted too.
    Everything else -- other schemes, SSH forms, embedded credentials,
    query strings -- is rejected with a message saying what to use instead.
    """
    raw = text.strip()
    if not raw or raw != text or any(c.isspace() or ord(c) < 0x20 for c in raw):
        raise GuardianError(f"Not a valid repository URL: {text!r}")
    if raw.startswith("-"):
        # Would be read by git as an option; never let it get that far.
        raise GuardianError(f"Not a valid repository URL: {text!r}")
    if "\\" in raw:
        raise GuardianError(f"Not a valid repository URL (backslashes): {text!r}")
    if raw.startswith("git@"):
        raise GuardianError(
            "SSH repository URLs are not supported. Use the https URL instead, "
            "e.g. https://github.com/owner/repo")
    if _BARE_HOST_RE.match(raw):
        raw = "https://" + re.sub(r"^www\.", "", raw, flags=re.IGNORECASE)

    parts = urlsplit(raw)
    if parts.scheme != "https":
        raise GuardianError(
            f"Only https:// repository URLs are supported, not {parts.scheme or '?'}://. "
            "Clone it yourself and pass the folder if you need another transport.")
    if parts.username or parts.password or "@" in parts.netloc:
        raise GuardianError(
            "Repository URLs with embedded credentials are not accepted. "
            "Use the plain https URL of a public repository, or clone it "
            "yourself and pass the folder.")
    if parts.query or parts.fragment:
        raise GuardianError(
            "Repository URL must not contain a query string or fragment: "
            f"{text!r}")
    try:
        port = parts.port
    except ValueError:
        raise GuardianError(f"Not a valid repository URL (bad port): {text!r}") from None
    host = _validate_host(parts.hostname or "", text)
    if port is not None and not 1 <= port <= 65535:
        raise GuardianError(f"Not a valid repository URL (bad port): {text!r}")

    segments = parts.path.split("/")
    if segments and segments[0] == "":
        segments = segments[1:]
    if segments and segments[-1] == "":
        segments = segments[:-1]
    if not segments or any(not s for s in segments):
        raise GuardianError(f"Repository URL has no repository path: {text!r}")

    repo_segments, branch = _split_branch(host, segments, text)
    repo_segments = _validate_repo_segments(host, repo_segments, text)
    if branch is not None:
        branch = _validate_branch(unquote(branch), text)

    path = "/".join(repo_segments)
    authority = f"[{host}]" if ":" in host else host
    if port is not None:
        authority = f"{authority}:{port}"
    return RepoUrl(clone_url=f"https://{authority}/{path}.git",
                   host=host, path=path, branch=branch)


def _validate_host(hostname: str, original: str) -> str:
    host = hostname.rstrip(".").lower()
    if not host:
        raise GuardianError(f"Repository URL has no host: {original!r}")
    if host == "localhost" or host.endswith(".localhost"):
        raise GuardianError(
            "Refusing to clone from a loopback address. Clone it yourself "
            f"and pass the folder: {original!r}")
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        address = None
    if address is not None:
        # Unwrap IPv4-mapped IPv6 (::ffff:127.0.0.1) before judging it.
        mapped = getattr(address, "ipv4_mapped", None)
        judged = mapped if mapped is not None else address
        if (judged.is_loopback or judged.is_link_local or judged.is_multicast
                or judged.is_unspecified or judged.is_reserved):
            # Loopback/link-local includes cloud metadata endpoints
            # (169.254.169.254): a pasted URL must not turn the clone into
            # a request against services on this machine or its link.
            # RFC1918 addresses stay allowed: self-hosted company git
            # servers legitimately live there, and the user typed the URL.
            raise GuardianError(
                "Refusing to clone from a loopback or link-local address. "
                f"Clone it yourself and pass the folder: {original!r}")
        return str(address)
    labels = host.split(".")
    if all(re.fullmatch(r"0x[0-9a-f]+|[0-9]+", label) for label in labels):
        # Non-canonical IPv4 forms (2130706433, 0x7f.0.0.1, 0177.0.0.1):
        # curl/git would read these as addresses the checks above never saw.
        raise GuardianError(f"Not a valid host in repository URL: {original!r}")
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError:
        raise GuardianError(f"Not a valid host in repository URL: {original!r}") from None
    labels = host.split(".")
    if len(host) > 253 or any(
            not label or len(label) > 63 or not _HOST_LABEL_RE.match(label)
            for label in labels):
        raise GuardianError(f"Not a valid host in repository URL: {original!r}")
    if host.startswith("www.") and host[4:] in _KNOWN_HOSTS:
        host = host[4:]
    return host


def _split_branch(host: str, segments: list[str],
                  original: str) -> tuple[list[str], str | None]:
    """Separate repo path segments from an optional /tree/<branch> suffix.

    Everything after ``tree/`` is the branch name, so branches containing
    slashes (``feature/foo``) work; a URL pointing at a folder inside the
    repository therefore fails as an unknown branch, with a clear error.
    """
    if host == _GITLAB and "-" in segments:
        index = segments.index("-")
        rest = segments[index + 1:]
        if len(rest) >= 2 and rest[0] == "tree":
            return segments[:index], "/".join(rest[1:])
        raise GuardianError(
            "Use the repository root URL, optionally with /-/tree/<branch>: "
            f"{original!r}")
    if len(segments) >= 4 and segments[2] == "tree" and host != _GITLAB:
        return segments[:2], "/".join(segments[3:])
    if len(segments) >= 5 and segments[2:4] == ["src", "branch"] and host not in _KNOWN_HOSTS:
        # Gitea/Gogs layout: owner/repo/src/branch/<branch>
        return segments[:2], "/".join(segments[4:])
    return segments, None


def _validate_repo_segments(host: str, segments: list[str], original: str) -> list[str]:
    segments = list(segments)
    if segments and segments[-1].endswith(".git"):
        segments[-1] = segments[-1][:-len(".git")]
    if host == _GITLAB:
        valid_count = len(segments) >= 2  # groups can nest
    elif host in _KNOWN_HOSTS:
        valid_count = len(segments) == 2
    else:
        # Generic host: owner/repo or deeper (self-hosted GitLab/Gitea
        # groups); a single segment only if it was clearly a repository
        # (had a .git suffix, now stripped).
        valid_count = len(segments) >= 2 or (
            len(segments) == 1 and original.rstrip("/").endswith(".git"))
    if not valid_count:
        raise GuardianError(
            "Use the repository root URL, e.g. https://github.com/owner/repo "
            f"(got {original!r})")
    for segment in segments:
        if (not _SEGMENT_RE.match(segment) or ".." in segment
                or segment.endswith(".") or "%" in segment):
            raise GuardianError(
                f"Not a valid repository path segment {segment!r} in {original!r}")
    if host == _GITHUB and (not _GITHUB_OWNER_RE.match(segments[0])
                            or "--" in segments[0]):
        raise GuardianError(f"Not a valid GitHub owner {segments[0]!r} in {original!r}")
    return segments


def _validate_branch(branch: str, original: str) -> str:
    bad = (
        not branch or len(branch) > 200 or branch == "@" or branch == "HEAD"
        or branch.startswith(("-", "/", "."))
        or branch.endswith(("/", ".", ".lock"))
        or ".." in branch or "//" in branch or "@{" in branch
        or any(c in branch for c in " ~^:?*[\\") or any(ord(c) < 0x20 for c in branch)
        or any(part.startswith(".") or part.endswith(".lock")
               for part in branch.split("/"))
    )
    if bad:
        raise GuardianError(f"Not a valid branch name {branch!r} in {original!r}")
    return branch


# --------------------------------------------------------------------------
# Cloning
# --------------------------------------------------------------------------

class _GitTimeout(Exception):
    pass


def _find_git(git_executable: str | None) -> str:
    git = shutil.which(git_executable or "git")
    if git is None:
        if git_executable:
            raise GuardianError(f"git executable not found: {git_executable}")
        raise GuardianError(
            "git is not installed or not on PATH, so the repository cannot be "
            "cloned. Install git, or clone the repository yourself and pass "
            "the folder.")
    return git


def _git_env() -> dict[str, str]:
    """Environment for git: isolated config, no prompts, no inherited state.

    Ignoring user/system config blocks ``url.insteadOf`` rewrites to other
    transports, credential helpers and template hooks. The cost is that
    private repositories and proxies configured only in ~/.gitconfig do not
    work here; clone those manually and pass the folder.
    """
    env = dict(os.environ)
    for key in list(env):
        if key.startswith(("GIT_TRACE", "GIT_CONFIG_KEY_", "GIT_CONFIG_VALUE_",
                           "GIT_SSL_", "GIT_HTTP_", "GIT_CURL_")):
            del env[key]
    for key in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY",
                "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_NAMESPACE", "GIT_PREFIX",
                "GIT_CEILING_DIRECTORIES", "GIT_DISCOVERY_ACROSS_FILESYSTEM",
                "GIT_CONFIG", "GIT_CONFIG_COUNT", "GIT_CONFIG_PARAMETERS",
                "GIT_SSH", "GIT_SSH_COMMAND",
                "GIT_PROXY_COMMAND", "GIT_EXTERNAL_DIFF", "SSH_ASKPASS"):
        env.pop(key, None)
    env.update({
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_SYSTEM": os.devnull,
        "GIT_ASKPASS": "",
        "GIT_LFS_SKIP_SMUDGE": "1",
    })
    return env


class _GitTooLarge(Exception):
    pass


def _tree_size(path: Path, limit: int) -> int:
    total = 0
    for folder, _subfolders, filenames in os.walk(path):
        for filename in filenames:
            try:
                total += (Path(folder) / filename).lstat().st_size
            except OSError:
                continue
            if total > limit:
                return total
    return total


def _run_git(args: list[str], *, timeout: float,
             env: dict[str, str], watch_dir: Path | None = None,
             max_bytes: int = MAX_CLONE_BYTES) -> subprocess.CompletedProcess[str]:
    kwargs: dict[str, Any] = {}
    if os.name == "posix":
        kwargs["start_new_session"] = True
    elif os.name == "nt":  # pragma: no cover - Windows only
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x200)
    # Output goes to temp files, not pipes held in memory: a hostile remote
    # or a gigantic `git status` must not exhaust RAM, and only the tail is
    # ever shown to the user.
    with tempfile.TemporaryFile() as out_file, tempfile.TemporaryFile() as err_file:
        proc = subprocess.Popen(args, stdout=out_file, stderr=err_file,
                                env=env, **kwargs)
        deadline = time.monotonic() + timeout
        try:
            while True:
                try:
                    proc.wait(timeout=0.25)
                    break
                except subprocess.TimeoutExpired:
                    pass
                if watch_dir is not None and _tree_size(watch_dir, max_bytes) > max_bytes:
                    _kill_tree(proc)
                    proc.wait(timeout=10)
                    raise _GitTooLarge from None
                if time.monotonic() >= deadline:
                    _kill_tree(proc)
                    proc.wait(timeout=10)
                    raise _GitTimeout from None
        except KeyboardInterrupt:
            _kill_tree(proc)
            proc.wait(timeout=10)
            raise

        def tail(stream: Any) -> str:
            stream.seek(0, os.SEEK_END)
            size = stream.tell()
            stream.seek(max(0, size - _MAX_GIT_OUTPUT))
            return str(stream.read().decode("utf-8", "replace"))

        return subprocess.CompletedProcess(args, proc.returncode,
                                           tail(out_file), tail(err_file))


def _kill_tree(proc: subprocess.Popen[bytes]) -> None:
    """Kill git and its children (e.g. git-remote-https), not just git."""
    if os.name == "posix":
        try:
            os.killpg(proc.pid, signal.SIGTERM)
        except (ProcessLookupError, PermissionError):
            pass
        try:
            proc.wait(timeout=5)
            return
        except subprocess.TimeoutExpired:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass
    else:  # pragma: no cover - Windows only
        proc.kill()


def _sanitize_git_output(text: str) -> str:
    lines = [line.strip() for line in text.splitlines()
             if line.strip() and not line.startswith("Cloning into")]
    cleaned = _CREDENTIALS_IN_TEXT_RE.sub(r"\1***@", "\n".join(lines[-4:]))
    return cleaned[:500]


def _clone_failure(spec: RepoUrl, stderr: str) -> GuardianError:
    detail = _sanitize_git_output(stderr)
    hint = ""
    lowered = stderr.lower()
    if "remote branch" in lowered and "not found" in lowered:
        hint = (f" Branch {spec.branch!r} does not exist; use the repository "
                "root URL to clone the default branch.")
    elif any(s in lowered for s in ("not found", "404", "authentication failed",
                                    "could not read username", "403")):
        hint = (" The repository may not exist or may be private; only public "
                "https repositories can be cloned this way. Clone private "
                "repositories yourself and pass the folder.")
    elif any(s in lowered for s in ("could not resolve host", "failed to connect",
                                    "network is unreachable", "timed out")):
        hint = " Check the network connection and the URL."
    message = f"Could not clone {spec.display}.{hint}"
    if detail:
        message = f"{message}\ngit said: {detail}"
    return GuardianError(message)


def clone_repo(source: str | RepoUrl, *, keep: bool = False,
               timeout: float = DEFAULT_CLONE_TIMEOUT,
               max_bytes: int = MAX_CLONE_BYTES,
               parent_dir: Path | None = None,
               git_executable: str | None = None,
               warn: Callable[[str], None] | None = None) -> TemporaryClone:
    """Shallow-clone a repository into a fresh private temporary folder.

    Use as a context manager; on exit the folder is deleted unless *keep*
    is set or local changes (applied fixes) are detected -- see
    :class:`TemporaryClone`. A string *source* is validated with
    :func:`parse_repo_url`; a :class:`RepoUrl` is trusted as already
    validated (tests use that to clone from a local ``file://`` URL).
    """
    spec = parse_repo_url(source) if isinstance(source, str) else source
    if spec.clone_url.startswith("https://"):
        transport = "https"
    elif spec.clone_url.startswith("file://") or Path(spec.clone_url).is_dir():
        transport = "file"
    else:
        raise GuardianError(f"Refusing to clone from {spec.clone_url!r}")
    git = _find_git(git_executable)
    prefix = "codeguardian-" + re.sub(r"[^A-Za-z0-9._-]", "-", spec.name)[:40] + "-"
    dest = Path(tempfile.mkdtemp(prefix=prefix,
                                 dir=str(parent_dir) if parent_dir else None))
    try:
        dest.chmod(0o700)
    except OSError:
        pass  # Windows: temp folder ACLs already restrict to the user.
    args = [
        git,
        "-c", "protocol.allow=never",
        "-c", f"protocol.{transport}.allow=always",
        "-c", "credential.helper=",
        "-c", f"core.hooksPath={os.devnull}",
        "-c", "core.fsmonitor=false",
        "clone",
        "--depth=1", "--single-branch", "--no-tags",
        "--no-recurse-submodules", "--template=",
    ]
    if spec.branch:
        args.append(f"--branch={spec.branch}")
    args += ["--", spec.clone_url, str(dest)]
    env = _git_env()
    try:
        result = _run_git(args, timeout=timeout, env=env,
                          watch_dir=dest, max_bytes=max_bytes)
    except _GitTooLarge:
        _remove_tree(dest)
        raise GuardianError(
            f"Cloning {spec.display} exceeded the {max_bytes // 1024 ** 2} MiB "
            "size limit and was stopped and deleted. Clone it yourself and "
            "pass the folder if you really need to review something that big.") from None
    except _GitTimeout:
        _remove_tree(dest)
        raise GuardianError(
            f"Cloning {spec.display} timed out after {timeout:g} seconds and "
            "was stopped. Check the connection, or clone it yourself and "
            "pass the folder.") from None
    except BaseException:
        _remove_tree(dest)
        raise
    if result.returncode != 0 or not (dest / ".git").exists():
        _remove_tree(dest)
        raise _clone_failure(spec, result.stderr)
    if _tree_size(dest, max_bytes) > max_bytes:
        # A fast (local/cached) clone can finish between size polls.
        _remove_tree(dest)
        raise GuardianError(
            f"Cloning {spec.display} exceeded the {max_bytes // 1024 ** 2} MiB "
            "size limit and was deleted. Clone it yourself and pass the "
            "folder if you really need to review something that big.")
    head = _git_output(git, dest, ["rev-parse", "HEAD"], env)
    return TemporaryClone(dest, spec, keep=keep, git=git,
                          initial_head=head.strip() or None,
                          warn=warn or _warn_stderr)


def _warn_stderr(message: str) -> None:
    print(message, file=sys.stderr)


# Overrides applied to every git invocation inside a clone, so a local
# config edited during review (e.g. an accepted fix touching .git/config)
# cannot turn `git status` into command execution via fsmonitor/hooks.
_GIT_SAFE = ["-c", "core.fsmonitor=false", "-c", f"core.hooksPath={os.devnull}",
             "-c", "core.untrackedCache=false", "-c", "credential.helper="]


def _git_output(git: str, repo: Path, args: list[str],
                env: dict[str, str]) -> str:
    try:
        result = _run_git([git, "-C", str(repo), *_GIT_SAFE, *args],
                          timeout=_STATUS_TIMEOUT, env=env)
    except (_GitTimeout, OSError):
        return ""
    return result.stdout if result.returncode == 0 else ""


def _remove_tree(path: Path) -> bool:
    def make_writable(func: Callable[..., Any], target: str,
                      _exc: Any) -> None:  # git pack files can be read-only
        try:
            os.chmod(target, stat.S_IRWXU)
            func(target)
        except OSError:
            pass

    try:
        if sys.version_info >= (3, 12):
            shutil.rmtree(path, onexc=make_writable)
        else:  # pragma: no cover - older Python
            shutil.rmtree(path, onerror=make_writable)
    except OSError:
        return False
    return not path.exists()


class TemporaryClone:
    """A cloned repository in a temporary folder, with a safe lifecycle.

    ``cleanup()`` deletes the folder unless ``keep`` is set. If local
    changes are present -- fixes applied during review, new files, or a new
    commit -- the folder is kept instead and a warning names its path, so
    work is never silently destroyed; ``cleanup(force=True)`` overrides.
    CodeGuardian's own ``.codeguardian/`` audit log does not count as a
    change. Changes to files git ignores are not detected.
    """

    def __init__(self, path: Path, spec: RepoUrl, *, keep: bool = False,
                 git: str = "git", initial_head: str | None = None,
                 warn: Callable[[str], None] | None = None):
        self.path = path
        self.spec = spec
        self.keep = keep
        self._git = git
        self._initial_head = initial_head
        self._warn = warn or _warn_stderr
        self._result: CleanupResult | None = None

    def __enter__(self) -> TemporaryClone:
        return self

    def __exit__(self, exc_type: type[BaseException] | None,
                 exc: BaseException | None,
                 tb: TracebackType | None) -> None:
        self.cleanup()

    def changed_files(self) -> list[str]:
        """Locally changed/untracked files, or a marker if unknown/committed."""
        env = _git_env()
        try:
            result = _run_git(
                [self._git, "-C", str(self.path), *_GIT_SAFE, "status",
                 "--porcelain=v1", "--untracked-files=normal"],
                timeout=_STATUS_TIMEOUT, env=env)
        except (_GitTimeout, OSError):
            return ["(could not check for local changes)"]
        if result.returncode != 0:
            return ["(could not check for local changes)"]
        changed = []
        for line in result.stdout.splitlines():
            name = line[3:].strip().strip('"')
            if " -> " in name:  # rename: report the new name
                name = name.split(" -> ", 1)[1]
            if name == ".codeguardian/" or name.startswith(".codeguardian/"):
                continue  # our own audit log, not a user change
            changed.append(name)
        if self._initial_head:
            head = _git_output(self._git, self.path, ["rev-parse", "HEAD"], env)
            if head.strip() and head.strip() != self._initial_head:
                changed.append("(committed changes)")
        return changed

    def has_local_changes(self) -> bool:
        return bool(self.changed_files())

    def cleanup(self, *, force: bool = False) -> CleanupResult:
        if self._result is not None and self._result.action == "deleted":
            return self._result
        if not self.path.exists():
            self._result = CleanupResult("deleted", self.path)
            return self._result
        if self.keep and not force:
            if self._result is None or self._result.action != "kept":
                self._warn(f"Keeping the cloned repository at {self.path}")
            self._result = CleanupResult("kept", self.path)
            return self._result
        changed = () if force else tuple(self.changed_files())
        if changed:
            if self._result is None or self._result.action != "kept-changes":
                shown = ", ".join(changed[:10])
                more = f" and {len(changed) - 10} more" if len(changed) > 10 else ""
                self._warn(
                    "Changes were made in the temporary clone (applied fixes "
                    f"live only there): {shown}{more}. Keeping it at "
                    f"{self.path} instead of deleting it; copy what you need "
                    "and delete the folder when done.")
            self._result = CleanupResult("kept-changes", self.path, changed)
            return self._result
        if _remove_tree(self.path):
            self._result = CleanupResult("deleted", self.path)
        else:
            self._warn(f"Could not delete the temporary clone at {self.path}; "
                       "delete it manually.")
            self._result = CleanupResult("failed", self.path)
        return self._result


# --------------------------------------------------------------------------
# Folder picker (no arguments)
# --------------------------------------------------------------------------

def _load_tkinter() -> tuple[Any, Any]:
    import tkinter
    from tkinter import filedialog

    return tkinter, filedialog


def _display_available() -> bool:
    if sys.platform.startswith("linux"):
        return bool(os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"))
    return True


def folder_picker_available() -> bool:
    """Whether pick_folder() has any chance of working on this machine."""
    if not _display_available():
        return False
    try:
        _load_tkinter()
    except Exception:
        return False
    return True


def pick_folder(*, title: str = "Choose a folder to review",
                initial_dir: Path | None = None) -> Path | None:
    """Ask the user for a folder with the OS dialog; None if they cancel.

    Uses Tkinter from the standard library, so no new dependency -- but it
    is not present everywhere (many Linux installs lack python3-tk, and
    headless sessions have no display). In that case this raises
    GuardianError telling the user to pass the folder as an argument,
    rather than failing obscurely.
    """
    unavailable = GuardianError(
        "No folder picker is available on this system. Pass a folder or a "
        "repository URL instead, e.g. `codeguardian .` or "
        "`codeguardian https://github.com/owner/repo`.")
    if not _display_available():
        raise unavailable
    try:
        tkinter, filedialog = _load_tkinter()
    except Exception:
        raise unavailable from None
    try:
        root = tkinter.Tk()
    except Exception:
        raise unavailable from None
    try:
        root.withdraw()
        chosen = filedialog.askdirectory(
            title=title, mustexist=True,
            initialdir=str(initial_dir) if initial_dir else None)
    except Exception:
        raise unavailable from None
    finally:
        try:
            root.destroy()
        except Exception:
            pass
    return Path(chosen) if chosen else None
