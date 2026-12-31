"""Verified self-update against GitHub Releases. Standard library only.

Security model
--------------
* The only network traffic is the request(s) needed for the check/download:
  the GitHub Releases API, the ``SHA256SUMS.txt`` asset and the platform ZIP.
  No telemetry, no identifiers beyond a generic User-Agent, no auth token.
  Set ``CODEGUARDIAN_NO_UPDATE_CHECK=1`` to disable checks entirely.
* Nothing downloaded is ever executed by this module. A ZIP is only moved
  into the cache after its SHA-256 matches ``SHA256SUMS.txt`` from the same
  release; on any mismatch the partial file is deleted and an error raised.
* A checksum published next to the artifact proves integrity (corruption /
  transport tampering), not authenticity: whoever controls the release
  controls both. Authenticity comes from the Sigstore-backed GitHub build
  provenance attestation produced by ``release.yml``. When the ``gh`` CLI is
  available it is used to verify that attestation (pinned to this repo and
  to the release workflow) and a failed verification rejects the download.
  When ``gh`` is absent the result is explicitly reported as
  ``signature_status="unavailable"`` -- never silently claimed verified.
  ``CODEGUARDIAN_REQUIRE_SIGNATURE=1`` makes a missing verifier fatal too;
  ``CODEGUARDIAN_SKIP_SIGNATURE=1`` is an explicit, user-chosen escape hatch.
* Download URLs must be HTTPS on a small allowlist of GitHub hosts, and
  every redirect is re-validated against the same allowlist. Response sizes
  are capped. ZIP extraction accepts exactly the expected binary member and
  rejects symlinks / path traversal.

Applying the update, per OS
---------------------------
* Linux / macOS: the verified binary is extracted next to the running
  executable and ``os.replace``-d over it. Renaming over a running binary is
  safe on POSIX (the running process keeps the old inode; a PyInstaller
  onefile has already unpacked itself), so the new version takes effect on
  next launch. The replace is atomic; a best-effort ``.old-<pid>`` copy of
  the previous binary is kept for manual rollback until the next start.
* Windows: a running ``.exe`` cannot be overwritten but *can* be renamed.
  The current executable is renamed to ``codeguardian.exe.old-<pid>``, the
  new one moved into place (with rollback if that fails), and the leftover
  is removed by :func:`cleanup_previous` on a later start. No helper script
  is generated or executed.
* Anything else (not a frozen executable, unsupported platform, unwritable
  install directory): the verified ZIP stays in the cache and clear manual
  instructions are returned instead of guessing.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import os
import platform as _platform
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from functools import total_ordering
from pathlib import Path
from typing import Any

from codeguardian import __version__ as CURRENT_VERSION
from codeguardian.errors import GuardianError

REPO = "ajmedinaf/CodeGuardian"
SIGNER_WORKFLOW = f"{REPO}/.github/workflows/release.yml"
API_LATEST_URL = f"https://api.github.com/repos/{REPO}/releases/latest"
API_RELEASES_URL = f"https://api.github.com/repos/{REPO}/releases?per_page=20"
CHECKSUMS_ASSET = "SHA256SUMS.txt"

ENV_DISABLE = "CODEGUARDIAN_NO_UPDATE_CHECK"
ENV_REQUIRE_SIGNATURE = "CODEGUARDIAN_REQUIRE_SIGNATURE"
ENV_SKIP_SIGNATURE = "CODEGUARDIAN_SKIP_SIGNATURE"

ALLOWED_HOSTS = frozenset(
    {
        "api.github.com",
        "github.com",
        "objects.githubusercontent.com",
        "release-assets.githubusercontent.com",
    }
)
SUPPORTED_PLATFORMS = frozenset({"windows-x86_64", "linux-x86_64", "macos-arm64"})

_MAX_API_BYTES = 1 << 20
_MAX_CHECKSUM_BYTES = 64 << 10
MAX_ARCHIVE_BYTES = 512 << 20
_MAX_BINARY_BYTES = 512 << 20
_CHUNK = 256 << 10
_USER_AGENT = "CodeGuardian-update-check"
_TRUTHY = frozenset({"1", "true", "yes", "on"})

# An opener takes (request, timeout_seconds) and returns a context manager
# whose read(n) yields bytes. Injectable so tests never touch the network.
Opener = Callable[[urllib.request.Request, float], Any]
# A signature verifier returns "verified" or "unavailable", and raises
# VerificationError when a present verifier rejects the artifact.
SignatureVerifier = Callable[[Path], str]


class UpdateError(GuardianError):
    """An update operation failed in a way that is safe to show the user.

    A GuardianError so the CLI reports it as one clean line (exit 2)
    instead of a traceback.
    """


class VerificationError(UpdateError):
    """Integrity/authenticity verification failed; the download was deleted."""


# --------------------------------------------------------------------------
# Versions (semantic versioning, no dependencies)
# --------------------------------------------------------------------------

_VERSION_RE = re.compile(
    r"v?(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)"
    r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    r"(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
)


@total_ordering
@dataclass(frozen=True)
class Version:
    """A semantic version. Build metadata is parsed but ignored, per semver."""

    major: int
    minor: int
    patch: int
    prerelease: tuple[str, ...] = ()

    def _key(self) -> tuple[int, int, int, tuple[Any, ...]]:
        if not self.prerelease:
            pre: tuple[Any, ...] = (1,)  # a release outranks any of its prereleases
        else:
            # Numeric identifiers compare numerically and rank below
            # alphanumeric ones; a shorter list ranks below a longer one
            # when it is a prefix (plain tuple comparison gives both).
            pre = (0, tuple((0, int(p), "") if p.isdigit() else (1, 0, p)
                            for p in self.prerelease))
        return (self.major, self.minor, self.patch, pre)

    def __lt__(self, other: object) -> bool:
        if not isinstance(other, Version):
            return NotImplemented
        return self._key() < other._key()

    def __str__(self) -> str:
        text = f"{self.major}.{self.minor}.{self.patch}"
        if self.prerelease:
            text += "-" + ".".join(self.prerelease)
        return text

    @property
    def is_prerelease(self) -> bool:
        return bool(self.prerelease)


def parse_version(text: object) -> Version | None:
    """Parse ``v1.2.3`` / ``1.2.3-rc.1+build``; return None if malformed."""
    if not isinstance(text, str):
        return None
    text = text.strip()
    if not text or len(text) > 64:
        return None
    match = _VERSION_RE.fullmatch(text)
    if match is None:
        return None
    prerelease = tuple(match.group(4).split(".")) if match.group(4) else ()
    for identifier in prerelease:
        # Semver: numeric prerelease identifiers must not have leading zeros.
        if identifier.isdigit() and len(identifier) > 1 and identifier[0] == "0":
            return None
    return Version(int(match.group(1)), int(match.group(2)), int(match.group(3)), prerelease)


def _coerce_version(value: str | Version | None) -> Version | None:
    if value is None:
        return parse_version(CURRENT_VERSION)
    if isinstance(value, Version):
        return value
    return parse_version(value)


# --------------------------------------------------------------------------
# Platform / artifact naming (must mirror .github/workflows/release.yml)
# --------------------------------------------------------------------------

def platform_id(system_name: str | None = None, machine: str | None = None) -> str | None:
    """Release platform id for this machine, or None if we ship no build."""
    system_name = _platform.system() if system_name is None else system_name
    machine = (_platform.machine() if machine is None else machine).lower()
    arch = {"x86_64": "x86_64", "amd64": "x86_64",
            "arm64": "arm64", "aarch64": "arm64"}.get(machine)
    if arch is None:
        return None
    candidate = {"Windows": f"windows-{arch}", "Linux": f"linux-{arch}",
                 "Darwin": f"macos-{arch}"}.get(system_name)
    return candidate if candidate in SUPPORTED_PLATFORMS else None


def artifact_name(version: Version, target_platform: str) -> str:
    return f"CodeGuardian-{version}-{target_platform}.zip"


def binary_name(target_platform: str | None = None,
                system_name: str | None = None) -> str:
    if target_platform is not None:
        return "codeguardian.exe" if target_platform.startswith("windows") else "codeguardian"
    system_name = _platform.system() if system_name is None else system_name
    return "codeguardian.exe" if system_name == "Windows" else "codeguardian"


def default_cache_dir(system_name: str | None = None,
                      env: Mapping[str, str] | None = None,
                      home: Path | None = None) -> Path:
    env = os.environ if env is None else env
    home = Path.home() if home is None else home
    system_name = _platform.system() if system_name is None else system_name
    if system_name == "Windows":
        base = env.get("LOCALAPPDATA")
        return (Path(base) if base else home / "AppData" / "Local") / "CodeGuardian" / "Cache"
    if system_name == "Darwin":
        return home / "Library" / "Caches" / "CodeGuardian"
    xdg = env.get("XDG_CACHE_HOME")
    return (Path(xdg) if xdg else home / ".cache") / "codeguardian"


# --------------------------------------------------------------------------
# HTTP (allowlisted hosts, bounded reads, injectable for tests)
# --------------------------------------------------------------------------

def _url_allowed(url: str) -> bool:
    try:
        parsed = urllib.parse.urlsplit(url)
    except ValueError:
        return False
    try:
        port = parsed.port
    except ValueError:
        return False
    return (
        parsed.scheme == "https"
        and parsed.hostname in ALLOWED_HOSTS
        and parsed.username is None
        and parsed.password is None
        and port in (None, 443)
    )


class _AllowlistRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: urllib.request.Request, fp: Any, code: int,
                         msg: str, headers: Any,
                         newurl: str) -> urllib.request.Request | None:
        if not _url_allowed(newurl):
            raise UpdateError(f"Refusing redirect to disallowed URL: {newurl}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _default_open(request: urllib.request.Request, timeout: float) -> Any:
    return urllib.request.build_opener(_AllowlistRedirectHandler()).open(
        request, timeout=timeout
    )


def _request(url: str, accept: str) -> urllib.request.Request:
    if not _url_allowed(url):
        raise UpdateError(f"Refusing to fetch disallowed URL: {url}")
    return urllib.request.Request(
        url,
        method="GET",
        headers={
            "Accept": accept,
            "User-Agent": _USER_AGENT,
            "X-GitHub-Api-Version": "2022-11-28",
        },
    )


def _fetch_bytes(url: str, *, timeout: float, opener: Opener | None,
                 limit: int, accept: str) -> bytes:
    opener = _default_open if opener is None else opener
    chunks: list[bytes] = []
    total = 0
    with opener(_request(url, accept), timeout) as response:
        while total <= limit:
            chunk = response.read(min(_CHUNK, limit + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
    if total > limit:
        raise UpdateError(f"Response from {url} exceeds the {limit}-byte limit.")
    return b"".join(chunks)


def _env_flag(env: Mapping[str, str], name: str) -> bool:
    return env.get(name, "").strip().lower() in _TRUTHY


def update_checks_disabled(env: Mapping[str, str] | None = None) -> bool:
    return _env_flag(os.environ if env is None else env, ENV_DISABLE)


# --------------------------------------------------------------------------
# Checking for a new version
# --------------------------------------------------------------------------

@dataclass(frozen=True)
class Asset:
    name: str
    url: str
    size: int = 0


@dataclass(frozen=True)
class ReleaseInfo:
    version: Version
    tag: str
    prerelease: bool
    html_url: str
    assets: tuple[Asset, ...] = field(default_factory=tuple)

    def assets_named(self, name: str) -> list[Asset]:
        return [asset for asset in self.assets if asset.name == name]


@dataclass(frozen=True)
class UpdateCheck:
    """Result of a check. ``status`` is one of ``update_available``,
    ``up_to_date``, ``disabled`` or ``unavailable`` (offline, malformed
    response, ...). Checking never raises for network/parse problems."""

    status: str
    current: Version | None
    latest: Version | None = None
    release: ReleaseInfo | None = None
    message: str = ""

    @property
    def update_available(self) -> bool:
        return self.status == "update_available" and self.release is not None


def parse_release(payload: object) -> ReleaseInfo | None:
    """Validate one GitHub release object; None if unusable or a draft."""
    if not isinstance(payload, dict) or payload.get("draft"):
        return None
    tag = payload.get("tag_name")
    version = parse_version(tag)
    if version is None or not isinstance(tag, str):
        return None
    assets: list[Asset] = []
    raw_assets = payload.get("assets")
    if isinstance(raw_assets, list):
        for raw in raw_assets:
            if not isinstance(raw, dict):
                continue
            name, url = raw.get("name"), raw.get("browser_download_url")
            if not isinstance(name, str) or not isinstance(url, str):
                continue
            if not _url_allowed(url):
                continue
            size = raw.get("size")
            size = size if isinstance(size, int) and not isinstance(size, bool) and size > 0 else 0
            assets.append(Asset(name=name, url=url, size=size))
    html_url = payload.get("html_url")
    html_url = html_url if isinstance(html_url, str) and _url_allowed(html_url) else ""
    return ReleaseInfo(
        version=version,
        tag=tag,
        prerelease=bool(payload.get("prerelease")) or version.is_prerelease,
        html_url=html_url,
        assets=tuple(assets),
    )


def check_for_update(
    current_version: str | Version | None = None,
    *,
    channel: str = "stable",
    timeout: float = 5.0,
    env: Mapping[str, str] | None = None,
    opener: Opener | None = None,
) -> UpdateCheck:
    """Ask GitHub for the newest release. Stable channel by default: the
    ``/releases/latest`` endpoint already excludes drafts and prereleases.
    ``channel="prerelease"`` considers prereleases too. Offline or malformed
    responses degrade to ``status="unavailable"`` instead of raising."""
    if channel not in ("stable", "prerelease"):
        raise ValueError(f"Unknown update channel: {channel!r}")
    current = _coerce_version(current_version)
    if update_checks_disabled(env):
        return UpdateCheck("disabled", current, message=f"{ENV_DISABLE} is set.")
    if current is None:
        return UpdateCheck("unavailable", None, message="Current version is malformed.")
    url = API_LATEST_URL if channel == "stable" else API_RELEASES_URL
    try:
        raw = _fetch_bytes(url, timeout=timeout, opener=opener,
                           limit=_MAX_API_BYTES, accept="application/vnd.github+json")
        payload = json.loads(raw.decode("utf-8"))
    except (OSError, ValueError, UpdateError) as exc:
        # URLError/HTTPError/timeouts are OSError; JSON/UTF-8 errors ValueError.
        return UpdateCheck("unavailable", current,
                           message=f"Could not check for updates ({type(exc).__name__}).")
    candidates: list[ReleaseInfo] = []
    if channel == "stable":
        release = parse_release(payload)
        if release is not None and not release.prerelease:
            candidates.append(release)
    elif isinstance(payload, list):
        candidates = [r for r in (parse_release(item) for item in payload) if r is not None]
    if not candidates:
        return UpdateCheck("unavailable", current,
                           message="GitHub returned no usable release information.")
    release = max(candidates, key=lambda r: r.version)
    if release.version > current:
        return UpdateCheck("update_available", current, release.version, release,
                           f"CodeGuardian {release.version} is available "
                           f"(you have {current}).")
    return UpdateCheck("up_to_date", current, release.version, release,
                       f"CodeGuardian {current} is up to date.")


def startup_update_notice(
    current_version: str | Version | None = None,
    *,
    channel: str = "stable",
    timeout: float = 3.0,
    interval_hours: float = 24.0,
    state_path: Path | None = None,
    env: Mapping[str, str] | None = None,
    opener: Opener | None = None,
    now: float | None = None,
) -> str | None:
    """Throttled, opt-out-aware, never-raising check for program startup.

    Returns a one-line notice when a newer version exists, else None. The
    attempt timestamp is cached so this hits the network at most once per
    ``interval_hours`` (failures included, to avoid retry storms offline).
    """
    try:
        if update_checks_disabled(env):
            return None
        now = time.time() if now is None else now
        state_path = (default_cache_dir(env=env) / "update-check.json"
                      if state_path is None else state_path)
        try:
            if state_path.stat().st_size > 64 * 1024:
                raise ValueError("implausible update-check state")
            last = float(json.loads(state_path.read_text(encoding="utf-8"))["last_check"])
            if not math.isfinite(last):
                last = 0.0
        except (OSError, ValueError, KeyError, TypeError):
            last = 0.0
        if now - last < interval_hours * 3600:
            return None
        check = check_for_update(current_version, channel=channel, timeout=timeout,
                                 env=env, opener=opener)
        try:
            state_path.parent.mkdir(parents=True, exist_ok=True)
            state_path.write_text(json.dumps({"last_check": now}), encoding="utf-8")
        except OSError:
            pass
        if check.update_available:
            return (f"CodeGuardian {check.latest} is available (you have {check.current}). "
                    f"Run `codeguardian update` to install it. "
                    f"Set {ENV_DISABLE}=1 to disable update checks.")
        return None
    except Exception:  # startup must never break because of an update check
        return None


# --------------------------------------------------------------------------
# Downloading and verifying
# --------------------------------------------------------------------------

_CHECKSUM_LINE = re.compile(r"^([0-9a-fA-F]{64})[ \t]+\*?(\S+)$")


def parse_checksums(text: str) -> dict[str, str]:
    """Parse ``SHA256SUMS.txt`` (``<digest>  <filename>`` per line).

    Raises ValueError on any malformed or conflicting line: a checksums file
    we cannot fully understand must not be partially trusted.
    """
    checksums: dict[str, str] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        match = _CHECKSUM_LINE.fullmatch(line)
        if match is None:
            raise ValueError(f"Malformed checksum line: {line!r}")
        digest, name = match.group(1).lower(), match.group(2)
        if "/" in name or "\\" in name or name in (".", ".."):
            raise ValueError(f"Checksum entry is not a plain filename: {name!r}")
        if name in checksums and checksums[name] != digest:
            raise ValueError(f"Conflicting checksums for {name!r}")
        checksums[name] = digest
    return checksums


def verify_signature(path: Path, *, timeout: float = 60.0) -> str:
    """Verify the Sigstore-backed GitHub provenance attestation via ``gh``.

    Returns ``"verified"`` or ``"unavailable"`` (no ``gh`` on PATH).
    Raises VerificationError when ``gh`` is present but verification fails,
    including when the attestation cannot be fetched: a present verifier
    failing is never downgraded to "probably fine".
    """
    gh = shutil.which("gh")
    if gh is None:
        return "unavailable"
    # No inherited tokens, and no GH_HOST/GH_CONFIG_DIR redirection: the
    # attestation must be checked against github.com, not an enterprise
    # host some environment variable points at.
    env = {k: v for k, v in os.environ.items()
           if k not in ("GH_TOKEN", "GITHUB_TOKEN", "GH_ENTERPRISE_TOKEN",
                        "GH_HOST", "GH_CONFIG_DIR", "GH_REPO")}
    env["GH_PROMPT_DISABLED"] = "1"
    try:
        with tempfile.TemporaryFile() as captured:
            result = subprocess.run(
                [gh, "attestation", "verify", str(path),
                 "--repo", REPO,
                 "--signer-workflow", SIGNER_WORKFLOW,
                 "--deny-self-hosted-runners"],
                stdout=captured, stderr=subprocess.STDOUT,
                timeout=timeout, check=False, env=env,
            )
            captured.seek(0)
            output = captured.read(64 * 1024).decode("utf-8", "replace")
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise VerificationError(
            f"Signature verification could not complete ({type(exc).__name__})."
        ) from exc
    if result.returncode != 0:
        detail = " ".join(output.split())[:300]
        raise VerificationError(f"Signature verification failed for {path.name}: {detail}")
    return "verified"


@dataclass(frozen=True)
class DownloadResult:
    path: Path                 # verified ZIP in the cache
    version: Version
    target_platform: str
    sha256: str
    signature_status: str      # "verified" | "unavailable" | "skipped"
    instructions: str          # manual fallback, always populated


def manual_instructions(archive: Path, version: Version | None,
                        system_name: str | None = None) -> str:
    system_name = _platform.system() if system_name is None else system_name
    binary = binary_name(system_name=system_name)
    label = f"CodeGuardian {version}" if version is not None else "CodeGuardian"
    lines = [
        f"Verified {label} archive: {archive}",
        f"1. Unzip it and take the `{binary}` file inside.",
        "2. Close CodeGuardian, then replace your current executable with it.",
    ]
    if system_name == "Windows":
        lines.append("   If Windows refuses to overwrite it, rename the old "
                     "`codeguardian.exe` first, then move the new one in.")
    elif system_name == "Darwin":
        lines.append("3. If macOS Gatekeeper blocks the unsigned binary, "
                     "right-click it and choose Open once.")
    else:
        lines.append("3. Make sure it is executable: `chmod +x codeguardian`.")
    return "\n".join(lines)


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(_CHUNK), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _single_asset(release: ReleaseInfo, name: str) -> Asset:
    matches = release.assets_named(name)
    if not matches:
        raise UpdateError(f"Release {release.tag} has no asset named {name}.")
    if len(matches) > 1:
        raise VerificationError(f"Release {release.tag} has duplicate assets named {name}.")
    return matches[0]


def download_update(
    release: ReleaseInfo,
    dest_dir: Path | None = None,
    *,
    target_platform: str | None = None,
    timeout: float = 60.0,
    env: Mapping[str, str] | None = None,
    opener: Opener | None = None,
    require_signature: bool | None = None,
    signature_verifier: SignatureVerifier | None = None,
) -> DownloadResult:
    """Download this platform's ZIP and verify it before any use.

    Order matters: checksums first, then the archive streamed to a ``.part``
    file while hashing, then signature verification, and only then an atomic
    rename to the final name. Any failure deletes the partial download.
    Raises UpdateError / VerificationError; never executes the download.
    """
    env = os.environ if env is None else env
    target_platform = platform_id() if target_platform is None else target_platform
    if target_platform not in SUPPORTED_PLATFORMS:
        raise UpdateError(
            "No prebuilt CodeGuardian executable is published for this platform "
            f"({_platform.system()} {_platform.machine()})."
        )
    name = artifact_name(release.version, target_platform)
    archive_asset = _single_asset(release, name)
    checksums_asset = _single_asset(release, CHECKSUMS_ASSET)
    if archive_asset.size > MAX_ARCHIVE_BYTES:
        raise VerificationError(f"{name} is implausibly large; refusing to download it.")

    try:
        raw_checksums = _fetch_bytes(checksums_asset.url, timeout=timeout, opener=opener,
                                     limit=_MAX_CHECKSUM_BYTES, accept="text/plain")
        expected = parse_checksums(raw_checksums.decode("ascii")).get(name)
    except (OSError, UpdateError) as exc:
        raise UpdateError(f"Could not download {CHECKSUMS_ASSET}: {exc}") from exc
    except (ValueError, UnicodeDecodeError) as exc:
        raise VerificationError(f"{CHECKSUMS_ASSET} is malformed: {exc}") from exc
    if expected is None:
        raise VerificationError(f"{CHECKSUMS_ASSET} has no entry for {name}.")

    dest_dir = (default_cache_dir(env=env) / "updates" / str(release.version)
                if dest_dir is None else dest_dir)
    dest_dir.mkdir(parents=True, exist_ok=True)
    final = dest_dir / name

    require = _env_flag(env, ENV_REQUIRE_SIGNATURE) if require_signature is None \
        else require_signature
    skip = _env_flag(env, ENV_SKIP_SIGNATURE) and not require

    def check_signature(path: Path) -> str:
        if skip:
            return "skipped"
        verifier = verify_signature if signature_verifier is None else signature_verifier
        status = verifier(path)  # VerificationError propagates: fail closed
        if status not in ("verified", "unavailable"):
            raise VerificationError(f"Unknown signature status: {status!r}")
        if status == "unavailable" and require:
            raise VerificationError(
                "Signature verification is required but `gh` is not available; "
                "install GitHub CLI or unset "
                f"{ENV_REQUIRE_SIGNATURE}."
            )
        return status

    instructions = manual_instructions(final, release.version)
    if final.is_file() and hmac.compare_digest(_sha256_file(final), expected):
        try:
            status = check_signature(final)
        except VerificationError:
            final.unlink(missing_ok=True)
            raise
        return DownloadResult(final, release.version, target_platform, expected,
                              status, instructions)
    final.unlink(missing_ok=True)  # stale/tampered cache entry: start clean

    opener = _default_open if opener is None else opener
    handle, part_name = tempfile.mkstemp(dir=dest_dir, prefix=name + ".", suffix=".part")
    part = Path(part_name)
    digest = hashlib.sha256()
    total = 0
    try:
        with os.fdopen(handle, "wb") as out, opener(
            _request(archive_asset.url, "application/octet-stream"), timeout
        ) as response:
            while True:
                chunk = response.read(_CHUNK)
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_ARCHIVE_BYTES or (archive_asset.size
                                                 and total > archive_asset.size):
                    raise VerificationError(
                        f"{name} is larger than the release metadata claims; deleted."
                    )
                digest.update(chunk)
                out.write(chunk)
            out.flush()
            os.fsync(out.fileno())
        if archive_asset.size and total != archive_asset.size:
            raise VerificationError(
                f"{name} downloaded {total} bytes, expected {archive_asset.size}; deleted."
            )
        actual = digest.hexdigest()
        if not hmac.compare_digest(actual, expected):
            raise VerificationError(
                f"SHA-256 mismatch for {name}: expected {expected}, got {actual}. "
                "The download was deleted and nothing was installed."
            )
        status = check_signature(part)
        os.replace(part, final)
    except BaseException:
        part.unlink(missing_ok=True)
        raise
    return DownloadResult(final, release.version, target_platform, expected,
                          status, instructions)


# --------------------------------------------------------------------------
# Applying a verified download
# --------------------------------------------------------------------------

@dataclass(frozen=True)
class ApplyResult:
    applied: bool
    method: str                # "replaced" | "windows_rename" | "manual"
    target: Path | None
    previous_path: Path | None = None   # Windows leftover, cleaned next start
    restart_required: bool = False
    message: str = ""


def current_executable() -> Path | None:
    """The running PyInstaller binary, or None for a source/pip install."""
    if getattr(sys, "frozen", False):
        return Path(sys.executable)
    return None


def _extract_binary(archive: Path, dest_dir: Path, binary: str) -> Path:
    """Extract exactly the expected binary member to a temp file in dest_dir."""
    try:
        with zipfile.ZipFile(archive) as bundle:
            matches = [info for info in bundle.infolist() if info.filename == binary]
            if len(matches) != 1:
                raise UpdateError(
                    f"{archive.name} must contain exactly one `{binary}` file."
                )
            info = matches[0]
            mode = info.external_attr >> 16
            if info.is_dir() or stat.S_ISLNK(mode):
                raise VerificationError(f"`{binary}` in {archive.name} is not a regular file.")
            if info.file_size > _MAX_BINARY_BYTES:
                raise VerificationError(f"`{binary}` in {archive.name} is implausibly large.")
            handle, temp_name = tempfile.mkstemp(dir=dest_dir, prefix=".codeguardian-new-")
            temp = Path(temp_name)
            try:
                total = 0
                with os.fdopen(handle, "wb") as out, bundle.open(info) as source:
                    while chunk := source.read(_CHUNK):
                        total += len(chunk)
                        if total > _MAX_BINARY_BYTES:
                            raise VerificationError(
                                f"`{binary}` expands beyond the size limit; deleted."
                            )
                        out.write(chunk)
                    out.flush()
                    os.fsync(out.fileno())
            except BaseException:
                temp.unlink(missing_ok=True)
                raise
    except (zipfile.BadZipFile, RuntimeError, NotImplementedError) as exc:
        # Corrupt, encrypted or exotic-compression archives: a clean refusal,
        # not a traceback (RuntimeError is what zipfile raises for those).
        raise UpdateError(f"{archive} is not a usable ZIP archive.") from exc
    if os.name == "posix":
        temp.chmod(0o755)
    return temp


def _fsync_dir(path: Path) -> None:
    if os.name != "posix":
        return
    try:
        fd = os.open(path, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    except OSError:
        pass


def apply_update(
    download: DownloadResult | Path,
    *,
    target: Path | None = None,
    system_name: str | None = None,
) -> ApplyResult:
    """Install a *verified* download over the current executable.

    Linux/macOS: atomic ``os.replace`` over the running binary.
    Windows: rename the running ``.exe`` aside, move the new one in, roll
    back on failure; :func:`cleanup_previous` removes the leftover later.
    When self-replacement is not safe/possible, returns ``applied=False``
    with manual instructions and leaves the verified ZIP in the cache.
    The new binary is never executed here.
    """
    system_name = _platform.system() if system_name is None else system_name
    if isinstance(download, DownloadResult):
        archive, version = download.path, download.version
        binary = binary_name(download.target_platform)
    else:
        archive, version = download, None
        binary = binary_name(system_name=system_name)

    def manual(reason: str) -> ApplyResult:
        instructions = manual_instructions(archive, version, system_name)
        return ApplyResult(False, "manual", target, message=f"{reason}\n{instructions}")

    if system_name not in ("Linux", "Darwin", "Windows"):
        return manual(f"Automatic installation is not supported on {system_name}.")
    if target is None:
        target = current_executable()
        if target is None:
            return manual("This is not a standalone executable install, so there is "
                          "nothing to replace in place (update via pip/git instead).")
    if target.is_symlink():
        target = target.resolve()  # replace the real file, keep the symlink
    if not target.parent.is_dir():
        return manual(f"Install directory {target.parent} does not exist.")
    try:
        staged = _extract_binary(archive, target.parent, binary)
    except OSError as exc:
        return manual(f"Cannot write next to {target} ({exc.strerror or exc}).")

    try:
        if system_name == "Windows":
            if not target.exists():
                os.replace(staged, target)
                return ApplyResult(True, "windows_rename", target,
                                   restart_required=True,
                                   message=f"Installed {target}.")
            previous = target.with_name(f"{target.name}.old-{os.getpid()}")
            try:
                os.rename(target, previous)
            except OSError as exc:
                staged.unlink(missing_ok=True)
                return manual(f"Windows would not let the running executable be "
                              f"renamed ({exc.strerror or exc}).")
            try:
                os.replace(staged, target)
            except OSError as exc:
                os.rename(previous, target)  # roll back
                staged.unlink(missing_ok=True)
                return manual(f"Could not move the new executable into place "
                              f"({exc.strerror or exc}); the old one was restored.")
            return ApplyResult(
                True, "windows_rename", target, previous_path=previous,
                restart_required=True,
                message=f"Updated {target}. Restart CodeGuardian to use the new "
                        f"version; {previous.name} will be cleaned up on next start.",
            )
        # Best-effort backup for manual rollback; cleanup_previous() removes
        # it on a later start once the new version has proven it launches.
        backup_path = target.with_name(f"{target.name}.old-{os.getpid()}")
        backup: Path | None = backup_path
        try:
            shutil.copy2(target, backup_path)
        except OSError:
            backup = None
        os.replace(staged, target)
        _fsync_dir(target.parent)
        return ApplyResult(
            True, "replaced", target, previous_path=backup, restart_required=True,
            message=f"Updated {target}. Restart CodeGuardian to use the new version.",
        )
    except OSError as exc:
        staged.unlink(missing_ok=True)
        return manual(f"Could not replace {target} ({exc.strerror or exc}).")


def cleanup_previous(target: Path | None = None) -> bool:
    """Best-effort removal of the Windows ``.old-<pid>`` leftover.

    Safe to call at every startup; returns True if something was removed.
    """
    target = current_executable() if target is None else target
    if target is None or not target.parent.is_dir():
        return False
    removed = False
    for leftover in target.parent.glob(f"{target.name}.old-*"):
        try:
            if leftover.is_file() and not leftover.is_symlink():
                leftover.unlink()
                removed = True
        except OSError:
            pass  # still running/locked: try again next start
    return removed
