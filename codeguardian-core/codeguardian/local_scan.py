"""Offline, credential-free static analysis with explicitly bundled OpenGrep rules."""

from __future__ import annotations

from importlib import resources
from pathlib import Path
import hashlib
import io
import ast
import json
import os
import platform
import re
import shutil
import stat
import subprocess
import tempfile
import tokenize
import zipfile

import httpx

from .service import GuardianError
from .local_fixes import RULE as WHITESPACE_RULE


def find_opengrep() -> str | None:
    installed = shutil.which("opengrep")
    if installed:
        return installed
    parent = Path.home() / ".codeguardian" / "tools" / "opengrep"
    executable = "opengrep.exe" if os.name == "nt" else "opengrep"
    for candidate in sorted(parent.glob("v*/*"), reverse=True):
        if candidate.name == executable and candidate.is_file() and not candidate.is_symlink():
            return str(candidate)
    return None


def ensure_opengrep(*, allow_download: bool = False) -> str:
    """Install a release binary only with consent and a published SHA-256 digest."""
    installed = find_opengrep()
    if installed:
        return installed
    if not allow_download:
        raise GuardianError("OpenGrep is missing. Authorize installation or get it from github.com/opengrep/opengrep/releases")
    system, machine = platform.system(), platform.machine().lower()
    arch = "x86_64" if machine in {"amd64", "x86_64"} else (
        "aarch64" if machine in {"arm64", "aarch64"} else machine)
    asset_name = {
        ("Windows", "x86_64"): "opengrep_windows_x86.zip",
        ("Linux", "x86_64"): "opengrep_linux_x86",
        ("Linux", "aarch64"): "opengrep_linux_aarch64",
        ("Darwin", "x86_64"): "opengrep_osx_x86",
        ("Darwin", "aarch64"): "opengrep_osx_arm64",
    }.get((system, arch))
    if asset_name is None:
        raise GuardianError("No verified automatic OpenGrep installer for this platform")
    api = "https://api.github.com/repos/opengrep/opengrep/releases/latest"
    try:
        with httpx.Client(timeout=40, follow_redirects=True, trust_env=False,
                          headers={"Accept": "application/vnd.github+json"}) as client:
            response = client.get(api)
            response.raise_for_status()
            release = response.json()
            version = release.get("tag_name")
            if not isinstance(version, str) or not re.fullmatch(r"v\d+\.\d+\.\d+", version):
                raise GuardianError("The latest OpenGrep release is not a stable version")
            asset = next((a for a in release.get("assets", []) if a.get("name") == asset_name), None)
            if not isinstance(asset, dict):
                raise GuardianError("This OpenGrep release does not provide the required platform binary")
            digest = asset.get("digest")
            url = asset.get("browser_download_url")
            if (not isinstance(digest, str) or not re.fullmatch(r"sha256:[0-9a-fA-F]{64}", digest)
                    or not isinstance(url, str) or
                    not url.startswith("https://github.com/opengrep/opengrep/releases/download/")):
                raise GuardianError("OpenGrep release lacks a verifiable download digest")
            data = client.get(url)
            data.raise_for_status()
            payload = data.content
            if len(payload) > 350 * 1024 * 1024 or hashlib.sha256(payload).hexdigest() != digest[7:].lower():
                raise GuardianError("OpenGrep download size or SHA-256 integrity check failed")
    except (httpx.HTTPError, ValueError, TypeError) as exc:
        raise GuardianError("Could not securely download OpenGrep") from exc
    root = Path.home() / ".codeguardian" / "tools" / "opengrep"
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    destination = root / version
    binary = destination / ("opengrep.exe" if system == "Windows" else "opengrep")
    if binary.is_file() and not binary.is_symlink():
        return str(binary)
    with tempfile.TemporaryDirectory(prefix=".install-", dir=root) as temporary:
        target = Path(temporary)
        if asset_name.endswith(".zip"):
            with zipfile.ZipFile(io.BytesIO(payload)) as archive:
                for entry in archive.infolist():
                    member = Path(entry.filename.replace("\\", "/"))
                    if member.is_absolute() or ".." in member.parts or member.drive:
                        raise GuardianError("OpenGrep archive contains unsafe paths")
                    if stat.S_IFMT(entry.external_attr >> 16) == stat.S_IFLNK:
                        raise GuardianError("OpenGrep archive contains a symbolic link")
                    output = target / member
                    if entry.is_dir():
                        output.mkdir(parents=True, exist_ok=True)
                    else:
                        output.parent.mkdir(parents=True, exist_ok=True)
                        if entry.file_size > 350 * 1024 * 1024:
                            raise GuardianError("OpenGrep archive member exceeds size limit")
                        with archive.open(entry) as source, output.open("wb") as dest:
                            shutil.copyfileobj(source, dest)
        else:
            (target / "opengrep").write_bytes(payload)
            (target / "opengrep").chmod(0o755)
        if not (target / binary.name).is_file():
            raise GuardianError("The downloaded OpenGrep package has no executable")
        if not destination.exists():
            os.replace(target, destination)
    return str(binary)


def _safe_whitespace_findings(repo: Path) -> list[dict]:
    """Only flag trailing spaces after executable Python text, outside strings."""
    try:
        paths = subprocess.run(["git", "-C", str(repo), "ls-files", "-z", "--", "*.py"],
                               stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                               timeout=15, check=True).stdout.split(b"\0")
    except (OSError, subprocess.SubprocessError):
        return []
    findings: list[dict] = []
    for encoded in paths[:3000]:
        if not encoded:
            continue
        try:
            name = encoded.decode("utf-8")
            relative = Path(name)
            if relative.is_absolute() or ".." in relative.parts or relative.suffix != ".py":
                continue
            file = repo / relative
            if file.is_symlink() or not file.resolve().is_relative_to(repo.resolve()) or file.stat().st_size > 512_000:
                continue
            source = file.read_text(encoding="utf-8")
            ast.parse(source)
            tokens = list(tokenize.generate_tokens(io.StringIO(source).readline))
        except (ValueError, SyntaxError, UnicodeError, OSError, tokenize.TokenError):
            continue
        protected = {number for token in tokens if token.type == tokenize.STRING
                     for number in range(token.start[0], token.end[0])}
        for line, text in enumerate(source.splitlines(), 1):
            if line in protected or not text.strip() or text == text.rstrip(" \t"):
                continue
            fingerprint = hashlib.sha256((name + "\x00" + str(line) + "\x00" + text).encode()).hexdigest()[:24]
            findings.append({"sonar_key": "local:" + fingerprint,
                             "rule": WHITESPACE_RULE, "file": relative.as_posix(),
                             "line": line, "severity": "INFO",
                             "message": "Remove trailing whitespace (safe, deterministic fix)."})
            if len(findings) >= 250:
                return findings
    return findings


def scan_opengrep(repo: Path, binary: str | None = None) -> tuple[list[dict], str]:
    """Return verified, bounded findings and the digest of the installed rules."""
    executable = binary or find_opengrep()
    if not executable:
        raise GuardianError("OpenGrep is required for local scans: https://github.com/opengrep/opengrep/releases")
    rule = resources.files("codeguardian").joinpath("rules", "default.yaml")
    raw_rules = rule.read_bytes()
    env = os.environ.copy()
    env.update({"SEMGREP_SEND_METRICS": "off", "SEMGREP_ENABLE_VERSION_CHECK": "0"})
    env.pop("PYTHONPATH", None)
    env["PYTHONNOUSERSITE"] = "1"
    try:
        result = subprocess.run(
            [executable, "scan", "--config", str(rule), "--project-root", str(repo),
             "--json", "--quiet", str(repo)],
            # Some scanner versions import Python from their cwd. Never run
            # the executable with the untrusted source repository as cwd.
            cwd=Path(__file__).resolve().parent, env=env, capture_output=True, timeout=120,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise GuardianError("OpenGrep could not complete the local scan") from exc
    if result.returncode != 0 or len(result.stdout) > 16 * 1024 * 1024:
        raise GuardianError("OpenGrep failed or its output exceeded the scan limit")
    try:
        data = json.loads(result.stdout)
        records = data["results"]
        if not isinstance(records, list) or len(records) > 10_000:
            raise ValueError("unbounded findings")
    except (ValueError, KeyError, TypeError) as exc:
        raise GuardianError("OpenGrep returned an invalid scan report") from exc

    findings = []
    for item in records:
        if not isinstance(item, dict):
            continue
        path = item.get("path")
        start = item.get("start") or {}
        line = start.get("line") if isinstance(start, dict) else None
        rule_id = item.get("check_id")
        if (not isinstance(path, str) or not 0 < len(path) < 300
                or not isinstance(rule_id, str) or not 0 < len(rule_id) < 200
                or type(line) is not int or line < 1):
            continue
        raw_path = Path(path.replace("\\", "/"))
        try:
            relative = raw_path.relative_to(repo) if raw_path.is_absolute() else raw_path
        except ValueError:
            continue
        normalized = relative.as_posix()
        if (relative.is_absolute() or ".." in relative.parts or ":" in normalized
                or relative.suffix.lower() not in {".py", ".java"}):
            continue
        extra = item.get("extra") or {}
        if not isinstance(extra, dict):
            extra = {}
        digest = hashlib.sha256((rule_id + "\x00" + normalized + "\x00" + str(line)).encode()).hexdigest()[:24]
        findings.append({
            "sonar_key": "opengrep:" + digest,
            "rule": rule_id,
            "file": normalized,
            "line": line,
            "severity": str(extra.get("severity") or "WARNING")[:32],
            "message": str(extra.get("message") or rule_id)[:1000],
        })
    findings.extend(_safe_whitespace_findings(repo))
    return findings, hashlib.sha256(raw_rules + WHITESPACE_RULE.encode()).hexdigest()
