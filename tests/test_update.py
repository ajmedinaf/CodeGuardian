"""Self-update tests. All HTTP is mocked; nothing here touches the network."""

from __future__ import annotations

import hashlib
import io
import json
import os
import urllib.error
import zipfile
from pathlib import Path

import pytest

from codeguardian import update
from codeguardian.update import (
    DownloadResult,
    VerificationError,
    Version,
    apply_update,
    check_for_update,
    cleanup_previous,
    download_update,
    parse_checksums,
    parse_version,
    platform_id,
    startup_update_notice,
)

API_LATEST = update.API_LATEST_URL
API_RELEASES = update.API_RELEASES_URL
ZIP_URL = ("https://github.com/ajmedinaf/CodeGuardian/releases/download/"
           "v2.1.0/CodeGuardian-2.1.0-linux-x86_64.zip")
SUMS_URL = ("https://github.com/ajmedinaf/CodeGuardian/releases/download/"
            "v2.1.0/SHA256SUMS.txt")


class FakeResponse:
    def __init__(self, body: bytes):
        self._buffer = io.BytesIO(body)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def read(self, size: int = -1) -> bytes:
        return self._buffer.read(size)


class FakeOpener:
    """Maps URL -> bytes (or an exception to raise) and records requests."""

    def __init__(self, routes: dict):
        self.routes = routes
        self.requests: list[str] = []

    def __call__(self, request, timeout):
        url = request.full_url
        self.requests.append(url)
        assert timeout > 0
        if url not in self.routes:
            raise urllib.error.URLError(f"no fake route for {url}")
        route = self.routes[url]
        if isinstance(route, Exception):
            raise route
        return FakeResponse(route)


def make_zip(binary: str = "codeguardian", content: bytes = b"NEW-BINARY") -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as bundle:
        bundle.writestr(binary, content)
        bundle.writestr("LICENSE", "MIT")
        bundle.writestr("README.md", "docs")
    return buffer.getvalue()


def release_payload(tag="v2.1.0", zip_bytes=None, sums_text=None, prerelease=False):
    zip_bytes = make_zip() if zip_bytes is None else zip_bytes
    digest = hashlib.sha256(zip_bytes).hexdigest()
    if sums_text is None:
        sums_text = f"{digest}  CodeGuardian-2.1.0-linux-x86_64.zip\n"
    return {
        "tag_name": tag,
        "prerelease": prerelease,
        "draft": False,
        "html_url": "https://github.com/ajmedinaf/CodeGuardian/releases/tag/v2.1.0",
        "assets": [
            {"name": "CodeGuardian-2.1.0-linux-x86_64.zip",
             "browser_download_url": ZIP_URL, "size": len(zip_bytes)},
            {"name": "SHA256SUMS.txt", "browser_download_url": SUMS_URL,
             "size": len(sums_text)},
        ],
    }, zip_bytes, sums_text.encode()


def opener_for(payload, zip_bytes, sums_bytes):
    return FakeOpener({
        API_LATEST: json.dumps(payload).encode(),
        ZIP_URL: zip_bytes,
        SUMS_URL: sums_bytes,
    })


def checked_release(opener, current="2.0.0"):
    check = check_for_update(current, opener=opener, env={})
    assert check.update_available
    return check.release


# --------------------------------------------------------------------------
# Version parsing / comparison
# --------------------------------------------------------------------------

@pytest.mark.parametrize("text,expected", [
    ("2.0.0", Version(2, 0, 0)),
    ("v2.1.3", Version(2, 1, 3)),
    (" 1.0.0-rc.1 ", Version(1, 0, 0, ("rc", "1"))),
    ("1.0.0+build.42", Version(1, 0, 0)),
])
def test_parse_version_valid(text, expected):
    assert parse_version(text) == expected


@pytest.mark.parametrize("text", [
    "", "2.0", "2.0.0.0", "vX.Y.Z", "01.2.3", "1.0.0-01", "1.0.0-",
    "latest", "2.0.0 ", None, 200, "1.0.0-rc..1",
])
def test_parse_version_malformed(text):
    # Note: "2.0.0 " is stripped and valid, so it is excluded below.
    if text == "2.0.0 ":
        assert parse_version(text) == Version(2, 0, 0)
    else:
        assert parse_version(text) is None


def test_version_ordering_semver():
    ordered = [
        "1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-beta",
        "1.0.0-beta.2", "1.0.0-beta.11", "1.0.0-rc.1", "1.0.0",
        "1.0.1", "1.1.0", "2.0.0", "2.1.0", "10.0.0",
    ]
    versions = [parse_version(text) for text in ordered]
    assert versions == sorted(reversed(versions))
    assert parse_version("1.0.0+build") == parse_version("1.0.0")
    assert str(parse_version("v2.1.0-rc.1+ci")) == "2.1.0-rc.1"


def test_platform_id_mapping():
    assert platform_id("Linux", "x86_64") == "linux-x86_64"
    assert platform_id("Windows", "AMD64") == "windows-x86_64"
    assert platform_id("Darwin", "arm64") == "macos-arm64"
    assert platform_id("Darwin", "x86_64") is None   # no Intel mac build
    assert platform_id("Linux", "aarch64") is None   # no Linux ARM build
    assert platform_id("FreeBSD", "x86_64") is None


# --------------------------------------------------------------------------
# Checking
# --------------------------------------------------------------------------

def test_check_update_available():
    payload, zip_bytes, sums = release_payload()
    opener = opener_for(payload, zip_bytes, sums)
    check = check_for_update("2.0.0", opener=opener, env={})
    assert check.status == "update_available"
    assert check.latest == Version(2, 1, 0)
    assert opener.requests == [API_LATEST]


def test_check_up_to_date_and_no_downgrade():
    payload, zip_bytes, sums = release_payload(tag="v2.0.0")
    opener = opener_for(payload, zip_bytes, sums)
    assert check_for_update("2.0.0", opener=opener, env={}).status == "up_to_date"
    assert check_for_update("3.0.0", opener=opener, env={}).status == "up_to_date"


def test_check_opt_out_makes_no_request():
    opener = FakeOpener({})
    check = check_for_update("2.0.0", opener=opener,
                             env={update.ENV_DISABLE: "1"})
    assert check.status == "disabled"
    assert opener.requests == []


def test_check_without_network_degrades():
    opener = FakeOpener({API_LATEST: urllib.error.URLError("offline")})
    check = check_for_update("2.0.0", opener=opener, env={})
    assert check.status == "unavailable"
    assert not check.update_available


@pytest.mark.parametrize("body", [
    b"not json",
    json.dumps({"tag_name": "release-two"}).encode(),       # malformed version
    json.dumps({"tag_name": "v9.9.9", "draft": True}).encode(),
    json.dumps({"unexpected": True}).encode(),
])
def test_check_malformed_response_degrades(body):
    opener = FakeOpener({API_LATEST: body})
    assert check_for_update("2.0.0", opener=opener, env={}).status == "unavailable"


def test_check_prerelease_channel_and_stable_exclusion():
    stable, _, _ = release_payload(tag="v2.1.0")
    beta, _, _ = release_payload(tag="v2.2.0-beta.1", prerelease=True)
    opener = FakeOpener({API_RELEASES: json.dumps([beta, stable]).encode()})
    check = check_for_update("2.0.0", channel="prerelease", opener=opener, env={})
    assert check.latest == Version(2, 2, 0, ("beta", "1"))
    # Stable channel relies on /releases/latest excluding prereleases; if one
    # ever slips through it must not be offered.
    opener = FakeOpener({API_LATEST: json.dumps(beta).encode()})
    assert check_for_update("2.0.0", opener=opener, env={}).status == "unavailable"
    with pytest.raises(ValueError):
        check_for_update("2.0.0", channel="nightly", opener=opener, env={})


def test_startup_notice_throttles_and_respects_opt_out(tmp_path):
    payload, zip_bytes, sums = release_payload()
    opener = opener_for(payload, zip_bytes, sums)
    state = tmp_path / "state.json"
    notice = startup_update_notice("2.0.0", opener=opener, env={},
                                   state_path=state, now=1_000_000.0)
    assert notice is not None and "2.1.0" in notice
    assert len(opener.requests) == 1
    # Within the interval: no second request, no notice.
    assert startup_update_notice("2.0.0", opener=opener, env={},
                                 state_path=state, now=1_000_100.0) is None
    assert len(opener.requests) == 1
    # After the interval it checks again; opt-out never does.
    assert startup_update_notice("2.0.0", opener=opener, env={},
                                 state_path=state, now=1_000_000.0 + 25 * 3600)
    assert startup_update_notice("2.0.0", opener=opener,
                                 env={update.ENV_DISABLE: "1"},
                                 state_path=tmp_path / "other.json",
                                 now=9_999_999.0) is None
    assert len(opener.requests) == 2


def test_startup_notice_offline_is_silent(tmp_path):
    opener = FakeOpener({API_LATEST: urllib.error.URLError("offline")})
    assert startup_update_notice("2.0.0", opener=opener, env={},
                                 state_path=tmp_path / "s.json", now=1.0) is None


# --------------------------------------------------------------------------
# Download + verification
# --------------------------------------------------------------------------

def test_download_verified(tmp_path):
    payload, zip_bytes, sums = release_payload()
    opener = opener_for(payload, zip_bytes, sums)
    release = checked_release(opener)
    result = download_update(release, tmp_path, target_platform="linux-x86_64",
                             opener=opener, env={},
                             signature_verifier=lambda path: "verified")
    assert result.path.read_bytes() == zip_bytes
    assert result.sha256 == hashlib.sha256(zip_bytes).hexdigest()
    assert result.signature_status == "verified"
    assert not list(tmp_path.glob("*.part"))


def test_download_checksum_mismatch_is_rejected_and_deleted(tmp_path):
    payload, zip_bytes, _ = release_payload()
    wrong = "0" * 64 + "  CodeGuardian-2.1.0-linux-x86_64.zip\n"
    opener = opener_for(payload, zip_bytes, wrong.encode())
    release = checked_release(opener)
    with pytest.raises(VerificationError, match="SHA-256 mismatch"):
        download_update(release, tmp_path, target_platform="linux-x86_64",
                        opener=opener, env={},
                        signature_verifier=lambda path: "verified")
    assert list(tmp_path.iterdir()) == []  # nothing left behind, not even .part


def test_download_missing_or_malformed_checksums_rejected(tmp_path):
    payload, zip_bytes, _ = release_payload()
    for sums in (b"abc  CodeGuardian-2.1.0-linux-x86_64.zip\n",
                 b"f" * 64 + b"  SomeOtherFile.zip\n"):
        opener = opener_for(payload, zip_bytes, sums)
        release = checked_release(opener)
        with pytest.raises(VerificationError):
            download_update(release, tmp_path, target_platform="linux-x86_64",
                            opener=opener, env={})
        assert list(tmp_path.iterdir()) == []


def test_download_signature_failure_and_requirement(tmp_path):
    payload, zip_bytes, sums = release_payload()
    opener = opener_for(payload, zip_bytes, sums)
    release = checked_release(opener)

    def rejecting(path):
        raise VerificationError("bad attestation")

    with pytest.raises(VerificationError, match="bad attestation"):
        download_update(release, tmp_path, target_platform="linux-x86_64",
                        opener=opener, env={}, signature_verifier=rejecting)
    assert list(tmp_path.iterdir()) == []

    # Missing verifier is reported honestly, and fatal only when required.
    result = download_update(release, tmp_path, target_platform="linux-x86_64",
                             opener=opener, env={},
                             signature_verifier=lambda path: "unavailable")
    assert result.signature_status == "unavailable"
    with pytest.raises(VerificationError, match="required"):
        download_update(release, tmp_path, target_platform="linux-x86_64",
                        opener=opener, env={update.ENV_REQUIRE_SIGNATURE: "1"},
                        signature_verifier=lambda path: "unavailable")
    assert list(tmp_path.iterdir()) == []  # cached copy removed on failure


def test_download_unsupported_platform_and_missing_asset(tmp_path):
    payload, zip_bytes, sums = release_payload()
    opener = opener_for(payload, zip_bytes, sums)
    release = checked_release(opener)
    with pytest.raises(update.UpdateError, match="No prebuilt"):
        download_update(release, tmp_path, target_platform="linux-arm64",
                        opener=opener, env={})
    with pytest.raises(update.UpdateError, match="no asset"):
        download_update(release, tmp_path, target_platform="macos-arm64",
                        opener=opener, env={})


def test_parse_checksums_strictness():
    digest = "a" * 64
    assert parse_checksums(f"{digest}  file.zip\n") == {"file.zip": digest}
    assert parse_checksums(f"{digest.upper()} *file.zip\n") == {"file.zip": digest}
    for bad in ("xyz  file.zip", f"{digest}  ../file.zip",
                f"{digest}  a/b.zip", f"{digest}  file.zip\n{'b' * 64}  file.zip"):
        with pytest.raises(ValueError):
            parse_checksums(bad)


def test_verify_signature_without_gh_is_unavailable(tmp_path, monkeypatch):
    monkeypatch.setattr(update.shutil, "which", lambda name: None)
    assert update.verify_signature(tmp_path / "x.zip") == "unavailable"


def test_disallowed_download_urls_are_dropped():
    payload, _, _ = release_payload()
    payload["assets"][0]["browser_download_url"] = "https://evil.example/x.zip"
    payload["assets"][1]["browser_download_url"] = "http://github.com/x"
    release = update.parse_release(payload)
    assert release is not None and release.assets == ()


# --------------------------------------------------------------------------
# Applying
# --------------------------------------------------------------------------

def _download_result(tmp_path, zip_bytes, target_platform="linux-x86_64"):
    archive = tmp_path / "cache" / "update.zip"
    archive.parent.mkdir(parents=True, exist_ok=True)
    archive.write_bytes(zip_bytes)
    return DownloadResult(archive, Version(2, 1, 0), target_platform,
                          hashlib.sha256(zip_bytes).hexdigest(), "verified", "")


@pytest.mark.skipif(os.name != "posix", reason="POSIX replace semantics")
def test_apply_posix_replaces_running_binary(tmp_path):
    target = tmp_path / "codeguardian"
    target.write_bytes(b"OLD-BINARY")
    result = apply_update(_download_result(tmp_path, make_zip()),
                          target=target, system_name="Linux")
    assert result.applied and result.method == "replaced"
    assert result.restart_required
    assert target.read_bytes() == b"NEW-BINARY"
    assert os.access(target, os.X_OK)
    assert result.previous_path is not None
    assert result.previous_path.read_bytes() == b"OLD-BINARY"  # rollback copy
    assert cleanup_previous(target) is True


def test_apply_windows_rename_and_cleanup(tmp_path):
    target = tmp_path / "codeguardian.exe"
    target.write_bytes(b"OLD-BINARY")
    zip_bytes = make_zip(binary="codeguardian.exe")
    result = apply_update(
        _download_result(tmp_path, zip_bytes, "windows-x86_64"),
        target=target, system_name="Windows")
    assert result.applied and result.method == "windows_rename"
    assert target.read_bytes() == b"NEW-BINARY"
    assert result.previous_path is not None
    assert result.previous_path.read_bytes() == b"OLD-BINARY"
    assert cleanup_previous(target) is True
    assert not result.previous_path.exists()
    assert cleanup_previous(target) is False


def test_apply_rejects_zip_without_exact_binary(tmp_path):
    target = tmp_path / "codeguardian"
    target.write_bytes(b"OLD-BINARY")
    for zip_bytes in (make_zip(binary="../codeguardian"),
                      make_zip(binary="something-else"),
                      b"this is not a zip"):
        with pytest.raises(update.UpdateError):
            apply_update(_download_result(tmp_path, zip_bytes),
                         target=target, system_name="Linux")
        assert target.read_bytes() == b"OLD-BINARY"  # untouched


def test_apply_without_frozen_executable_gives_instructions(tmp_path, monkeypatch):
    monkeypatch.setattr(update, "current_executable", lambda: None)
    result = apply_update(_download_result(tmp_path, make_zip()),
                          system_name="Linux")
    assert not result.applied and result.method == "manual"
    assert "Unzip" in result.message


def test_default_cache_dir_per_os(tmp_path):
    assert update.default_cache_dir("Linux", {}, tmp_path) == \
        tmp_path / ".cache" / "codeguardian"
    assert update.default_cache_dir("Linux", {"XDG_CACHE_HOME": "/x"}, tmp_path) == \
        Path("/x/codeguardian")
    assert update.default_cache_dir("Darwin", {}, tmp_path) == \
        tmp_path / "Library" / "Caches" / "CodeGuardian"
    assert update.default_cache_dir("Windows", {"LOCALAPPDATA": "C:/Local"}, tmp_path) == \
        Path("C:/Local/CodeGuardian/Cache")
