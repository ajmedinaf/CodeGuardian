"""OpenGrep installers use the verified v2 asset for each supported platform."""

import hashlib
import io
from pathlib import Path
import zipfile

import pytest

from codeguardian import local_scan


@pytest.mark.parametrize("system,machine,asset", [
    ("Windows", "AMD64", "opengrep_windows_x86.zip"),
    ("Linux", "x86_64", "opengrep_linux_x86"),
    ("Linux", "aarch64", "opengrep_linux_aarch64"),
    ("Darwin", "x86_64", "opengrep_osx_x86"),
    ("Darwin", "arm64", "opengrep_osx_arm64"),
])
def test_official_release_asset_and_digest_are_required(tmp_path, monkeypatch, system, machine, asset):
    binary = b"offline test executable"
    payload = binary
    if system == "Windows":
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            archive.writestr("opengrep.exe", binary)
            archive.writestr("runtime.dll", b"required DLL")
        payload = buffer.getvalue()
    digest = hashlib.sha256(payload).hexdigest()
    seen = []

    class Response:
        content = payload

        def raise_for_status(self):
            return None

        def json(self):
            return {"tag_name": "v2.0.0", "assets": [{
                "name": asset, "digest": "sha256:" + digest,
                "browser_download_url": "https://github.com/opengrep/opengrep/releases/download/v2.0.0/" + asset,
            }]}

    class Client:
        def __init__(self, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_):
            return False

        def get(self, url):
            seen.append(url)
            return Response()

    monkeypatch.setattr(local_scan.platform, "system", lambda: system)
    monkeypatch.setattr(local_scan.platform, "machine", lambda: machine)
    monkeypatch.setattr(local_scan, "find_opengrep", lambda: None)
    monkeypatch.setattr(local_scan.Path, "home", lambda: tmp_path)
    monkeypatch.setattr(local_scan.httpx, "Client", Client)
    executable = Path(local_scan.ensure_opengrep(allow_download=True))
    assert executable.read_bytes() == binary
    assert seen[-1].endswith("/" + asset)
    if system == "Windows":
        assert (executable.parent / "runtime.dll").read_bytes() == b"required DLL"
