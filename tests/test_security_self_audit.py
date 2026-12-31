"""Regression tests from the self-audit in docs/security-self-audit.md."""

import hashlib
import io
import os
import subprocess

import pytest

from codeguardian import audit, files, models, update
from codeguardian.clone import parse_repo_url
from codeguardian.errors import GuardianError
from codeguardian.report_html import load_audit_entries, render_html_report
from codeguardian.server import Handler

# -- local server -----------------------------------------------------------

def test_handler_has_a_request_timeout():
    assert Handler.timeout == 30


# -- clone URL SSRF ---------------------------------------------------------

@pytest.mark.parametrize("url", [
    "https://127.0.0.1/owner/repo",
    "https://127.1.2.3/owner/repo",
    "https://[::1]/owner/repo",
    "https://[::ffff:127.0.0.1]/owner/repo",
    "https://169.254.169.254/owner/repo",
    "https://[::ffff:169.254.169.254]/owner/repo",
    "https://[fe80::1]/owner/repo",
    "https://0.0.0.0/owner/repo",
    "https://localhost/owner/repo",
    "https://git.localhost/owner/repo",
    # Non-canonical IPv4 forms curl would read as 127.0.0.1.
    "https://2130706433/owner/repo",
    "https://0x7f.0.0.1/owner/repo",
    "https://0177.0.0.1/owner/repo",
])
def test_clone_refuses_loopback_and_link_local(url):
    with pytest.raises(GuardianError):
        parse_repo_url(url)


def test_clone_still_allows_company_lan_and_public_hosts():
    # RFC1918 self-hosted git is a documented use; the user typed the URL.
    assert parse_repo_url("https://192.168.1.50/team/repo").host == "192.168.1.50"
    assert parse_repo_url("https://github.com/owner/repo").host == "github.com"


# -- git invocation hardening ------------------------------------------------

def test_git_files_neutralises_repo_config_and_environment(tmp_path, monkeypatch):
    seen = {}

    class FakePopen:
        returncode = 0

        def __init__(self, args, **kwargs):
            seen["args"], seen["env"] = args, kwargs["env"]
            self.stdout = io.BytesIO(b"a.py\0")

        def wait(self, timeout=None):
            return 0

        def kill(self):
            pass

    monkeypatch.setenv("GIT_DIR", "/somewhere/else")
    monkeypatch.setattr(files.subprocess, "Popen", FakePopen)
    assert files._git_files(tmp_path) == ["a.py"]
    joined = " ".join(seen["args"])
    assert "core.fsmonitor=false" in joined
    assert "core.hooksPath=" in joined
    assert "protocol.allow=never" in joined
    assert "GIT_DIR" not in seen["env"]


# -- audit log symlink / size -----------------------------------------------

def test_audit_refuses_symlinked_directory(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    project = tmp_path / "project"
    project.mkdir()
    try:
        (project / ".codeguardian").symlink_to(outside, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unavailable")
    audit.record(project, "accepted", {"rule": "r", "path": "a.py", "line": 1})
    assert not (outside / "audit.jsonl").exists()
    ok, _, problem = audit.verify(project)
    assert not ok and "symlink" in problem
    assert load_audit_entries(project) == []


def test_audit_refuses_symlinked_file(tmp_path):
    target = tmp_path / "victim.txt"
    target.write_text("important\n")
    folder = tmp_path / ".codeguardian"
    folder.mkdir()
    try:
        (folder / "audit.jsonl").symlink_to(target)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unavailable")
    audit.record(tmp_path, "accepted", {"rule": "r", "path": "a.py", "line": 1})
    assert target.read_text() == "important\n"


def test_audit_oversized_log_is_not_read(tmp_path, monkeypatch):
    folder = tmp_path / ".codeguardian"
    folder.mkdir()
    (folder / "audit.jsonl").write_text("{}\n" * 10)
    monkeypatch.setattr(audit, "MAX_AUDIT_BYTES", 4)
    ok, _, problem = audit.verify(tmp_path)
    assert not ok and "larger" in problem


# -- HTML report --------------------------------------------------------------

def test_report_verification_count_cannot_inject_html():
    payload = "<script>alert(1)</script>"
    page = render_html_report(
        [], audit_verification={"ok": True, "entries": payload, "problem": ""})
    assert payload not in page
    assert "(0 recorded decisions)" in page


def test_report_strips_bidi_overrides():
    page = render_html_report([{
        "rule": "r", "severity": "high", "confidence": "high", "status": "open",
        "title": "safe\u202etxt.exe", "message": "m", "path": "a.py", "line": 1,
    }])
    assert "\u202e" not in page


# -- model/runtime download ---------------------------------------------------

class _Response:
    status = 200

    def __init__(self, payload, url="https://example.invalid/model.gguf"):
        self._payload, self._url = payload, url

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def geturl(self):
        return self._url

    def read(self, _size):
        chunk, self._payload = self._payload, b""
        return chunk


def test_download_aborts_when_server_sends_too_much(monkeypatch, tmp_path):
    monkeypatch.setattr(
        models.urllib.request, "urlopen",
        lambda req, timeout=0: _Response(b"x" * 10_000))
    target = tmp_path / "model.gguf"
    with pytest.raises(GuardianError, match="more than the expected"):
        models.download_file("https://example.invalid/model.gguf", 100,
                             hashlib.sha256(b"x" * 100).hexdigest(), target)
    assert not target.exists()
    assert not target.with_suffix(".part").exists()


def test_download_refuses_https_downgrade(monkeypatch, tmp_path):
    monkeypatch.setattr(
        models.urllib.request, "urlopen",
        lambda req, timeout=0: _Response(b"x" * 100, url="http://example.invalid/m"))
    with pytest.raises(GuardianError, match="redirected away from https"):
        models.download_file("https://example.invalid/model.gguf", 100,
                             hashlib.sha256(b"x" * 100).hexdigest(),
                             tmp_path / "model.gguf")


# -- self-update ---------------------------------------------------------------

def test_update_urls_reject_explicit_nonstandard_port():
    assert not update._url_allowed("https://github.com:8443/owner/repo/releases")
    assert update._url_allowed("https://github.com/owner/repo/releases")
    assert update._url_allowed("https://github.com:443/owner/repo/releases")


def test_update_error_is_a_guardian_error():
    # So the CLI prints one clean line instead of a traceback.
    assert issubclass(update.UpdateError, GuardianError)


def test_signature_check_scrubs_gh_redirection(monkeypatch, tmp_path):
    seen = {}

    def fake_run(args, **kwargs):
        seen["env"] = kwargs["env"]
        return subprocess.CompletedProcess(args, 0, stdout="", stderr="")

    monkeypatch.setenv("GH_HOST", "evil.example")
    monkeypatch.setenv("GH_TOKEN", "secret")
    monkeypatch.setattr(update.shutil, "which", lambda name: "/usr/bin/gh")
    monkeypatch.setattr(update.subprocess, "run", fake_run)
    assert update.verify_signature(tmp_path / "x.zip") == "verified"
    assert "GH_HOST" not in seen["env"] and "GH_TOKEN" not in seen["env"]
    assert os.environ["GH_HOST"] == "evil.example"  # only the child env is scrubbed


def test_sandbox_never_copies_credentials(tmp_path):
    from codeguardian.sandbox import _PRIVATE

    names = ["a.py", ".env", "id_rsa", "id_ed25519.pub", ".aws", ".ssh",
             "cert.p12", ".npmrc", "tests"]
    ignored = _PRIVATE(str(tmp_path), names)
    assert ignored == {".env", "id_rsa", "id_ed25519.pub", ".aws", ".ssh",
                       "cert.p12", ".npmrc"}
