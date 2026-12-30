"""Repository URL validation, shallow cloning and temporary-clone lifecycle.

All clones use a local file:// repository: no network involved.
"""

import os
import shutil
import stat
import subprocess
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest

from codeguardian import clone
from codeguardian.clone import (
    clone_repo,
    folder_picker_available,
    looks_like_repo_url,
    parse_repo_url,
    pick_folder,
    try_parse_repo_url,
)
from codeguardian.errors import GuardianError

needs_git = pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")


# --------------------------------------------------------------------------
# URL validation
# --------------------------------------------------------------------------

@pytest.mark.parametrize("url,clone_url,branch", [
    ("https://github.com/owner/repo", "https://github.com/owner/repo.git", None),
    ("https://github.com/owner/repo.git", "https://github.com/owner/repo.git", None),
    ("https://github.com/owner/repo/", "https://github.com/owner/repo.git", None),
    ("https://www.github.com/Owner/Repo", "https://github.com/Owner/Repo.git", None),
    ("github.com/owner/repo", "https://github.com/owner/repo.git", None),
    ("https://github.com/owner/.github", "https://github.com/owner/.github.git", None),
    ("https://github.com/owner/repo/tree/main",
     "https://github.com/owner/repo.git", "main"),
    ("https://github.com/owner/repo/tree/feature/foo",
     "https://github.com/owner/repo.git", "feature/foo"),
    ("https://gitlab.com/group/sub/repo", "https://gitlab.com/group/sub/repo.git", None),
    ("https://gitlab.com/group/repo/-/tree/dev",
     "https://gitlab.com/group/repo.git", "dev"),
    ("https://bitbucket.org/workspace/repo",
     "https://bitbucket.org/workspace/repo.git", None),
    ("https://codeberg.org/owner/repo", "https://codeberg.org/owner/repo.git", None),
    ("https://git.example.com/owner/repo", "https://git.example.com/owner/repo.git", None),
    ("https://git.example.com:8443/group/sub/repo",
     "https://git.example.com:8443/group/sub/repo.git", None),
    ("https://git.example.com/repo.git", "https://git.example.com/repo.git", None),
    ("https://gitea.example.com/owner/repo/src/branch/dev",
     "https://gitea.example.com/owner/repo.git", "dev"),
])
def test_parse_good_urls(url, clone_url, branch):
    spec = parse_repo_url(url)
    assert spec.clone_url == clone_url
    assert spec.branch == branch


@pytest.mark.parametrize("url", [
    "http://github.com/owner/repo",               # plain http
    "git://github.com/owner/repo.git",            # git transport
    "ssh://git@github.com/owner/repo.git",        # ssh transport
    "git@github.com:owner/repo.git",              # scp-like ssh
    "file:///etc/passwd",                         # local files
    "ext::sh -c evil",                            # git ext transport (RCE)
    "--upload-pack=touch /tmp/pwned",             # option injection
    "-c protocol.ext.allow=always",               # option injection
    "https://user:secret@github.com/owner/repo",  # embedded credentials
    "https://token@github.com/owner/repo",        # embedded token
    "https://github.com/owner/repo?tab=readme",   # query string
    "https://github.com/owner/repo#readme",       # fragment
    "https://github.com/owner",                   # missing repo
    "https://github.com/owner/repo/issues/1",     # not the repo root
    "https://github.com/owner/repo/tree/",        # empty branch
    "https://github.com/owner/repo/tree/-evil",   # branch as option
    "https://github.com/owner/repo/tree/a..b",    # invalid ref
    "https://github.com/owner/repo/tree/a.lock",  # invalid ref
    "https://github.com/owner/repo/tree/@{u}",    # reflog syntax
    "https://github.com/bad_owner/repo",          # invalid GitHub owner
    "https://github.com/owner/repo name",         # whitespace
    "https://github.com/owner/../repo",           # traversal segment
    "https://github.com/owner/%2e%2e",            # encoded traversal
    "https://git_hub.com/owner/repo",             # invalid host
    "https://github.com:99999/owner/repo",        # invalid port
    "https:///owner/repo",                        # missing host
    "https://github.com\\owner\\repo",            # backslashes
    "",
])
def test_parse_bad_urls(url):
    with pytest.raises(GuardianError):
        parse_repo_url(url)


def test_try_parse_distinguishes_paths_from_urls():
    assert try_parse_repo_url(".") is None
    assert try_parse_repo_url("some/folder") is None
    assert try_parse_repo_url("/absolute/path") is None
    assert try_parse_repo_url("repo.git") is None  # a local folder name
    assert looks_like_repo_url("https://github.com/owner/repo")
    assert looks_like_repo_url("github.com/owner/repo")
    assert not looks_like_repo_url("owner/repo")
    # URL-shaped but unacceptable: error, not "folder not found".
    with pytest.raises(GuardianError):
        try_parse_repo_url("https://github.com/only-owner")
    with pytest.raises(GuardianError, match="https"):
        try_parse_repo_url("git@github.com:owner/repo.git")


# --------------------------------------------------------------------------
# Cloning (local git, no network)
# --------------------------------------------------------------------------

def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(repo), *args], check=True,
                   capture_output=True, text=True)


def _make_repo(path: Path, commits: int = 3) -> Path:
    path.mkdir(parents=True)
    subprocess.run(["git", "init", "-q", "-b", "main", str(path)],
                   check=True, capture_output=True)
    _git(path, "config", "user.email", "test@example.com")
    _git(path, "config", "user.name", "Test")
    for i in range(commits):
        (path / "app.py").write_text(f"# version {i}\n")
        _git(path, "add", ".")
        _git(path, "commit", "-qm", f"commit {i}")
    _git(path, "checkout", "-qb", "feature/x")
    (path / "feature.py").write_text("# feature\n")
    _git(path, "add", ".")
    _git(path, "commit", "-qm", "feature")
    _git(path, "checkout", "-q", "main")
    return path


def _local_spec(source: Path, branch: str | None = None):
    """A trusted RepoUrl pointing at a local repo, as parse would not."""
    spec = parse_repo_url("https://github.com/owner/repo")
    return replace(spec, clone_url=source.as_uri(), branch=branch)


@pytest.fixture
def source(tmp_path):
    return _make_repo(tmp_path / "source")


@needs_git
def test_clone_is_shallow_and_cleaned_up(source, tmp_path):
    warnings = []
    with clone_repo(_local_spec(source), parent_dir=tmp_path,
                    warn=warnings.append) as cloned:
        path = cloned.path
        assert (path / "app.py").exists()
        count = subprocess.run(
            ["git", "-C", str(path), "rev-list", "--count", "HEAD"],
            capture_output=True, text=True, check=True).stdout.strip()
        assert count == "1"  # shallow, despite 3 commits in the source
        assert not (path / "feature.py").exists()
    assert not path.exists()
    assert warnings == []


@needs_git
def test_clone_specific_branch(source, tmp_path):
    with clone_repo(_local_spec(source, branch="feature/x"),
                    parent_dir=tmp_path) as cloned:
        assert (cloned.path / "feature.py").exists()


@needs_git
def test_clone_does_not_fetch_submodules(tmp_path):
    sub = _make_repo(tmp_path / "sub", commits=1)
    main = _make_repo(tmp_path / "main", commits=1)
    subprocess.run(
        ["git", "-C", str(main), "-c", "protocol.file.allow=always",
         "submodule", "add", "-q", str(sub), "vendored"],
        check=True, capture_output=True, text=True)
    _git(main, "commit", "-qm", "add submodule")
    with clone_repo(_local_spec(main), parent_dir=tmp_path) as cloned:
        assert (cloned.path / ".gitmodules").exists()
        assert not (cloned.path / "vendored" / "app.py").exists()


@needs_git
def test_clone_runs_no_template_hooks_and_ignores_user_config(
        source, tmp_path, monkeypatch):
    marker = tmp_path / "hook-ran"
    hooks = tmp_path / "template" / "hooks"
    hooks.mkdir(parents=True)
    hook = hooks / "post-checkout"
    hook.write_text(f"#!/bin/sh\ntouch {marker}\n")
    hook.chmod(hook.stat().st_mode | stat.S_IXUSR)
    monkeypatch.setenv("GIT_TEMPLATE_DIR", str(tmp_path / "template"))
    # A user gitconfig rewriting the URL must not affect the clone either.
    home = tmp_path / "home"
    home.mkdir()
    (home / ".gitconfig").write_text(
        '[url "file:///nonexistent/"]\n\tinsteadOf = file://\n')
    monkeypatch.setenv("HOME", str(home))
    with clone_repo(_local_spec(source), parent_dir=tmp_path) as cloned:
        assert (cloned.path / "app.py").exists()
    assert not marker.exists()


@needs_git
def test_clone_failure_is_clear_and_leaves_nothing(tmp_path):
    clones = tmp_path / "clones"
    clones.mkdir()
    spec = replace(parse_repo_url("https://github.com/owner/repo"),
                   clone_url=(tmp_path / "missing").as_uri())
    with pytest.raises(GuardianError, match="Could not clone"):
        clone_repo(spec, parent_dir=clones)
    assert list(clones.iterdir()) == []


@needs_git
def test_clone_unknown_branch_says_so(source, tmp_path):
    with pytest.raises(GuardianError, match="does not exist"):
        clone_repo(_local_spec(source, branch="nope"), parent_dir=tmp_path)


def test_clone_without_git_is_clear():
    with pytest.raises(GuardianError, match="git executable not found"):
        clone_repo("https://github.com/owner/repo",
                   git_executable="codeguardian-no-such-git")


@needs_git
@pytest.mark.skipif(os.name != "posix", reason="fake git script needs a shell")
def test_clone_timeout_kills_git_and_cleans_up(tmp_path):
    fake_git = tmp_path / "git"
    fake_git.write_text("#!/bin/sh\nsleep 30\n")
    fake_git.chmod(fake_git.stat().st_mode | stat.S_IXUSR)
    clones = tmp_path / "clones"
    clones.mkdir()
    with pytest.raises(GuardianError, match="timed out"):
        clone_repo("https://github.com/owner/repo", timeout=0.3,
                   parent_dir=clones, git_executable=str(fake_git))
    assert list(clones.iterdir()) == []


# --------------------------------------------------------------------------
# Lifecycle: keep, dirty, audit log
# --------------------------------------------------------------------------

@needs_git
def test_keep_option_keeps_and_says_where(source, tmp_path):
    warnings = []
    with clone_repo(_local_spec(source), keep=True, parent_dir=tmp_path,
                    warn=warnings.append) as cloned:
        path = cloned.path
    assert path.exists()
    assert any(str(path) in w for w in warnings)
    assert cloned.cleanup(force=True).action == "deleted"
    assert not path.exists()


@needs_git
def test_applied_fixes_are_not_silently_deleted(source, tmp_path):
    warnings = []
    with clone_repo(_local_spec(source), parent_dir=tmp_path,
                    warn=warnings.append) as cloned:
        path = cloned.path
        (path / "app.py").write_text("# fixed\n")  # an accepted fix
    assert path.exists()
    assert any("app.py" in w and str(path) in w for w in warnings)
    assert cloned.cleanup().action == "kept-changes"
    assert cloned.cleanup(force=True).action == "deleted"


@needs_git
def test_new_files_and_commits_count_as_changes(source, tmp_path):
    with clone_repo(_local_spec(source), parent_dir=tmp_path,
                    warn=lambda _: None) as cloned:
        (cloned.path / "notes.txt").write_text("hi\n")
        assert cloned.has_local_changes()
    assert cloned.path.exists()
    cloned.cleanup(force=True)

    with clone_repo(_local_spec(source), parent_dir=tmp_path,
                    warn=lambda _: None) as cloned:
        _git(cloned.path, "config", "user.email", "test@example.com")
        _git(cloned.path, "config", "user.name", "Test")
        (cloned.path / "app.py").write_text("# committed fix\n")
        _git(cloned.path, "commit", "-qam", "fix")
        assert "(committed changes)" in cloned.changed_files()
    assert cloned.path.exists()
    cloned.cleanup(force=True)


@needs_git
def test_own_audit_log_does_not_block_cleanup(source, tmp_path):
    with clone_repo(_local_spec(source), parent_dir=tmp_path) as cloned:
        audit = cloned.path / ".codeguardian"
        audit.mkdir()
        (audit / "audit.jsonl").write_text("{}\n")
        assert not cloned.has_local_changes()
        path = cloned.path
    assert not path.exists()


# --------------------------------------------------------------------------
# Folder picker degradation
# --------------------------------------------------------------------------

def test_picker_unavailable_is_a_clear_message(monkeypatch):
    monkeypatch.setattr(clone, "_display_available", lambda: True)

    def no_tkinter():
        raise ImportError("No module named 'tkinter'")

    monkeypatch.setattr(clone, "_load_tkinter", no_tkinter)
    assert not folder_picker_available()
    with pytest.raises(GuardianError, match="No folder picker"):
        pick_folder()


def test_picker_without_display_is_a_clear_message(monkeypatch):
    monkeypatch.setattr(clone, "_display_available", lambda: False)
    assert not folder_picker_available()
    with pytest.raises(GuardianError, match="codeguardian https://"):
        pick_folder()


def test_picker_returns_choice_or_none_on_cancel(monkeypatch, tmp_path):
    monkeypatch.setattr(clone, "_display_available", lambda: True)
    chosen = {"value": str(tmp_path)}

    class FakeRoot:
        def withdraw(self):
            pass

        def destroy(self):
            pass

    fake_tk = SimpleNamespace(Tk=FakeRoot)
    fake_dialog = SimpleNamespace(
        askdirectory=lambda **kwargs: chosen["value"])
    monkeypatch.setattr(clone, "_load_tkinter", lambda: (fake_tk, fake_dialog))
    assert folder_picker_available()
    assert pick_folder() == tmp_path
    chosen["value"] = ""
    assert pick_folder() is None


