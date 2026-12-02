"""Actionable local Docker preflight without remote source transfer or pulls."""

import subprocess

import pytest

from codeguardian import verify
from codeguardian.service import GuardianError


def test_missing_docker_cli_is_explicit(monkeypatch):
    monkeypatch.delenv("DOCKER_HOST", raising=False)
    monkeypatch.setattr(verify.shutil, "which", lambda _: None)
    with pytest.raises(GuardianError, match="Docker CLI missing"):
        verify._resolve_image("python:3.11-slim-bookworm")


@pytest.mark.parametrize("daemon_running", [False, True])
def test_daemon_and_missing_image_report_actionable_failure(monkeypatch, daemon_running):
    monkeypatch.delenv("DOCKER_HOST", raising=False)
    monkeypatch.setattr(verify.shutil, "which", lambda _: "docker")

    def fake_run(argv, **kwargs):
        assert kwargs["env"].get("SONAR_TOKEN") is None
        if argv[1:3] == ["context", "show"]:
            return subprocess.CompletedProcess(argv, 0, "desktop-linux\n", "")
        if argv[1:3] == ["context", "inspect"]:
            return subprocess.CompletedProcess(argv, 0, "npipe:////./pipe/docker_engine\n", "")
        if argv[1] == "info":
            return subprocess.CompletedProcess(argv, 0 if daemon_running else 1,
                                               "29.7.2\n" if daemon_running else "", "")
        assert argv[1:3] == ["image", "inspect"]
        return subprocess.CompletedProcess(argv, 1, "", "not found")

    monkeypatch.setattr(verify.subprocess, "run", fake_run)
    monkeypatch.setenv("SONAR_TOKEN", "must-not-reach-docker")
    with pytest.raises(GuardianError, match="docker pull" if daemon_running else "Docker daemon"):
        verify._resolve_image("python:3.11-slim-bookworm")
