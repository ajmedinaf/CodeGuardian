"""Optional: run the project's tests on a proposal inside a locked-down container.

Project code never runs on the host. The container gets a throwaway copy, no
network, no credentials and no capabilities.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
import uuid
from pathlib import Path

from .errors import GuardianError
from .files import SKIP_DIRS

DEFAULT_IMAGE = "python:3.11-slim-bookworm"
DEFAULT_COMMAND = "python -m unittest discover -s tests"
# Never copy credentials into the sandbox, even though it has no network:
# the test output channel (pass/fail, counts) must not become an oracle.
_PRIVATE = shutil.ignore_patterns(
    *SKIP_DIRS, ".env*", "*.pem", "*.key", "*.p12", "*.pfx", ".ssh", ".aws",
    ".gnupg", "id_rsa*", "id_ed25519*", "id_ecdsa*", "credentials.json",
    ".npmrc", ".pypirc", ".netrc")


def _docker_env() -> dict:
    keep = {"PATH", "HOME", "USERPROFILE", "SYSTEMROOT", "TEMP", "TMP", "DOCKER_HOST",
            "DOCKER_CONTEXT"}
    return {k: v for k, v in os.environ.items() if k.upper() in keep}


class Sandbox:
    def __init__(self, image: str = DEFAULT_IMAGE, command: str = DEFAULT_COMMAND,
                 timeout: int = 300):
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:/@-]{0,200}", image):
            raise GuardianError("Invalid Docker image name")
        self.image, self.command, self.timeout = image, command, timeout

    def available(self) -> bool:
        """True when a local Docker engine already has the image."""
        host = os.environ.get("DOCKER_HOST", "")
        if not shutil.which("docker") or (host and not host.startswith(("unix://", "npipe://"))):
            return False
        try:
            return subprocess.run(["docker", "image", "inspect", self.image],
                                  capture_output=True, timeout=10,
                                  env=_docker_env()).returncode == 0
        except (OSError, subprocess.SubprocessError):
            return False

    def command_line(self, workspace: Path, name: str) -> list[str]:
        return [
            "docker", "run", "--rm", "--pull", "never", "--name", name,
            "--network", "none", "--read-only", "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges", "--pids-limit", "512",
            "--memory", "2g", "--cpus", "2", "--user", "10001:10001",
            "--tmpfs", "/tmp:rw,exec,nosuid,size=256m",
            "--mount", f"type=bind,src={workspace},dst=/workspace",
            "--workdir", "/workspace", "--env", "HOME=/tmp",
            "--env", "PYTHONDONTWRITEBYTECODE=1",
            "--entrypoint", "sh", self.image, "-c", self.command,
        ]

    def _run(self, workspace: Path) -> tuple[bool, int]:
        name = "codeguardian-" + uuid.uuid4().hex[:12]
        try:
            with tempfile.TemporaryFile() as output:
                done = subprocess.run(
                    self.command_line(workspace, name), stdout=output,
                    stderr=subprocess.STDOUT, timeout=self.timeout, env=_docker_env())
                output.seek(max(0, output.tell() - 64 * 1024))
                tail = output.read().decode("utf-8", "replace")
        except subprocess.TimeoutExpired:
            subprocess.run(["docker", "rm", "-f", name], capture_output=True,
                           env=_docker_env())
            return False, 0
        except OSError as exc:
            raise GuardianError("Could not start Docker") from exc
        ran = re.search(r"Ran (\d+) tests?", tail)
        return done.returncode == 0, int(ran[1]) if ran else -1

    def check(self, root: Path, path: str, patched: bytes) -> dict:
        with tempfile.TemporaryDirectory(prefix="codeguardian-") as folder:
            workspace = Path(folder) / "workspace"
            shutil.copytree(root, workspace, ignore=_PRIVATE, symlinks=True)
            for item in [workspace, *workspace.rglob("*")]:
                if not item.is_symlink():  # readable by the unprivileged user
                    item.chmod(item.stat().st_mode | (0o777 if item.is_dir() else 0o666))
            passed, before = self._run(workspace)
            if before == 0:
                return {"ok": None, "label": "No tests ran in the sandbox"}
            if not passed:
                return {"ok": None, "label": "Tests do not pass even without the change"}
            (workspace / path).write_bytes(patched)
            passed, after = self._run(workspace)
        if passed and after >= before:
            count = f"{after} tests" if after > 0 else "Tests"
            return {"ok": True, "label": f"{count} passed in the sandbox"}
        return {"ok": False, "label": "Tests fail with this change"}
