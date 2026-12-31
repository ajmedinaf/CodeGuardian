"""Embedded llama.cpp runtime: no Ollama, nothing to install by hand.

CodeGuardian downloads the official llama-server binary for this machine
(pinned build, SHA-256 verified, resumable), caches it next to the models,
and runs it on loopback with a per-launch API key. The only network traffic
is that one-time download; inference never leaves the machine.
"""

from __future__ import annotations

import atexit
import json
import os
import platform
import secrets
import shutil
import socket
import subprocess
import tarfile
import tempfile
import threading
import time
import urllib.error
import urllib.request
import zipfile
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import models
from .errors import GuardianError

# Pinned llama.cpp build. Asset names, sizes and SHA-256 verified against
# github.com/ggml-org/llama.cpp releases on 2026-12-30.
BUILD = "b13842"
_RELEASE = f"https://github.com/ggml-org/llama.cpp/releases/download/{BUILD}/"


@dataclass(frozen=True)
class Asset:
    filename: str
    size: int
    sha256: str
    gpu: bool = False  # Vulkan build (Windows/Linux x64 with a real GPU)

    @property
    def url(self) -> str:
        return _RELEASE + self.filename

    @property
    def size_label(self) -> str:
        return f"{self.size / 1e6:.0f} MB"


# (system, machine) -> CPU asset; GPU variants only where llama.cpp ships them.
_ASSETS: dict[tuple[str, str], Asset] = {
    ("Linux", "x86_64"): Asset(
        f"llama-{BUILD}-bin-ubuntu-x64.tar.gz", 24_914_138,
        "77d2cc20229571c4cbd219449eff19c3e3cd19bb414bff5e78327c066fbe22f4"),
    ("Linux", "aarch64"): Asset(
        f"llama-{BUILD}-bin-ubuntu-arm64.tar.gz", 20_345_409,
        "bd69e066b5a1874d9d20869d04344501ab39efbc9bf99ee0ed41c426149405ae"),
    ("Darwin", "arm64"): Asset(  # Metal is built in; Intel Macs have no build
        f"llama-{BUILD}-bin-macos-arm64.tar.gz", 17_992_012,
        "521315441466304bd7af15533003b6f95eb5e0ef6e204c7c5f1b9327a756b3bd"),
    ("Windows", "AMD64"): Asset(
        f"llama-{BUILD}-bin-win-cpu-x64.zip", 27_846_331,
        "a6c9d4ab72451987e386e99ea1c44e8770eff8ae1593cbfd57e2b52ec0691a01"),
    ("Windows", "ARM64"): Asset(
        f"llama-{BUILD}-bin-win-cpu-arm64.zip", 15_666_353,
        "58402f7eb2f2d41374ec484c44fc3639dd8ff459cd7545ee18432ba3fd997660"),
}
_GPU_ASSETS: dict[tuple[str, str], Asset] = {
    ("Linux", "x86_64"): Asset(
        f"llama-{BUILD}-bin-ubuntu-vulkan-x64.tar.gz", 33_124_405,
        "0a772665022f125b53fbbdbeec3c20e70b6cc033e94c3af75eddfba43e530495", gpu=True),
    ("Windows", "AMD64"): Asset(
        f"llama-{BUILD}-bin-win-vulkan-x64.zip", 31_263_475,
        "b1c734dc22d56592f142b4632a7d6d7e8ad6f9c597006472ff2661998d2c9d17", gpu=True),
}
_MACHINES = {"x86_64": "x86_64", "amd64": "AMD64", "arm64": "arm64",
             "aarch64": "aarch64"}


def _key(system: str, machine: str) -> tuple[str, str]:
    machine = _MACHINES.get(machine.lower(), machine)
    if system == "Windows" and machine == "arm64":
        machine = "ARM64"
    if system == "Darwin" and machine == "aarch64":
        machine = "arm64"
    if system == "Linux" and machine == "arm64":
        machine = "aarch64"
    return system, machine


def select_asset(system: str | None = None, machine: str | None = None,
                 gpu: bool = False) -> Asset:
    """Official llama.cpp asset for this platform; clear error if unsupported."""
    system = system or platform.system()
    machine = machine or platform.machine()
    key = _key(system, machine)
    if gpu and key in _GPU_ASSETS:
        return _GPU_ASSETS[key]
    asset = _ASSETS.get(key)
    if asset is None:
        raise GuardianError(
            f"No prebuilt local AI runtime for {system} {machine}. "
            "Rule-based fixes still work; for AI proposals use the Enterprise "
            "tier (--ai-endpoint) or --ai anthropic/openai.")
    return asset


def runtime_dir(asset: Asset) -> Path:
    """Cache folder for one runtime build, next to the model cache."""
    suffix = "-vulkan" if asset.gpu else ""
    return models.cache_dir().parent / "runtime" / f"llama-{BUILD}{suffix}"


def _exe_name() -> str:
    return "llama-server.exe" if platform.system() == "Windows" else "llama-server"


def installed(asset: Asset) -> Path | None:
    exe = runtime_dir(asset) / _exe_name()
    marker = runtime_dir(asset) / ".ready"
    if exe.is_file() and marker.is_file() \
            and marker.read_text(encoding="utf-8").strip() == asset.sha256:
        return exe
    return None


def _safe_target(base: Path, name: str) -> Path:
    target = (base / name).resolve()
    if not str(target).startswith(str(base.resolve()) + os.sep):
        raise GuardianError("The runtime archive contains an unsafe path; not installed.")
    return target


_MAX_EXTRACT_BYTES = 512 * 1024 * 1024  # the pinned archives are ~35 MB


def _write_capped(target: Path, source: Any, budget: list[int]) -> None:
    with target.open("wb") as out:
        while chunk := source.read(1024 * 1024):
            budget[0] -= len(chunk)
            if budget[0] < 0:
                raise GuardianError(
                    "The runtime archive expands beyond the size limit; not installed.")
            out.write(chunk)


def _extract(archive: Path, dest: Path) -> None:
    """Extract a llama.cpp release archive, flattening its top folder."""
    dest.mkdir(parents=True, exist_ok=True)
    budget = [_MAX_EXTRACT_BYTES]
    if archive.suffix == ".zip":
        with zipfile.ZipFile(archive) as bundle:
            for info in bundle.infolist():
                if info.is_dir():
                    continue
                target = _safe_target(dest, Path(info.filename).name)
                with bundle.open(info) as source:
                    _write_capped(target, source, budget)
        return
    with tarfile.open(archive, "r:gz") as bundle:
        for member in bundle.getmembers():
            parts = Path(member.name).parts
            if len(parts) < 2:  # top folder itself
                continue
            name = "/".join(parts[1:])
            target = _safe_target(dest, name)
            target.parent.mkdir(parents=True, exist_ok=True)
            if member.issym() or member.islnk():
                link = Path(member.linkname).name  # links stay inside the folder
                if link in ("", ".", ".."):
                    raise GuardianError(
                        "The runtime archive contains an unsafe link; not installed.")
                target.unlink(missing_ok=True)
                target.symlink_to(link)
            elif member.isfile():
                tar_source = bundle.extractfile(member)
                if tar_source is not None:
                    _write_capped(target, tar_source, budget)


def ensure_runtime(progress: Callable[[int, int], None] | None = None,
                   gpu: bool = False) -> Path:
    """Download (once) and unpack llama-server; returns the executable path."""
    asset = select_asset(gpu=gpu)
    exe = installed(asset)
    if exe:
        if progress:
            progress(asset.size, asset.size)
        return exe
    folder = runtime_dir(asset)
    folder.parent.mkdir(parents=True, exist_ok=True)
    archive = folder.parent / asset.filename
    models.download_file(asset.url, asset.size, asset.sha256, archive,
                         progress, what="local AI runtime")
    staging = Path(tempfile.mkdtemp(prefix=".runtime-", dir=folder.parent))
    try:
        _extract(archive, staging)
        if not (staging / _exe_name()).is_file():
            raise GuardianError("The downloaded runtime has no llama-server; not installed.")
        (staging / ".ready").write_text(asset.sha256, encoding="utf-8")
        shutil.rmtree(folder, ignore_errors=True)
        staging.replace(folder)
    finally:
        shutil.rmtree(staging, ignore_errors=True)
    exe = folder / _exe_name()
    if platform.system() != "Windows":
        exe.chmod(0o755)
    return exe


def download_size(gpu: bool = False) -> int:
    """Bytes still to fetch for the runtime (0 when already installed)."""
    try:
        asset = select_asset(gpu=gpu)
    except GuardianError:
        return 0
    return 0 if installed(asset) else asset.size


class LlamaServer:
    """One llama-server process on loopback, started on demand.

    Bound to 127.0.0.1 on an ephemeral port, protected by a random API key,
    stopped cleanly on close() and at interpreter exit. No orphans.
    """

    def __init__(self, exe: Path, model_path: Path, gpu: bool = False,
                 ctx: int = 16384, startup_timeout: float = 300):
        self.exe, self.model_path = exe, model_path
        self.gpu, self.ctx = gpu, ctx
        self.startup_timeout = startup_timeout
        self._process: subprocess.Popen[bytes] | None = None
        self._log: Any = None
        self._lock = threading.Lock()  # start/stop from several request threads
        self._atexit_registered = False
        self.port = 0
        self.key = secrets.token_urlsafe(32)

    @property
    def running(self) -> bool:
        return self._process is not None and self._process.poll() is None

    def _free_port(self) -> int:
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            return int(probe.getsockname()[1])

    def start(self) -> None:
        with self._lock:
            self._start_locked()

    def _start_locked(self) -> None:
        if self.running:
            return
        self._cleanup_dead()
        self.port = self._free_port()
        command = [str(self.exe), "-m", str(self.model_path),
                   "--host", "127.0.0.1", "--port", str(self.port),
                   "--api-key", self.key, "-c", str(self.ctx),
                   "--alias", "codeguardian"]
        if self.gpu or platform.system() == "Darwin":
            command += ["-ngl", "999"]  # offload everything the GPU can take
        self._log = tempfile.TemporaryFile()
        try:
            self._process = subprocess.Popen(
                command, stdout=self._log, stderr=self._log,
                stdin=subprocess.DEVNULL)
        except OSError as exc:
            raise GuardianError(
                f"Could not start the local AI runtime ({exc.strerror or exc}).") from exc
        if not self._atexit_registered:
            atexit.register(self.stop)
            self._atexit_registered = True
        deadline = time.monotonic() + self.startup_timeout
        while time.monotonic() < deadline:
            if self._process.poll() is not None:
                detail = self._log_tail()
                self._cleanup_dead()
                raise GuardianError("The local AI runtime stopped while loading "
                                    f"the model. {detail}")
            if self._healthy():
                return
            time.sleep(0.25)
        self._stop_locked()
        raise GuardianError("The local AI took too long to load the model. "
                            "Try a smaller tier with --model-tier.")

    def _log_tail(self) -> str:
        if self._log is None:
            return ""
        try:
            self._log.seek(0, os.SEEK_END)
            size = self._log.tell()
            self._log.seek(max(0, size - 2000))
            lines = self._log.read().decode("utf-8", "replace").strip().splitlines()
            return lines[-1][:300] if lines else ""
        except (OSError, ValueError, AttributeError):
            return ""

    def _healthy(self) -> bool:
        try:
            request = urllib.request.Request(
                f"http://127.0.0.1:{self.port}/health",
                headers={"Authorization": "Bearer " + self.key})
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            with opener.open(request, timeout=2) as response:
                return bool(response.status == 200)
        except (OSError, urllib.error.URLError):
            return False

    def chat(self, system: str, prompt: str, schema: dict[str, Any],
             timeout: float = 600) -> str:
        """One structured chat completion; returns the model's JSON text."""
        self.start()
        body = {
            "model": "codeguardian", "temperature": 0,
            "messages": [{"role": "system", "content": system},
                         {"role": "user", "content": prompt}],
            "response_format": {"type": "json_schema", "json_schema": {
                "name": "patch", "strict": True, "schema": schema}},
        }
        request = urllib.request.Request(
            f"http://127.0.0.1:{self.port}/v1/chat/completions",
            data=json.dumps(body).encode(),
            headers={"Content-Type": "application/json",
                     "Authorization": "Bearer " + self.key})
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with opener.open(request, timeout=timeout) as response:
                answer = json.loads(response.read(4 * 1024 * 1024))
        except urllib.error.HTTPError as exc:
            raise GuardianError(
                f"The local AI answered HTTP {exc.code}. {self._log_tail()}") from exc
        except (OSError, ValueError) as exc:
            raise GuardianError("The local AI did not answer. "
                                "It may have run out of memory; try a smaller tier."
                                ) from exc
        try:
            choice = answer["choices"][0]
            content = choice["message"]["content"]
        except (KeyError, IndexError, TypeError) as exc:
            raise GuardianError("The local AI returned an unreadable answer") from exc
        if not isinstance(content, str):
            raise GuardianError("The local AI returned an unreadable answer")
        if choice.get("finish_reason") not in {None, "stop"}:
            raise GuardianError("The local model's answer was cut off")
        return content

    def _cleanup_dead(self) -> None:
        """Forget a process that already exited, closing its log."""
        if self._process is not None and self._process.poll() is not None:
            self._process = None
            if self._log is not None:
                self._log.close()
                self._log = None

    def stop(self) -> None:
        with self._lock:
            self._stop_locked()

    def _stop_locked(self) -> None:
        process, self._process = self._process, None
        if process is not None and process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    pass  # unkillable (D state); do not hang shutdown on it
        if self._log is not None:
            self._log.close()
            self._log = None
