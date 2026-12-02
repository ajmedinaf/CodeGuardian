"""Conservative, account-free Ollama onboarding for local coding models."""

from __future__ import annotations

import ctypes
import json
import os
import platform
import shutil
import subprocess
import time
from pathlib import Path

import httpx

from .service import GuardianError


# Public model variants with permissive licenses; the 3B Qwen2.5-Coder variant
# intentionally is not selected because its license differs from these tags.
# Name, approximate download GiB, minimum system RAM GiB for CPU inference.
# Total installed RAM is used for selection; actual availability can fluctuate.
MODELS = (("qwen2.5-coder:1.5b", 1.1, 6),
          ("qwen2.5-coder:7b", 4.7, 12),
          ("qwen2.5-coder:14b", 9.1, 24))
OLLAMA = "http://127.0.0.1:11434"


def memory_gb() -> float:
    """Report installed system RAM; unknown hardware defaults conservatively."""
    try:
        if os.name == "nt":
            class Status(ctypes.Structure):
                _fields_ = [("length", ctypes.c_ulong), ("load", ctypes.c_ulong),
                            ("physical", ctypes.c_ulonglong), ("free_physical", ctypes.c_ulonglong),
                            ("page_file", ctypes.c_ulonglong), ("free_page_file", ctypes.c_ulonglong),
                            ("virtual", ctypes.c_ulonglong), ("free_virtual", ctypes.c_ulonglong),
                            ("free_extended_virtual", ctypes.c_ulonglong)]

            status = Status()
            status.length = ctypes.sizeof(status)
            if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status)):
                return status.physical / 1024 ** 3
        if platform.system() == "Darwin":
            result = subprocess.run(["sysctl", "-n", "hw.memsize"], capture_output=True,
                                    text=True, timeout=3, check=True)
            return int(result.stdout.strip()) / 1024 ** 3
        pages = os.sysconf("SC_PHYS_PAGES")
        size = os.sysconf("SC_PAGE_SIZE")
        return pages * size / 1024 ** 3
    except (AttributeError, OSError, ValueError, subprocess.SubprocessError):
        return 0.0
    return 0.0


def gpu_gb() -> float:
    """Read dedicated VRAM from reliable NVIDIA/AMD tooling when available."""
    if shutil.which("nvidia-smi"):
        try:
            proc = subprocess.run(
                ["nvidia-smi", "--query-gpu=memory.total", "--format=csv,noheader,nounits"],
                capture_output=True, text=True, timeout=3, check=True,
            )
            sizes = [int(line.strip()) for line in proc.stdout.splitlines() if line.strip()]
            if sizes and max(sizes) > 0:
                return max(sizes) / 1024
        except (OSError, ValueError, subprocess.SubprocessError):
            pass
    if shutil.which("rocm-smi"):
        try:
            proc = subprocess.run(
                ["rocm-smi", "--showmeminfo", "vram", "--json"],
                capture_output=True, text=True, timeout=3, check=True,
            )
            cards = json.loads(proc.stdout)
            values = [int(card["VRAM Total Memory (B)"]) for card in cards.values()
                      if isinstance(card, dict) and "VRAM Total Memory (B)" in card]
            if values and 0 < max(values) <= 256 * 1024 ** 3:
                return max(values) / 1024 ** 3
        except (OSError, ValueError, TypeError, KeyError, AttributeError,
                subprocess.SubprocessError):
            pass
    # Unreliable WMI AdapterRAM (32-bit truncated) is intentionally not used.
    return 0.0


def installed_models() -> set[str] | None:
    """Return None when the loopback Ollama service is unavailable."""
    try:
        with httpx.Client(timeout=3, trust_env=False, follow_redirects=False) as client:
            response = client.get(OLLAMA + "/api/tags")
            response.raise_for_status()
            rows = response.json().get("models", [])
            if not isinstance(rows, list):
                return None
            return {row["name"] for row in rows if isinstance(row, dict)
                    and isinstance(row.get("name"), str)}
    except (httpx.HTTPError, ValueError, AttributeError, OSError):
        return None


def suggest_model() -> dict:
    """Prefer a compatible model already cached, else recommend a bounded download."""
    ram, vram = memory_gb(), gpu_gb()
    # 32 GiB supports a 14B quantized coder, including room for the OS/context.
    # Dedicated VRAM can promote a tier even when system RAM is limited.
    tiers = [i for i, (_, _, minimum) in enumerate(MODELS)
             if ram >= minimum or vram >= (0, 8, 16)[i]]
    best = max(tiers, default=0)
    selected = MODELS[best]
    installed = installed_models()
    if installed is not None:
        # Reuse a useful cached model, but never downgrade a 32 GiB host
        # all the way to 1.5B just because that is the only cached tag.
        compatible = [entry for i, entry in enumerate(MODELS)
                      if max(0, best - 1) <= i <= best and
                      (entry[0] in installed or entry[0] + ":latest" in installed)]
        if compatible:
            selected = compatible[-1]
    name, size, _ = selected
    present = installed is not None and (name in installed or name + ":latest" in installed)
    return {
        "model": name,
        "installed": present,
        "ollama_available": installed is not None,
        "download_gb": size,
        "ram_gb": round(ram, 1),
        "gpu_gb": round(vram, 1),
        "reason": "Reusing an installed model" if present else
                  "Hardware detection unavailable; check RAM before downloading" if not ram and not vram else
                  "Local model matched to installed RAM and dedicated VRAM",
    }


def ensure_model(name: str, *, allow_download: bool = False) -> None:
    """Never download gigabytes unless a user authorized that action."""
    installed = installed_models()
    if installed is None:
        raise GuardianError(
            "Ollama is unavailable. Install it from https://ollama.com/download, "
            "start Ollama (or run 'ollama serve'), and retry."
        )
    if name in installed or name + ":latest" in installed:
        return
    if name not in {entry[0] for entry in MODELS}:
        raise GuardianError("Automatic downloads are limited to the reviewed coding model catalog")
    size = next(entry[1] for entry in MODELS if entry[0] == name)
    if not allow_download:
        raise GuardianError(
            f"Model {name} is missing (~{size:g} GiB). "
            "Authorize the download or run 'ollama pull " + name + "' yourself."
        )
    minimum = next(entry[2] for entry in MODELS if entry[0] == name)
    if memory_gb() < minimum and gpu_gb() < (0, 8, 16)[next(
            i for i, entry in enumerate(MODELS) if entry[0] == name)]:
        raise GuardianError(
            f"Model {name} requires approximately {minimum} GiB RAM "
            "or enough dedicated GPU memory; select a smaller model."
        )
    model_dir = Path(os.environ.get("OLLAMA_MODELS") or Path.home() / ".ollama" / "models")
    while not model_dir.exists() and model_dir != model_dir.parent:
        model_dir = model_dir.parent
    try:
        free = shutil.disk_usage(model_dir).free
    except OSError as exc:
        raise GuardianError("Could not check free disk space for Ollama models") from exc
    required = int(size * 1.5 * 1024 ** 3)
    if free < required:
        raise GuardianError(
            f"Not enough disk space for {name}: need about {required / 1024 ** 3:.1f} GiB free."
        )
    try:
        with httpx.Client(timeout=httpx.Timeout(connect=5, read=300, write=15, pool=5),
                          trust_env=False, follow_redirects=False) as client:
            with client.stream("POST", OLLAMA + "/api/pull", json={"model": name, "stream": True}) as response:
                response.raise_for_status()
                started = time.monotonic()
                for line in response.iter_lines():
                    if time.monotonic() - started > 45 * 60:
                        raise GuardianError("Model download exceeded the maximum allowed duration")
                    if line:
                        try:
                            event = json.loads(line)
                        except ValueError:
                            continue
                        if isinstance(event, dict) and event.get("error"):
                            raise GuardianError("Ollama could not download the selected model")
    except (httpx.HTTPError, OSError) as exc:
        raise GuardianError("Ollama model download failed") from exc
    if name not in (installed_models() or set()):
        raise GuardianError("Ollama did not confirm that the downloaded model is installed")
