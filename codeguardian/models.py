"""Local model tiers: hardware detection, catalog and one-click download.

Everything here is local. The only network traffic is the one-time model
download from Hugging Face (verified by SHA-256); inference never leaves the
machine (embedded llama.cpp on loopback, see runtime.py; or a company
endpoint on the LAN for Enterprise).
"""

from __future__ import annotations

import ctypes
import hashlib
import os
import platform
import shutil
import subprocess
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from .errors import GuardianError

GB = 1024 ** 3


@dataclass(frozen=True)
class Tier:
    name: str            # lite | standard | pro | enterprise
    label: str
    model: str           # display name of the model
    ollama_name: str     # name registered in the local runtime
    url: str             # GGUF download (empty for enterprise)
    size: int            # download bytes (0 for enterprise)
    sha256: str          # verified against Hugging Face X-Linked-ETag
    min_ram_gb: float
    min_vram_gb: float   # 0 = runs on CPU/RAM alone

    @property
    def size_label(self) -> str:
        return f"{self.size / 1e9:.1f} GB" if self.size else "no download"


# Sizes and SHA-256 verified against huggingface.co on 2026-12-30.
TIERS: dict[str, Tier] = {
    "lite": Tier(
        "lite", "Lite", "Qwen2.5-Coder 3B Instruct (Q4_K_M)", "codeguardian-lite",
        "https://huggingface.co/Qwen/Qwen2.5-Coder-3B-Instruct-GGUF/resolve/main/"
        "qwen2.5-coder-3b-instruct-q4_k_m.gguf",
        2_104_932_800,
        "724fb256bec1ff062b2f65e4569e871ad2e95ab2a3989723d1769c54294730b7",
        min_ram_gb=8, min_vram_gb=0),
    "standard": Tier(
        "standard", "Standard", "Qwen2.5-Coder 7B Instruct (Q4_K_M)", "codeguardian-standard",
        "https://huggingface.co/Qwen/Qwen2.5-Coder-7B-Instruct-GGUF/resolve/main/"
        "qwen2.5-coder-7b-instruct-q4_k_m.gguf",
        4_683_073_536,
        "509287f78cb4d4cf6b3843734733b914b2c158e43e22a7f4bf5e963800894d3c",
        min_ram_gb=16, min_vram_gb=0),
    "pro": Tier(
        "pro", "Pro", "Qwen3-Coder 30B-A3B Instruct (Q4_K_M)", "codeguardian-pro",
        "https://huggingface.co/unsloth/Qwen3-Coder-30B-A3B-Instruct-GGUF/resolve/main/"
        "Qwen3-Coder-30B-A3B-Instruct-Q4_K_M.gguf",
        18_556_689_568,
        "fadc3e5f8d42bf7e894a785b05082e47daee4df26680389817e2093056f088ad",
        min_ram_gb=32, min_vram_gb=24),
    "enterprise": Tier(
        "enterprise", "Enterprise", "Company server (LAN endpoint)", "",
        "", 0, "", min_ram_gb=0, min_vram_gb=0),
}


@dataclass(frozen=True)
class Hardware:
    ram_gb: float
    vram_gb: float | None   # None = no GPU detected (or unified memory on macOS)
    system: str             # platform.system()

    @property
    def summary(self) -> str:
        gpu = f", {self.vram_gb:.0f} GB VRAM" if self.vram_gb else ""
        return f"{self.ram_gb:.0f} GB RAM{gpu} ({self.system})"


def _ram_gb(system: str) -> float:
    try:
        if system == "Windows":
            class Status(ctypes.Structure):
                _fields_ = [("length", ctypes.c_ulong), ("load", ctypes.c_ulong),
                            ("total_phys", ctypes.c_ulonglong),
                            ("avail_phys", ctypes.c_ulonglong),
                            ("total_page", ctypes.c_ulonglong),
                            ("avail_page", ctypes.c_ulonglong),
                            ("total_virt", ctypes.c_ulonglong),
                            ("avail_virt", ctypes.c_ulonglong),
                            ("avail_ext", ctypes.c_ulonglong)]
            status = Status(length=ctypes.sizeof(Status))
            if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status)):  # type: ignore[attr-defined]
                return float(status.total_phys / GB)
        elif system == "Darwin":
            out = subprocess.run(["sysctl", "-n", "hw.memsize"], capture_output=True,
                                 text=True, timeout=5)
            return int(out.stdout.strip()) / GB
        else:  # Linux and other POSIX
            return os.sysconf("SC_PHYS_PAGES") * os.sysconf("SC_PAGE_SIZE") / GB
    except (OSError, ValueError, AttributeError):
        pass
    return 0.0


def _vram_gb() -> float | None:
    """Largest NVIDIA GPU via nvidia-smi; None when undetectable (never fatal)."""
    exe = shutil.which("nvidia-smi")
    if not exe:
        return None
    try:
        out = subprocess.run(
            [exe, "--query-gpu=memory.total", "--format=csv,noheader,nounits"],
            capture_output=True, text=True, timeout=10)
        mib = [int(line) for line in out.stdout.splitlines() if line.strip().isdigit()]
        return max(mib) / 1024 if mib else None
    except (OSError, ValueError, subprocess.SubprocessError):
        return None


def detect_hardware() -> Hardware:
    system = platform.system()
    return Hardware(ram_gb=_ram_gb(system), vram_gb=_vram_gb(), system=system)


def recommend(hardware: Hardware) -> Tier:
    """Best tier this machine can run comfortably. Enterprise is never auto-picked."""
    ram, vram = hardware.ram_gb, hardware.vram_gb or 0
    # macOS unified memory: RAM doubles as VRAM for the GPU.
    unified = hardware.system == "Darwin"
    if vram >= TIERS["pro"].min_vram_gb or (unified and ram >= 32):
        return TIERS["pro"]
    if ram >= TIERS["standard"].min_ram_gb:
        return TIERS["standard"]
    return TIERS["lite"]


def fits(tier: Tier, hardware: Hardware) -> bool:
    if tier.name == "enterprise":
        return True
    if hardware.ram_gb and hardware.ram_gb < tier.min_ram_gb:
        return False
    if tier.min_vram_gb and hardware.system != "Darwin":
        return (hardware.vram_gb or 0) >= tier.min_vram_gb or hardware.ram_gb >= 48
    return True


def cache_dir() -> Path:
    """Per-user model cache, following each OS convention."""
    override = os.environ.get("CODEGUARDIAN_MODELS_DIR", "")
    if override:
        return Path(override)
    system = platform.system()
    if system == "Windows":
        base = Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData" / "Local"))
        return base / "CodeGuardian" / "models"
    if system == "Darwin":
        return Path.home() / "Library" / "Caches" / "CodeGuardian" / "models"
    base = Path(os.environ.get("XDG_CACHE_HOME", Path.home() / ".cache"))
    return base / "codeguardian" / "models"


def model_path(tier: Tier) -> Path:
    return cache_dir() / f"{tier.ollama_name}.gguf"


def downloaded(tier: Tier) -> bool:
    path = model_path(tier)
    return tier.size > 0 and path.is_file() and path.stat().st_size == tier.size


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(8 * 1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def download_file(url: str, size: int, sha256: str, target: Path,
                  progress: Callable[[int, int], None] | None = None,
                  what: str = "file") -> Path:
    """Download one file, resuming a partial, verifying size and SHA-256.

    progress(done_bytes, total_bytes) is called as bytes arrive.
    """
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.is_file() and target.stat().st_size == size and _sha256(target) == sha256:
        if progress:
            progress(size, size)
        return target
    partial = target.with_suffix(".part")
    if partial.is_symlink() or target.is_symlink():
        # A planted link in the cache must not redirect the download (which
        # truncates/appends) over some other file.
        link = partial if partial.is_symlink() else target
        raise GuardianError(
            f"Refusing to download through the symlink {link}. "
            "Remove the link and try again.")
    done = partial.stat().st_size if partial.is_file() else 0
    if done > size:  # corrupt leftover; start over
        partial.unlink()
        done = 0
    if done == size and size:
        # A complete leftover: resuming would ask for bytes=size- and get a
        # 416 forever. Verify it instead; keep only if it is intact.
        if _sha256(partial) == sha256:
            partial.replace(target)
            if progress:
                progress(size, size)
            return target
        partial.unlink()
        done = 0
    headers = {"Range": f"bytes={done}-"} if done else {}
    request = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            final_url = response.geturl() if hasattr(response, "geturl") else url
            if not final_url.startswith("https://"):
                # Redirects are followed by urllib; never accept a downgrade.
                raise GuardianError(
                    f"The {what} download was redirected away from https; refused.")
            if done and response.status != 206:  # server ignored the range
                done = 0
            mode = "ab" if done else "wb"
            with partial.open(mode) as handle:
                while chunk := response.read(1024 * 1024):
                    done += len(chunk)
                    if done > size:
                        # A hostile or broken server must not fill the disk:
                        # the expected size is pinned, so stop at once.
                        handle.close()
                        partial.unlink(missing_ok=True)
                        raise GuardianError(
                            f"The {what} download sent more than the expected "
                            f"{size} bytes and was deleted.")
                    handle.write(chunk)
                    if progress:
                        progress(done, size)
    except (OSError, urllib.error.URLError) as exc:
        raise GuardianError(
            f"Download interrupted at {done / GB:.2f} of {size / GB:.2f} GB. "
            "Check your connection and try again; it resumes where it stopped.") from exc
    if done != size or _sha256(partial) != sha256:
        partial.unlink(missing_ok=True)
        raise GuardianError(f"The downloaded {what} failed its integrity check and was "
                            "deleted. Try again.")
    partial.replace(target)
    return target


def download(tier: Tier,
             progress: Callable[[int, int], None] | None = None) -> Path:
    """Download the tier's GGUF (once), verified and resumable."""
    if not tier.url:
        raise GuardianError("The Enterprise tier uses your company server; nothing to download.")
    return download_file(tier.url, tier.size, tier.sha256, model_path(tier),
                         progress, what="model")
