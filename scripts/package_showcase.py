#!/usr/bin/env python3
"""Create the offline CodeGuardian Technical Showcase delivery ZIP.

Files are restricted to the recorded showcase, its provenance, reproducibility
scripts, original browser captures and the final carousel/video. No source
checkouts, API keys, font binaries or local Ollama model weights are included.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

ROOT = Path(__file__).resolve().parents[1]
ZIP_PATH = ROOT / "docs/showcase/media/CodeGuardian_Technical_Showcase_Kit.zip"
SOURCES = [
    "docs/showcase/README.md",
    "docs/showcase/manifest.json",
    "docs/LINKEDIN_LAUNCH.md",
    "docs/LOCAL_AI.md",
    "docs/showcase/media/generate_media.py",
    "docs/showcase/media/CodeGuardian_LinkedIn_Carousel.pdf",
    "docs/showcase/media/CodeGuardian_Technical_Showcase_36s.mp4",
    "docs/showcase/quality/report.json",
    "docs/showcase/quality/README.md",
    "docs/showcase/evidence/demo-summary.json",
    "docs/showcase/evidence/demo-results.json",
    "docs/showcase/evidence/demo-report.html",
    "docs/showcase/evidence/README.md",
    "docs/showcase/evidence/ollama-inference.json",
    "docs/showcase/evidence/ollama-proposal.json",
    "docs/showcase/architecture/architecture.mmd",
    "docs/showcase/architecture/README.md",
    "docs/showcase/screenshots/capture-manifest.json",
    "docs/showcase/screenshots/README.md",
    "showcase/index.html",
    "showcase/README.md",
    "showcase/verify_site.py",
    "showcase/capture_screenshots.mjs",
    "scripts/run_showcase.ps1",
    "scripts/showcase_verify.py",
    "scripts/showcase_demo.py",
    "scripts/showcase_infer.py",
    "scripts/showcase_model_proposal.py",
    "scripts/showcase_audit.py",
    "scripts/package_showcase.py",
]


def paths() -> list[Path]:
    fixed = [ROOT / path for path in SOURCES]
    captures = sorted((ROOT / "docs/showcase/screenshots").glob("*.png"))
    return sorted(set(path for path in (fixed + captures) if path.is_file()))


def pack(destination: Path = ZIP_PATH) -> dict:
    files = paths()
    destination.parent.mkdir(parents=True, exist_ok=True)
    if not files:
        raise RuntimeError("No showcase files found")

    # Stable zip item order, timestamps and permissions. File contents still
    # accurately represent their own measured generation run.
    with ZipFile(destination, "w", compression=ZIP_DEFLATED, compresslevel=7) as archive:
        for file_path in files:
            relative = file_path.relative_to(ROOT).as_posix()
            entry = ZipInfo(relative, date_time=(2026, 11, 16, 12, 0, 0))
            entry.compress_type = ZIP_DEFLATED
            entry.external_attr = 0o644 << 16
            archive.writestr(entry, file_path.read_bytes(), compress_type=ZIP_DEFLATED, compresslevel=7)

    # Read every payload back; no trust in an unverified created ZIP.
    with ZipFile(destination) as archive:
        corrupt = archive.testzip()
        if corrupt:
            raise RuntimeError(f"ZIP payload corruption detected: {corrupt}")
        names = archive.namelist()
        if not names or any(name.startswith("../") or "/../" in name for name in names):
            raise RuntimeError("Unexpected ZIP entry names")

    return {
        "path": str(destination.relative_to(ROOT)).replace("\\", "/"),
        "files": len(files),
        "size_bytes": destination.stat().st_size,
        "sha256": hashlib.sha256(destination.read_bytes()).hexdigest(),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=ZIP_PATH)
    args = parser.parse_args()
    record = pack(args.output)
    print(json.dumps(record, ensure_ascii=False))


if __name__ == "__main__":
    main()
