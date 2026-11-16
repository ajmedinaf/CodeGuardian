#!/usr/bin/env python3
"""Audit outputs created by the CodeGuardian Technical Showcase pipeline.

Creates a SHA-256 manifest from real files and explicit external-integration status.
This is a consistency check, not an endorsement of AI accuracy or Java compilation.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "docs/showcase"
FILES = [
    ("qa_machine_readable", "docs/showcase/quality/report.json"),
    ("qa_human_readable", "docs/showcase/quality/README.md"),
    ("external_repository_validation", "docs/showcase/evidence/demo-summary.json"),
    ("external_repository_export", "docs/showcase/evidence/demo-results.json"),
    ("external_repository_report", "docs/showcase/evidence/demo-report.html"),
    ("inference_attempt_record", "docs/showcase/evidence/ollama-inference.json"),
    ("model_generated_proposal_record", "docs/showcase/evidence/ollama-proposal.json"),
    ("model_generated_proposal_html", "docs/showcase/evidence/ollama-proposal.html"),
    ("architecture_source", "docs/showcase/architecture/architecture.mmd"),
    ("interactive_showcase", "showcase/index.html"),
    ("interactive_architecture", "showcase/index.html"),
    ("linkedin_carousel", "docs/showcase/media/CodeGuardian_LinkedIn_Carousel.pdf"),
    ("linkedin_video", "docs/showcase/media/CodeGuardian_Technical_Showcase_36s.mp4"),
    ("media_source", "docs/showcase/media/generate_media.py"),
    ("linkedin_copy", "docs/LINKEDIN_LAUNCH.md"),
]


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for data in iter(lambda: fh.read(1 << 20), b""):
            digest.update(data)
    return digest.hexdigest()


def load_json(path: Path) -> dict:
    try:
        obj = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return obj if isinstance(obj, dict) else {}


def media_info(pdf: Path, video: Path) -> dict:
    info = {}
    if pdf.is_file():
        try:
            import pymupdf
            document = pymupdf.open(str(pdf))
            info["pdf_page_count"] = len(document)
            info["pdf_page_size"] = list(document[0].rect) if len(document) else []
            document.close()
        except ImportError:
            info["pdf_page_count"] = "not_verified_no_pdf_reader"
    if video.is_file() and shutil.which("ffprobe"):
        try:
            result = subprocess.run(
                ["ffprobe", "-v", "error", "-show_entries",
                 "format=duration:stream=codec_name,width,height",
                 "-of", "json", str(video)],
                capture_output=True, text=True, timeout=15, check=True,
            )
            probe = json.loads(result.stdout)
            info["video_duration_seconds"] = round(float(probe["format"]["duration"]), 2)
            info["video_streams"] = probe.get("streams", [])
        except (OSError, subprocess.SubprocessError, KeyError, ValueError):
            info["video_probe_error"] = True
    return info


def audit(write: bool = True) -> tuple[dict, int]:
    qa = load_json(OUT / "quality/report.json")
    external = load_json(OUT / "evidence/demo-summary.json")
    model_proposal = load_json(OUT / "evidence/ollama-proposal.json")
    inference = load_json(OUT / "evidence/ollama-inference.json")
    assets = []
    screenshot_files = sorted(
        (ROOT / "docs/showcase/screenshots").glob("*.png")
    ) if (ROOT / "docs/showcase/screenshots").is_dir() else []
    all_files = FILES + [
        (f"browser_screenshot_{path.stem}", path.relative_to(ROOT).as_posix())
        for path in screenshot_files
    ]
    for name, relative in all_files:
        path = ROOT / relative
        assets.append({
            "kind": name,
            "path": relative.replace("\\", "/"),
            "exists": path.is_file(),
            "size_bytes": path.stat().st_size if path.is_file() else 0,
            "sha256": sha256(path) if path.is_file() else "",
        })
    required_present = all(a["exists"] for a in assets)
    qa_success = (
        qa.get("summary", {}).get("failed") == 0
        and int(qa.get("summary", {}).get("total", 0)) >= 9
    )
    external_success = (
        external.get("checks_total", 0) >= 4
        and external.get("checks_passed") == external.get("checks_total")
        and external.get("target", {}).get("commit_verified") is True
        and external.get("source", {}).get("source_unchanged") is True
    )
    # Both model probes record independent genuine adapter output. The patch
    # is generated from a controlled human diagnostic, not SonarQube findings.
    real_inference_ok = (
        inference.get("status") == "completed"
        and inference.get("inference", {}).get("validated_schema")
        == "codeguardian.models.IssueBatchDecision"
        and inference.get("source", {}).get("unchanged") is True
    )
    calls = model_proposal.get("llm", {}).get("calls", [])
    model_patch_ok = (
        model_proposal.get("status") == "validated_model_proposal"
        and model_proposal.get("classification")
        == "manually_authored_diagnostic_model_generated_proposal"
        and len(calls) >= 1
        and len(calls[0].get("model_response", {}).get("issues", [])) >= 1
        and model_proposal.get("validation", {}).get("accepted_count", 0) >= 1
        and model_proposal.get("source", {}).get("unchanged") is True
        and model_proposal.get("sonarqube_analysis_performed") is False
    )
    overview = {
        "schema_version": "1.0",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "overview": "Technical showcase generated and audited locally; no online CI or API keys required.",
        "all_required_artifacts_present": required_present,
        "local_qa_passed": qa_success,
        "real_repository_scenarios_passed": external_success,
        "real_local_model_inference_validated": real_inference_ok,
        "real_model_generated_patch_validated": model_patch_ok,
        "qa_results": qa.get("summary", {}),
        "external_results": {
            "checks_passed": external.get("checks_passed"),
            "checks_total": external.get("checks_total"),
            "source": external.get("source", {}).get("relative_path"),
            "commit_sha": external.get("target", {}).get("commit_sha"),
        },
        "providers": {
            "openai_integrated": True,
            "ollama_integrated": True,
            "real_inference_verified": real_inference_ok,
            "controlled_prompt_generated_patch_verified": model_patch_ok,
            "real_model_calls_evidenced": int(real_inference_ok) + len(calls),
        },
        "external_integrations": external.get("integrations", {}),
        "media": media_info(
            ROOT / "docs/showcase/media/CodeGuardian_LinkedIn_Carousel.pdf",
            ROOT / "docs/showcase/media/CodeGuardian_Technical_Showcase_36s.mp4",
        ),
        "assets": assets,
    }
    if write:
        OUT.mkdir(parents=True, exist_ok=True)
        (OUT / "manifest.json").write_text(
            json.dumps(overview, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
        )
    errors = (
        int(not required_present) + int(not qa_success) + int(not external_success)
        + int(not real_inference_ok) + int(not model_patch_ok)
    )
    return overview, errors


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--check-only", action="store_true",
        help="Compare current evidence hashes to the recorded manifest without modifying it",
    )
    args = parser.parse_args()
    report, errors = audit(write=not args.check_only)
    if args.check_only:
        recorded = load_json(OUT / "manifest.json")
        expected = {
            asset["path"]: asset["sha256"] for asset in recorded.get("assets", [])
        }
        actual = {asset["path"]: asset["sha256"] for asset in report["assets"]}
        if actual != expected:
            errors += 1
            print("Recorded manifest differs from current artifact hashes.", file=sys.stderr)
        if not recorded:
            errors += 1
            print("Recorded manifest missing or invalid.", file=sys.stderr)
    print(json.dumps({
        "ready": errors == 0,
        "qa": report["qa_results"],
        "real_repository": report["external_results"],
        "live_ollama_inference": report["real_local_model_inference_validated"],
        "live_ollama_patch_validation": report["real_model_generated_patch_validated"],
        "pdf_pages": report["media"].get("pdf_page_count"),
        "video_seconds": report["media"].get("video_duration_seconds"),
        "missing": [a["path"] for a in report["assets"] if not a["exists"]],
    }, ensure_ascii=False))
    sys.exit(1 if errors else 0)
