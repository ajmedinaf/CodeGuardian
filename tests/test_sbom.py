"""The committed SBOM must match a fresh generation and stay honest."""

import json
import subprocess
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def generate() -> dict:
    output = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "sbom.py"), "--output", "-"],
        capture_output=True, text=True, check=True, cwd=ROOT)
    return json.loads(output.stdout)


def test_sbom_matches_committed_file():
    committed = json.loads((ROOT / "docs" / "sbom.cdx.json").read_text(encoding="utf-8"))
    assert generate() == committed


def test_sbom_version_and_no_runtime_dependencies():
    sbom = generate()
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    assert project["dependencies"] == []
    assert sbom["metadata"]["component"]["version"] == project["version"]
    required = [c for c in sbom["components"] if c["scope"] == "required"]
    assert [c["name"] for c in required] == ["Python"]  # stdlib only
    # Every pinned download (dev tools, llama.cpp, models) carries a hash.
    for component in sbom["components"]:
        if component["name"] in ("Python", "PyInstaller"):
            continue
        assert component["hashes"], component["name"]
        assert all(len(h["content"]) == 64 for h in component["hashes"])
    # CPU and Vulkan llama.cpp variants are all listed (5 CPU + 2 GPU).
    llama = [c for c in sbom["components"] if c["name"].startswith("llama.cpp")]
    assert len(llama) == 7
