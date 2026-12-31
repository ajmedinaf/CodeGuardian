"""Generate the CycloneDX SBOM for CodeGuardian (docs/sbom.cdx.json).

Reproducible and offline: everything comes from pyproject.toml,
requirements.txt (hash-pinned development/CI tools) and the pinned
llama.cpp / model catalogues in codeguardian/runtime.py and
codeguardian/models.py. No timestamps, so re-running produces byte-identical
output unless an input changed; CI or a reviewer can diff it.

Usage:
    python scripts/sbom.py                 # rewrite docs/sbom.cdx.json
    python scripts/sbom.py --check         # exit 1 if the file is stale
    python scripts/sbom.py --output -      # print to stdout

Honesty notes, also recorded inside the SBOM itself:
* CodeGuardian has zero runtime dependencies (Python standard library only).
* The development tools in requirements.txt are scope "excluded": they are
  not shipped in the release executables.
* PyInstaller and the Python 3.12 build interpreter come from the release
  workflow and are not version-pinned there yet, so they are listed without
  a version instead of inventing one.
"""

import argparse
import json
import pathlib
import re
import sys
import tomllib

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from codeguardian import models, runtime  # noqa: E402


def _dev_components() -> list[dict]:
    """Hash-pinned development/CI tools from requirements.txt."""
    text = (ROOT / "requirements.txt").read_text(encoding="utf-8")
    # Join backslash continuations so each requirement is one logical line.
    text = text.replace("\\\n", " ")
    components = []
    for line in text.splitlines():
        line = line.strip()
        match = re.match(r"([A-Za-z0-9_.-]+)==([^\s;]+)(?:\s*;\s*([^\\]+?))?\s*(.*)$", line)
        if not match:
            continue
        name, version, marker, rest = match.groups()
        hashes = [{"alg": "SHA-256", "content": digest}
                  for digest in re.findall(r"--hash=sha256:([0-9a-f]{64})", rest)]
        component = {
            "type": "library",
            "bom-ref": f"pkg:pypi/{name.lower()}@{version}",
            "name": name,
            "version": version,
            "scope": "excluded",
            "purl": f"pkg:pypi/{name.lower()}@{version}",
            "properties": [{"name": "codeguardian:usage",
                            "value": "development and CI only; not shipped"}],
        }
        if hashes:
            component["hashes"] = hashes
        if marker:
            component["properties"].append(
                {"name": "codeguardian:environment-marker", "value": marker.strip()})
        components.append(component)
    return components


def _runtime_components() -> list[dict]:
    """Pinned llama.cpp builds downloaded on demand for local AI."""
    components = []
    # CPU and GPU variants share platform keys; list both, do not merge.
    assets = sorted([*runtime._ASSETS.items(), *runtime._GPU_ASSETS.items()],
                    key=lambda item: item[1].filename)
    for (system, machine), asset in assets:
        components.append({
            "type": "application",
            "bom-ref": f"llama.cpp-{runtime.BUILD}-{asset.filename}",
            "name": "llama.cpp (llama-server)",
            "version": runtime.BUILD,
            "scope": "optional",
            "hashes": [{"alg": "SHA-256", "content": asset.sha256}],
            "externalReferences": [{"type": "distribution", "url": asset.url}],
            "properties": [
                {"name": "codeguardian:platform", "value": f"{system} {machine}"},
                {"name": "codeguardian:filename", "value": asset.filename},
                {"name": "codeguardian:size-bytes", "value": str(asset.size)},
                {"name": "codeguardian:usage",
                 "value": "downloaded once on user request; SHA-256 verified"},
            ],
        })
    return components


def _model_components() -> list[dict]:
    """Pinned GGUF models downloaded on demand for local AI tiers."""
    components = []
    for tier in models.TIERS.values():
        if not tier.url:
            continue
        components.append({
            "type": "machine-learning-model",
            "bom-ref": f"model-{tier.name}",
            "name": tier.model,
            "scope": "optional",
            "hashes": [{"alg": "SHA-256", "content": tier.sha256}],
            "externalReferences": [{"type": "distribution", "url": tier.url}],
            "properties": [
                {"name": "codeguardian:tier", "value": tier.name},
                {"name": "codeguardian:size-bytes", "value": str(tier.size)},
                {"name": "codeguardian:usage",
                 "value": "downloaded once on user request; SHA-256 verified"},
            ],
        })
    return components


def build_sbom() -> dict:
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    name, version = project["name"], project["version"]
    root_ref = f"pkg:pypi/{name}@{version}"
    components = [
        {
            "type": "platform",
            "bom-ref": "python-runtime",
            "name": "Python",
            "scope": "required",
            "properties": [
                {"name": "codeguardian:requires-python",
                 "value": project["requires-python"]},
                {"name": "codeguardian:usage",
                 "value": "standard library only; bundled into release "
                          "executables by PyInstaller (Python 3.12 in CI)"},
            ],
        },
        {
            "type": "application",
            "bom-ref": "pyinstaller-build-tool",
            "name": "PyInstaller",
            "scope": "excluded",
            "properties": [
                {"name": "codeguardian:usage",
                 "value": "build tool for release executables; its bootloader "
                          "is part of the shipped binary"},
                {"name": "codeguardian:pinning",
                 "value": "NOT pinned in .github/workflows/release.yml yet; "
                          "version intentionally omitted rather than invented"},
            ],
        },
        *_dev_components(),
        *_runtime_components(),
        *_model_components(),
    ]
    components.sort(key=lambda c: c["bom-ref"])
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "tools": [{"vendor": "CodeGuardian", "name": "scripts/sbom.py"}],
            "component": {
                "type": "application",
                "bom-ref": root_ref,
                "name": name,
                "version": version,
                "licenses": [{"license": {"id": project["license"]}}],
                "purl": root_ref,
                "externalReferences": [
                    {"type": "vcs", "url": project["urls"]["Source"]}],
                "properties": [
                    {"name": "codeguardian:runtime-dependencies", "value": "none"},
                ],
            },
        },
        "components": components,
        "dependencies": [
            {"ref": root_ref, "dependsOn": ["python-runtime"]},
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--output", default=str(ROOT / "docs" / "sbom.cdx.json"),
                        help="output path, or - for stdout")
    parser.add_argument("--check", action="store_true",
                        help="exit 1 if the output file differs from a fresh SBOM")
    args = parser.parse_args()
    rendered = json.dumps(build_sbom(), indent=2, ensure_ascii=False) + "\n"
    if args.output == "-":
        print(rendered, end="")
        return 0
    target = pathlib.Path(args.output)
    if args.check:
        current = target.read_text(encoding="utf-8") if target.exists() else ""
        if current != rendered:
            print(f"{target} is stale; run: python scripts/sbom.py", file=sys.stderr)
            return 1
        print(f"{target} is up to date")
        return 0
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(rendered, encoding="utf-8")
    print(f"Wrote {target}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
