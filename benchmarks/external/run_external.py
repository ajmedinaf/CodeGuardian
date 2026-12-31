"""External benchmark: CodeGuardian vs Semgrep on real, pinned repositories.

This is not a ground-truth benchmark. There is no shared labelled corpus for
these repositories, so this script measures what can be measured honestly:

* how many findings each tool reports, by repository, rule, severity and area
  (``source`` vs ``tests``/docs/examples, same heuristic CodeGuardian uses);
* how long each scan takes;
* how much the two tools overlap (same file, line within +/-3);
* a deterministic, stratified sample of findings per tool (round-robin over
  repo x rule strata) that a human classifies by hand in
  ``classification.csv`` as ``real``, ``intentional`` or ``false_positive``.
  From that classification the script reports raw counts, sample precision
  and a population-weighted estimate. It never reports recall: without a
  ground truth, recall would be invented.

Usage (from the repository root):

    python3 -m venv /tmp/cg-bench-venv
    /tmp/cg-bench-venv/bin/pip install semgrep
    python3 benchmarks/external/run_external.py

Options: --workdir (where the corpus is cloned, default /tmp/cg-bench-corpus),
--semgrep (path to the semgrep binary), --sample-per-tool, --seed,
--reuse-findings (rebuild summary/sample from results/findings.json without
re-scanning; the corpus must still exist for sample context lines).

The corpus repositories are cloned shallow at pinned commits and are only
scanned, never executed. Semgrep runs the public registry pack
``p/security-audit``; the pack is rolling upstream, so the script downloads
the exact YAML it scans with, records its SHA-256 and rule count in
``results/summary.json``, and scans with that local file.
"""

from __future__ import annotations

import argparse
import collections
import csv
import hashlib
import json
import math
import os
import random
import re
import shutil
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

REPOS = [
    {
        "name": "django",
        "url": "https://github.com/django/django.git",
        "commit": "35e539aac40515feacab5a8518b1bb6f41199d2d",
        "language": "Python",
    },
    {
        "name": "express",
        "url": "https://github.com/expressjs/express.git",
        "commit": "2b40687138943154feb41dbf378b3c795db54c72",
        "language": "JavaScript",
    },
    {
        "name": "gin",
        "url": "https://github.com/gin-gonic/gin.git",
        "commit": "83c3daf63456e7c05774e27678c345cad2f11a8d",
        "language": "Go",
    },
]

SEMGREP_PACK = "p/security-audit"
SEMGREP_PACK_URL = "https://semgrep.dev/c/p/security-audit"
VERDICTS = ("real", "intentional", "false_positive")
_TEST_FOLDERS = {"test", "tests", "testing", "__tests__", "docs", "examples"}


def area_of(path: str) -> str:
    """Same heuristic as codeguardian.project.area_of, applied to both tools."""
    *folders, name = path.split("/")
    stem = name.rsplit(".", 1)[0]
    testing = (
        _TEST_FOLDERS & set(folders)
        or stem in {"tests", "conftest"}
        or stem.startswith("test_")
        or stem.endswith("_test")
    )
    return "tests" if testing else "source"


def run(cmd: list[str], **kwargs) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True, **kwargs)


def clone_pinned(repo: dict, workdir: Path) -> Path:
    dest = workdir / repo["name"]
    if dest.is_dir():
        head = run(["git", "-C", str(dest), "rev-parse", "HEAD"])
        if head.returncode == 0 and head.stdout.strip() == repo["commit"]:
            return dest
        raise SystemExit(
            f"{dest} exists but is not at pinned commit {repo['commit']}; "
            "remove it or point --workdir elsewhere."
        )
    dest.mkdir(parents=True)
    steps = [
        ["git", "-C", str(dest), "init", "-q"],
        ["git", "-C", str(dest), "remote", "add", "origin", repo["url"]],
        ["git", "-C", str(dest), "fetch", "-q", "--depth", "1", "origin", repo["commit"]],
        ["git", "-C", str(dest), "checkout", "-q", "FETCH_HEAD"],
    ]
    for step in steps:
        proc = run(step)
        if proc.returncode != 0:
            raise SystemExit(f"clone failed for {repo['name']}: {proc.stderr.strip()}")
    return dest


def tracked_files(dest: Path) -> int:
    proc = run(["git", "-C", str(dest), "ls-files"])
    return len(proc.stdout.splitlines()) if proc.returncode == 0 else -1


def scan_codeguardian(repo_root: Path, dest: Path) -> tuple[list[dict], float]:
    env = dict(os.environ, PYTHONPATH=str(repo_root))
    start = time.monotonic()
    proc = run(
        [sys.executable, "-m", "codeguardian", "scan", str(dest), "--json"],
        cwd=repo_root,
        env=env,
    )
    elapsed = time.monotonic() - start
    if proc.returncode != 0:
        raise SystemExit(f"codeguardian scan failed on {dest}: {proc.stderr.strip()}")
    findings = [
        {
            "tool": "codeguardian",
            "repo": dest.name,
            "rule": item["rule"],
            "severity": item["severity"],
            "confidence": item.get("confidence"),
            "path": item["path"],
            "line": item["line"],
            "area": area_of(item["path"]),
            "message": item.get("title", ""),
            "snippet": item.get("snippet", "")[:200],
        }
        for item in json.loads(proc.stdout)
    ]
    return findings, elapsed


def fetch_semgrep_pack(workdir: Path) -> tuple[Path, set[str], dict]:
    pack_path = workdir / "semgrep-p-security-audit.yaml"
    with urllib.request.urlopen(SEMGREP_PACK_URL, timeout=60) as response:
        data = response.read()
    pack_path.write_bytes(data)
    pack_ids = {m.decode() for m in re.findall(rb"(?m)^- id: (\S+)$", data)}
    info = {
        "pack": SEMGREP_PACK,
        "pack_url": SEMGREP_PACK_URL,
        "pack_sha256": hashlib.sha256(data).hexdigest(),
        "pack_rules": len(re.findall(rb"(?m)^- id:", data)),
    }
    return pack_path, pack_ids, info


def canonical_rule_id(check_id: str, pack_ids: set[str]) -> str:
    """Strip the local-path prefix Semgrep adds when scanning with a file."""
    if check_id in pack_ids:
        return check_id
    for pack_id in pack_ids:
        if check_id.endswith("." + pack_id):
            return pack_id
    return check_id


def scan_semgrep(
    semgrep: str, pack_path: Path, pack_ids: set[str], dest: Path
) -> tuple[list[dict], float, dict]:
    start = time.monotonic()
    proc = run(
        [
            semgrep, "scan", "--config", str(pack_path), "--json",
            "--metrics=off", "--disable-version-check", "--quiet",
            "-j", "2", str(dest),
        ]
    )
    elapsed = time.monotonic() - start
    if proc.returncode not in (0, 1) or not proc.stdout.strip():
        raise SystemExit(f"semgrep scan failed on {dest}: {proc.stderr.strip()[:500]}")
    payload = json.loads(proc.stdout)
    findings = []
    for item in payload["results"]:
        path = os.path.relpath(item["path"], dest)
        findings.append(
            {
                "tool": "semgrep",
                "repo": dest.name,
                "rule": canonical_rule_id(item["check_id"], pack_ids),
                "severity": item["extra"]["severity"].lower(),
                "confidence": None,
                "path": path,
                "line": item["start"]["line"],
                "area": area_of(path),
                "message": item["extra"].get("message", "").split("\n")[0][:200],
                "snippet": item["extra"].get("lines", "").strip().split("\n")[0][:200],
            }
        )
    meta = {
        "files_scanned": len(payload.get("paths", {}).get("scanned", [])),
        "scan_errors": len(payload.get("errors", [])),
    }
    return findings, elapsed, meta


def overlap(findings: list[dict]) -> dict:
    """Findings of one tool with a finding of the other in same file, line +/-3.

    Location overlap only: the two tools use different rule taxonomies, so a
    shared location does not prove they mean the same weakness, and a
    non-shared location does not prove either one wrong.
    """
    by_key: dict[tuple, list[int]] = collections.defaultdict(list)
    for f in findings:
        if f["tool"] == "semgrep":
            by_key[(f["repo"], f["path"])].append(f["line"])
    cg = [f for f in findings if f["tool"] == "codeguardian"]
    sg = [f for f in findings if f["tool"] == "semgrep"]
    cg_shared = sum(
        1 for f in cg
        if any(abs(line - f["line"]) <= 3 for line in by_key.get((f["repo"], f["path"]), []))
    )
    by_key_cg: dict[tuple, list[int]] = collections.defaultdict(list)
    for f in cg:
        by_key_cg[(f["repo"], f["path"])].append(f["line"])
    sg_shared = sum(
        1 for f in sg
        if any(abs(line - f["line"]) <= 3 for line in by_key_cg.get((f["repo"], f["path"]), []))
    )
    return {
        "codeguardian_findings_with_semgrep_within_3_lines": cg_shared,
        "codeguardian_total": len(cg),
        "semgrep_findings_with_codeguardian_within_3_lines": sg_shared,
        "semgrep_total": len(sg),
    }


def stratified_sample(findings: list[dict], per_tool: int, seed: int) -> list[dict]:
    """Round-robin over (repo, rule) strata so rare rules are represented.

    Deliberately not proportional to population: raw sample precision is
    therefore reported next to a population-weighted estimate, never alone
    as if it were the population rate.
    """
    sample = []
    for tool in ("codeguardian", "semgrep"):
        strata: dict[tuple, list[dict]] = collections.defaultdict(list)
        for f in findings:
            if f["tool"] == tool:
                strata[(f["repo"], f["rule"])].append(f)
        for key, items in strata.items():
            items.sort(key=lambda f: (f["path"], f["line"]))
            random.Random(f"{seed}:{tool}:{key[0]}:{key[1]}").shuffle(items)
        order = sorted(strata, key=lambda k: (-len(strata[k]), k[0], k[1]))
        picked: list[dict] = []
        depth = 0
        while len(picked) < per_tool:
            progressed = False
            for key in order:
                if depth < len(strata[key]) and len(picked) < per_tool:
                    picked.append(strata[key][depth])
                    progressed = True
            if not progressed:
                break
            depth += 1
        for index, f in enumerate(picked, 1):
            sample.append({"sample_id": f"{tool}-{index:02d}", **f})
    return sample


def add_context(sample: list[dict], workdir: Path, radius: int = 4) -> None:
    cache: dict[Path, list[str]] = {}
    for item in sample:
        path = workdir / item["repo"] / item["path"]
        if path not in cache:
            try:
                cache[path] = path.read_text(errors="replace").splitlines()
            except OSError:
                cache[path] = []
        lines = cache[path]
        lo = max(1, item["line"] - radius)
        hi = min(len(lines), item["line"] + radius)
        item["context"] = [
            f"{n}: {lines[n - 1][:200]}" for n in range(lo, hi + 1)
        ]


def wilson(successes: int, total: int) -> list[float] | None:
    if total == 0:
        return None
    z = 1.96
    p = successes / total
    denom = 1 + z * z / total
    centre = (p + z * z / (2 * total)) / denom
    margin = z * math.sqrt(p * (1 - p) / total + z * z / (4 * total * total)) / denom
    return [round(max(0.0, centre - margin), 3), round(min(1.0, centre + margin), 3)]


def classification_summary(
    findings: list[dict], sample: list[dict], classification_path: Path
) -> dict | None:
    if not classification_path.is_file():
        return None
    verdicts = {}
    with classification_path.open(newline="") as handle:
        for row in csv.DictReader(handle):
            if row["verdict"] not in VERDICTS:
                raise SystemExit(f"unknown verdict {row['verdict']!r} in {classification_path}")
            verdicts[row["sample_id"]] = row["verdict"]
    population = collections.Counter((f["tool"], f["repo"], f["rule"]) for f in findings)
    tool_totals = collections.Counter(f["tool"] for f in findings)
    summary = {}
    for tool in ("codeguardian", "semgrep"):
        rows = [s for s in sample if s["tool"] == tool and s["sample_id"] in verdicts]
        counts = collections.Counter(verdicts[s["sample_id"]] for s in rows)
        strata_sampled = collections.Counter((s["repo"], s["rule"]) for s in rows)
        strata_verdicts: dict[tuple, collections.Counter] = collections.defaultdict(
            collections.Counter
        )
        for s in rows:
            strata_verdicts[(s["repo"], s["rule"])][verdicts[s["sample_id"]]] += 1
        weighted = {}
        for verdict in VERDICTS:
            estimate = sum(
                (population[(tool, repo, rule)] / tool_totals[tool])
                * (strata_verdicts[(repo, rule)][verdict] / strata_sampled[(repo, rule)])
                for repo, rule in strata_sampled
            )
            weighted[verdict] = round(estimate, 3)
        n = len(rows)
        summary[tool] = {
            "classified": n,
            "counts": {v: counts.get(v, 0) for v in VERDICTS},
            "sample_precision_real_only": round(counts.get("real", 0) / n, 3) if n else None,
            "sample_pattern_exists_real_plus_intentional": (
                round((counts.get("real", 0) + counts.get("intentional", 0)) / n, 3)
                if n else None
            ),
            "wilson_95_real_only_indicative": wilson(counts.get("real", 0), n),
            "population_weighted_estimate": weighted,
            "by_repo_counts": {
                repo: dict(collections.Counter(
                    verdicts[s["sample_id"]] for s in rows if s["repo"] == repo
                ))
                for repo in sorted({s["repo"] for s in rows})
            },
        }
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--workdir", type=Path, default=Path("/tmp/cg-bench-corpus"))
    parser.add_argument("--semgrep", default=os.environ.get("SEMGREP_BIN"))
    parser.add_argument("--sample-per-tool", type=int, default=48)
    parser.add_argument("--seed", type=int, default=20261231)
    parser.add_argument("--reuse-findings", action="store_true")
    args = parser.parse_args()

    here = Path(__file__).resolve().parent
    repo_root = here.parent.parent
    results_dir = here / "results"
    results_dir.mkdir(exist_ok=True)
    args.workdir.mkdir(parents=True, exist_ok=True)

    corpus = {}
    dests = {}
    for repo in REPOS:
        dest = clone_pinned(repo, args.workdir)
        dests[repo["name"]] = dest
        corpus[repo["name"]] = {**repo, "tracked_files": tracked_files(dest)}

    if args.reuse_findings:
        previous = json.loads((results_dir / "summary.json").read_text())
        findings = json.loads((results_dir / "findings.json").read_text())
        tools_meta = previous["tools"]
        timings = previous["timings_seconds"]
    else:
        semgrep = (
            args.semgrep
            or shutil.which("semgrep")
            or ("/tmp/cg-bench-venv/bin/semgrep"
                if Path("/tmp/cg-bench-venv/bin/semgrep").exists() else None)
        )
        if not semgrep:
            raise SystemExit("semgrep not found: install it or pass --semgrep")
        pack_path, pack_ids, pack_info = fetch_semgrep_pack(args.workdir)
        version = run([semgrep, "--version"]).stdout.strip()
        cg_version = run(
            [sys.executable, "-m", "codeguardian", "--version"],
            cwd=repo_root,
            env=dict(os.environ, PYTHONPATH=str(repo_root)),
        ).stdout.strip()
        cg_commit = run(["git", "-C", str(repo_root), "rev-parse", "HEAD"]).stdout.strip()
        tools_meta = {
            "codeguardian": {"version": cg_version, "commit": cg_commit},
            "semgrep": {"version": version, **pack_info},
        }
        findings, timings = [], {}
        for repo in REPOS:
            dest = dests[repo["name"]]
            found, elapsed = scan_codeguardian(repo_root, dest)
            findings += found
            timings[f"codeguardian/{repo['name']}"] = round(elapsed, 2)
            found, elapsed, meta = scan_semgrep(semgrep, pack_path, pack_ids, dest)
            findings += found
            timings[f"semgrep/{repo['name']}"] = round(elapsed, 2)
            corpus[repo["name"]]["semgrep"] = meta
        findings.sort(key=lambda f: (f["tool"], f["repo"], f["path"], f["line"], f["rule"]))
        (results_dir / "findings.json").write_text(json.dumps(findings, indent=1) + "\n")

    sample = stratified_sample(findings, args.sample_per_tool, args.seed)
    add_context(sample, args.workdir)
    (results_dir / "sample.json").write_text(json.dumps(sample, indent=1) + "\n")
    with (results_dir / "classification-template.csv").open("w", newline="") as handle:
        writer = csv.writer(handle, lineterminator="\n")
        writer.writerow(["sample_id", "tool", "repo", "rule", "path", "line", "verdict", "note"])
        for s in sample:
            writer.writerow([s["sample_id"], s["tool"], s["repo"], s["rule"],
                             s["path"], s["line"], "", ""])

    counts: dict = {}
    for tool in ("codeguardian", "semgrep"):
        counts[tool] = {}
        for repo in REPOS:
            rows = [f for f in findings if f["tool"] == tool and f["repo"] == repo["name"]]
            counts[tool][repo["name"]] = {
                "total": len(rows),
                "by_severity": dict(sorted(collections.Counter(
                    f["severity"] for f in rows).items())),
                "by_area": dict(sorted(collections.Counter(
                    f["area"] for f in rows).items())),
                "by_rule": dict(collections.Counter(
                    f["rule"] for f in rows).most_common()),
            }
        counts[tool]["total"] = sum(counts[tool][r["name"]]["total"] for r in REPOS)

    summary = {
        "date": time.strftime("%Y-%m-%d"),
        "seed": args.seed,
        "sample_per_tool": args.sample_per_tool,
        "corpus": corpus,
        "tools": tools_meta,
        "timings_seconds": timings,
        "counts": counts,
        "unique_findings": {
            tool: len({
                (f["repo"], f["rule"], f["path"], f["line"])
                for f in findings if f["tool"] == tool
            })
            for tool in ("codeguardian", "semgrep")
        },
        "overlap": overlap(findings),
        "classification": classification_summary(
            findings, sample, here / "classification.csv"
        ),
        "recall": None,
        "recall_note": "No shared ground truth for these repositories; recall not measured.",
    }
    (results_dir / "summary.json").write_text(json.dumps(summary, indent=1) + "\n")
    print(json.dumps({t: counts[t]["total"] for t in counts}, indent=1))
    print(f"sample: {len(sample)} findings -> {results_dir / 'sample.json'}")
    print(f"summary -> {results_dir / 'summary.json'}")


if __name__ == "__main__":
    main()
