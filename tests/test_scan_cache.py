"""Incremental cache + parallel scan: correctness first, speed second."""

import json
import os

import pytest

from codeguardian import project as project_module
from codeguardian import scan_cache
from codeguardian.ai import Assistant
from codeguardian.baseline import build_baseline
from codeguardian.cli import main
from codeguardian.project import Project

VULN = "import pickle\nx = pickle.loads(blob)\n"
SECRET = 'API_KEY = "sk-' + "A" * 30 + '"\n'


def make(root, files, **options):
    root.mkdir(parents=True, exist_ok=True)
    for name, content in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)
    return Project(root, Assistant("none"), **options)


def public(project):
    return [(f["rule"], f["path"], f["line"], f["severity"], f["confidence"],
             f["snippet"]) for f in project.state()["findings"]]


def counting_analyze(monkeypatch):
    seen = []
    real = project_module.analyze
    monkeypatch.setattr(project_module, "analyze",
                        lambda path, data: seen.append(path) or real(path, data))
    return seen


def test_second_scan_hits_cache_and_matches_first(tmp_path, monkeypatch):
    cache = tmp_path / "cache"
    files = {"a.py": VULN, "b.py": "y = eval(text)\n", "c.py": "z = 1\n"}
    first = make(tmp_path / "proj", files, cache_dir=cache, jobs=1)
    seen = counting_analyze(monkeypatch)
    second = Project(tmp_path / "proj", Assistant("none"), cache_dir=cache, jobs=1)
    assert seen == []  # nothing re-analysed
    assert public(second) == public(first)
    assert second.cache_stats == {"hits": 3, "misses": 0}


def test_changed_file_and_suppression_invalidate_only_that_file(tmp_path, monkeypatch):
    cache = tmp_path / "cache"
    root = tmp_path / "proj"
    make(root, {"a.py": VULN, "b.py": VULN}, cache_dir=cache, jobs=1)
    (root / "a.py").write_text(
        "import pickle\nx = pickle.loads(blob)  # codeguardian:ignore=py/pickle\n")
    seen = counting_analyze(monkeypatch)
    project = Project(root, Assistant("none"), cache_dir=cache, jobs=1)
    assert seen == ["a.py"]
    assert [(f["path"], f["rule"]) for f in project.state()["findings"]] == [
        ("b.py", "py/pickle")]


def test_rules_fingerprint_change_invalidates_everything(tmp_path, monkeypatch):
    cache = tmp_path / "cache"
    root = tmp_path / "proj"
    make(root, {"a.py": VULN}, cache_dir=cache, jobs=1)
    monkeypatch.setattr(scan_cache, "__version__", "9.9.9")
    seen = counting_analyze(monkeypatch)
    Project(root, Assistant("none"), cache_dir=cache, jobs=1)
    assert seen == ["a.py"]


def test_config_change_invalidates(tmp_path):
    cache_file = tmp_path / "c.json"
    rules = {"py/pickle": ("high", "t", "m")}
    one = scan_cache.ScanCache(
        cache_file, scan_cache.rules_fingerprint({"a": 1}, rules), rules)
    one.put("a.py", "0" * 64, [("py/pickle", 1, "high", None, False)])
    one.save()
    two = scan_cache.ScanCache(
        cache_file, scan_cache.rules_fingerprint({"a": 2}, rules), rules)
    assert two.get("a.py", "0" * 64, 10) is None


@pytest.mark.parametrize("corruption", ["garbage", "truncated", "wrong-shape",
                                        "bad-hit", "unknown-rule", "line-overflow"])
def test_corrupt_cache_is_ignored_not_fatal(tmp_path, corruption):
    cache = tmp_path / "cache"
    root = tmp_path / "proj"
    expected = public(make(root, {"a.py": VULN}, cache_dir=cache, jobs=1))
    (cache_file,) = cache.glob("*.json")
    payload = json.loads(cache_file.read_text())
    if corruption == "garbage":
        cache_file.write_bytes(b"\x00\xff not json")
    elif corruption == "truncated":
        cache_file.write_text(cache_file.read_text()[:20])
    elif corruption == "wrong-shape":
        cache_file.write_text(json.dumps({"format": 1, "entries": [1, 2]}))
    else:
        hit = payload["entries"]["a.py"]["hits"][0]
        if corruption == "bad-hit":
            hit[1] = "two"
        elif corruption == "unknown-rule":
            hit[0] = "evil/rule"
        else:
            hit[1] = 9999
        cache_file.write_text(json.dumps(payload))
    project = Project(root, Assistant("none"), cache_dir=cache, jobs=1)
    assert public(project) == expected


def test_cache_stores_no_source_or_secrets(tmp_path):
    cache = tmp_path / "cache"
    root = tmp_path / "proj"
    make(root, {"a.py": SECRET, "b.py": "password = 'hunter2hunter2'\n"},
         cache_dir=cache, jobs=1)
    (cache_file,) = cache.glob("*.json")
    stored = cache_file.read_text()
    assert "sk-" + "A" * 30 not in stored
    assert "hunter2" not in stored
    assert "API_KEY" not in stored and "password" not in stored
    if os.name == "posix":
        assert cache_file.stat().st_mode & 0o077 == 0


def test_cached_finding_still_offers_its_mechanical_fix(tmp_path):
    cache = tmp_path / "cache"
    root = tmp_path / "proj"
    make(root, {"a.py": "import yaml\nx = yaml.load(text)\n"}, cache_dir=cache, jobs=1)
    project = Project(root, Assistant("none"), cache_dir=cache, jobs=1)  # cache hit
    finding = project.state()["findings"][0]
    proposal = project.propose(finding["id"])
    assert proposal["source"] == "rule"
    assert "yaml.safe_load(text)" in proposal["diff"]


def test_opt_out_by_flag_and_env(tmp_path, monkeypatch):
    cache = tmp_path / "cache"
    root = tmp_path / "proj"
    make(root, {"a.py": VULN}, cache_dir=cache, jobs=1, use_cache=False)
    assert not cache.exists()
    monkeypatch.setenv("CODEGUARDIAN_NO_CACHE", "1")
    make(root, {"a.py": VULN}, cache_dir=cache, jobs=1)
    assert not cache.exists()
    monkeypatch.delenv("CODEGUARDIAN_NO_CACHE")
    monkeypatch.setenv("CODEGUARDIAN_CACHE_DIR", str(cache))
    Project(root, Assistant("none"), jobs=1)
    assert list(cache.glob("*.json"))


def test_cache_inside_the_project_is_refused(tmp_path):
    root = tmp_path / "proj"
    project = make(root, {"a.py": VULN}, cache_dir=root / "cache", jobs=1)
    assert project._scan_cache is None
    assert not (root / "cache").exists()
    assert len(project.state()["findings"]) == 1


def test_deleted_files_are_pruned(tmp_path):
    cache = tmp_path / "cache"
    root = tmp_path / "proj"
    make(root, {"a.py": VULN, "b.py": VULN}, cache_dir=cache, jobs=1)
    (root / "b.py").unlink()
    Project(root, Assistant("none"), cache_dir=cache, jobs=1)
    (cache_file,) = cache.glob("*.json")
    assert list(json.loads(cache_file.read_text())["entries"]) == ["a.py"]


def test_baseline_change_applies_on_top_of_cached_scan(tmp_path):
    cache = tmp_path / "cache"
    root = tmp_path / "proj"
    project = make(root, {"a.py": VULN}, cache_dir=cache, jobs=1)
    findings = project.state()["findings"]
    assert build_baseline(findings).compare(findings).new == []
    cached = Project(root, Assistant("none"), cache_dir=cache, jobs=1)
    assert build_baseline([]).compare(cached.state()["findings"]).summary["new"] == 1


def test_parallel_matches_sequential_exactly(tmp_path):
    files = {f"pkg/mod{i:03}.py": (VULN if i % 3 else "y = eval(text)\n") * (i % 5 + 1)
             for i in range(80)}
    root = tmp_path / "proj"
    sequential = make(root, files, use_cache=False, jobs=1)
    parallel = Project(root, Assistant("none"), use_cache=False, jobs=4)
    assert public(parallel) == public(sequential)
    # Order inside the scan (not just the sorted public view) is identical.
    assert [(f["rule"], f["path"], f["line"]) for f in parallel._findings.values()] == \
           [(f["rule"], f["path"], f["line"]) for f in sequential._findings.values()]


def test_parallel_finding_still_offers_its_mechanical_fix(tmp_path):
    files = {f"mod{i:03}.py": "import yaml\nx = yaml.load(text)\n" + "# pad\n" * 40
             for i in range(40)}
    project = make(tmp_path / "proj", files, use_cache=False, jobs=4)
    finding = project.state()["findings"][0]
    assert project.propose(finding["id"])["source"] == "rule"


def test_parallel_failure_falls_back_to_sequential(tmp_path, monkeypatch):
    files = {f"mod{i:03}.py": VULN + "# pad\n" * 40 for i in range(40)}
    monkeypatch.setattr(project_module, "analyze_parallel",
                        lambda files, jobs: None)
    project = make(tmp_path / "proj", files, use_cache=False, jobs=4)
    assert len(project.state()["findings"]) == 40


def test_retained_cap_rereads_instead_of_holding_everything(tmp_path, monkeypatch):
    monkeypatch.setattr(project_module, "_RETAINED_CAP", 0)
    files = {f"mod{i:03}.py": VULN + "# pad\n" * 40 for i in range(40)}
    for jobs in (1, 4):
        project = make(tmp_path / f"proj{jobs}", files, use_cache=False, jobs=jobs)
        assert len(project.state()["findings"]) == 40


def test_jobs_resolution(monkeypatch):
    assert scan_cache.resolve_jobs(1) == 1
    assert scan_cache.resolve_jobs(3) == 3
    assert scan_cache.resolve_jobs(10_000) == 64
    monkeypatch.setenv("CODEGUARDIAN_JOBS", "2")
    assert scan_cache.resolve_jobs(None) == 2
    monkeypatch.setenv("CODEGUARDIAN_JOBS", "banana")
    assert 1 <= scan_cache.resolve_jobs(None) <= 8


def test_cli_scan_no_cache_and_jobs(tmp_path, capsys, monkeypatch):
    cache = tmp_path / "cache"
    monkeypatch.setenv("CODEGUARDIAN_CACHE_DIR", str(cache))
    root = tmp_path / "proj"
    make(root, {"a.py": VULN}, use_cache=False, jobs=1)
    assert main(["scan", str(root), "--json", "--no-cache", "--jobs", "1"]) == 0
    assert not cache.exists()
    first = json.loads(capsys.readouterr().out)
    assert main(["scan", str(root), "--json", "--jobs", "2"]) == 0
    assert list(cache.glob("*.json"))
    assert json.loads(capsys.readouterr().out) == first
