"""Incremental scan cache and parallel rule execution.

What is cached, per project, in the per-user cache directory: for each
relative path, the SHA-256 of the file content and the findings the rules
produced for exactly that content -- rule id, line, confidence, severity
override and whether a mechanical fix exists. Nothing else. No source code,
no snippets, no fix replacements (a replacement can embed a fragment of the
original line, e.g. ``yaml.safe_load(<original argument>)``, so fixes are
never stored; when the human opens a cached finding, that one file is
re-analysed to rebuild its fixer). Titles and messages come from the current
rule table and snippets are recomputed from the file just read, so a
tampered cache file cannot inject text into a report: at worst it can claim
a known rule fired on a line of a file whose hash matches, and every entry
is validated against the known rules and the file's line count before use.

Invalidation is by construction, not by timestamps:

* file content changed -> hash differs -> miss (inline suppressions live in
  the content, so they are covered by the same hash);
* rules changed -> the fingerprint hashes the rule modules' source, the
  rule table, the package version and the Python minor version;
* configuration changed -> the caller passes the analysis-relevant config
  into the fingerprint (today there is none: the baseline is applied after
  the scan and imported findings are never cached, so neither can go stale);
* anything unreadable or malformed -> treated as an empty cache and
  overwritten, never as an error.

The cache is an optimisation only. Every failure to read or write it is
silent, ``CODEGUARDIAN_NO_CACHE=1`` or ``--no-cache`` disables it, and
``CODEGUARDIAN_CACHE_DIR`` moves it. Entries for files that no longer exist
are pruned on each write; the file is replaced atomically with owner-only
permissions.
"""

from __future__ import annotations

import hashlib
import json
import os
import platform
import sys
import tempfile
from collections.abc import Mapping, Sequence
from pathlib import Path

from . import __version__
from .rules import Hit, analyze

CACHE_FORMAT = 1
_MAX_CACHE_BYTES = 32 * 1024 * 1024
_MAX_HITS_PER_FILE = 10_000
_CONFIDENCES = {"high", "medium", "low"}
_SEVERITIES = {"high", "medium", "low"}
_RULE_MODULES = ("rules.py", "rules_web.py", "rules_infra.py", "rules_agent.py",
                 "rules_more.py", "textscan.py", "files.py")

# A cached finding: (rule, line, confidence, severity override, has fixer).
CachedHit = tuple[str, int, str, "str | None", bool]


def cache_disabled(env: Mapping[str, str] | None = None) -> bool:
    env = os.environ if env is None else env
    return env.get("CODEGUARDIAN_NO_CACHE", "").strip().lower() in {"1", "true", "yes"}


def default_cache_dir(env: Mapping[str, str] | None = None) -> Path:
    """Per-user scan-cache directory, following each OS convention.

    Mirrors update.default_cache_dir (kept separate so importing the scan
    path does not pull in the updater's network stack), plus the
    CODEGUARDIAN_CACHE_DIR override, which names the directory itself.
    """
    env = os.environ if env is None else env
    override = env.get("CODEGUARDIAN_CACHE_DIR", "")
    if override:
        return Path(override)
    system = platform.system()
    if system == "Windows":
        base = env.get("LOCALAPPDATA")
        root = Path(base) if base else Path.home() / "AppData" / "Local"
        return root / "CodeGuardian" / "Cache" / "scan"
    if system == "Darwin":
        return Path.home() / "Library" / "Caches" / "CodeGuardian" / "scan"
    xdg = env.get("XDG_CACHE_HOME")
    return (Path(xdg) if xdg else Path.home() / ".cache") / "codeguardian" / "scan"


def rules_fingerprint(config: Mapping[str, object] | None = None,
                      rules: Mapping[str, tuple[str, str, str]] | None = None) -> str:
    """Hash of everything that can change what analyze() returns for a file."""
    digest = hashlib.sha256()
    digest.update(f"codeguardian-scan-cache/{CACHE_FORMAT}\0".encode())
    digest.update(f"version={__version__}\0".encode())
    digest.update(f"python={sys.version_info[0]}.{sys.version_info[1]}\0".encode())
    here = Path(__file__).parent
    for name in _RULE_MODULES:
        try:
            digest.update((here / name).read_bytes())
        except OSError:  # frozen/zip install: version + rule table still guard us
            digest.update(f"unreadable:{name}".encode())
        digest.update(b"\0")
    if rules is not None:
        digest.update(json.dumps(sorted(rules.items()), default=str).encode())
    digest.update(json.dumps(config or {}, sort_keys=True, default=str).encode())
    return digest.hexdigest()


def cache_path(cache_dir: Path, project_root: Path) -> Path:
    """One file per project; the project's own path is hashed, not stored."""
    identity = hashlib.sha256(str(project_root).encode("utf-8")).hexdigest()[:32]
    return cache_dir / f"{identity}.json"


def _valid_hit(raw: object, known_rules: Mapping[str, object]) -> CachedHit | None:
    if not isinstance(raw, list) or len(raw) != 5:
        return None
    rule, line, confidence, severity, has_fixer = raw
    # Type checks first: an unhashable rule/confidence from a tampered cache
    # must be a miss, not a TypeError out of the membership test.
    if not isinstance(rule, str) or rule not in known_rules:
        return None
    if not isinstance(line, int) or isinstance(line, bool) or line < 1:
        return None
    if not isinstance(confidence, str) or confidence not in _CONFIDENCES:
        return None
    if severity is not None and (not isinstance(severity, str)
                                  or severity not in _SEVERITIES):
        return None
    if not isinstance(has_fixer, bool):
        return None
    return (rule, line, confidence, severity, has_fixer)


class ScanCache:
    """Findings for unchanged files, keyed by relative path + content hash."""

    def __init__(self, path: Path, fingerprint: str,
                 known_rules: Mapping[str, object]):
        self.path = path
        self.fingerprint = fingerprint
        self.known_rules = known_rules
        self.entries: dict[str, dict[str, object]] = {}
        self._loaded: dict[str, dict[str, object]] = {}
        self.hits = 0
        self.misses = 0
        self._load()

    def _load(self) -> None:
        try:
            if self.path.is_symlink() or self.path.stat().st_size > _MAX_CACHE_BYTES:
                return
            payload = json.loads(self.path.read_bytes().decode("utf-8"))
        except (OSError, ValueError, UnicodeDecodeError):
            return  # missing or corrupt: an empty cache, never an error
        if not isinstance(payload, dict):
            return
        if payload.get("format") != CACHE_FORMAT:
            return
        if payload.get("fingerprint") != self.fingerprint:
            return  # rules/config changed: everything is stale
        entries = payload.get("entries")
        if isinstance(entries, dict):
            self.entries = entries
            self._loaded = entries

    def get(self, relative: str, content_hash: str,
            line_count: int) -> list[CachedHit] | None:
        entry = self.entries.get(relative)
        if not isinstance(entry, dict) or entry.get("sha") != content_hash:
            self.misses += 1
            return None
        raw_hits = entry.get("hits")
        if not isinstance(raw_hits, list) or len(raw_hits) > _MAX_HITS_PER_FILE:
            self.misses += 1
            return None
        hits = []
        for raw in raw_hits:
            hit = _valid_hit(raw, self.known_rules)
            if hit is None or hit[1] > line_count:
                self.misses += 1
                return None  # one bad entry poisons only its own file
            hits.append(hit)
        self.hits += 1
        return hits

    def put(self, relative: str, content_hash: str, hits: Sequence[CachedHit]) -> None:
        self.entries[relative] = {
            "sha": content_hash,
            "hits": [[rule, line, confidence, severity, has_fixer]
                     for rule, line, confidence, severity, has_fixer in hits],
        }

    def prune(self, keep: set[str]) -> None:
        self.entries = {p: e for p, e in self.entries.items() if p in keep}

    def save(self) -> None:
        """Atomically replace the cache file; silently give up on any error."""
        if self.entries == self._loaded:
            return
        payload = json.dumps(
            {"format": CACHE_FORMAT, "fingerprint": self.fingerprint,
             "entries": self.entries},
            separators=(",", ":"), sort_keys=True).encode("utf-8")
        temporary = None
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            try:
                os.chmod(self.path.parent, 0o700)
            except OSError:
                pass
            handle, temporary = tempfile.mkstemp(
                prefix=".scan-cache-", dir=self.path.parent)
            with os.fdopen(handle, "wb") as stream:
                stream.write(payload)
            try:
                os.chmod(temporary, 0o600)
            except OSError:
                pass
            os.replace(temporary, self.path)
            temporary = None
            self._loaded = self.entries
        except OSError:
            pass  # read-only home, full disk, races: the scan already succeeded
        finally:
            if temporary is not None:
                try:
                    os.unlink(temporary)
                except OSError:
                    pass


def hits_to_cached(hits: Sequence[Hit]) -> list[CachedHit]:
    return [(hit.rule, hit.line, hit.confidence, hit.severity, hit.fixer is not None)
            for hit in hits]


# -- parallel execution -------------------------------------------------------
#
# Workers return CachedHit tuples: fixers are closures and cannot cross a
# process boundary (and must not be cached, see above), so a parallel or
# cached finding carries has_fixer and the fixer is rebuilt lazily by
# re-analysing that one file when the human opens the finding.

# Below this, process startup costs more than the rules do. Windows spawns
# fresh interpreters, so its bar is higher.
_MIN_PARALLEL_FILES = 128 if sys.platform == "win32" else 32
_MIN_PARALLEL_BYTES = 128 * 1024
# Inputs are pickled to workers; past this the copies cost more memory
# than the parallelism is worth and the sequential path takes over.
_MAX_PARALLEL_BYTES = 512 * 1024 * 1024


def resolve_jobs(requested: int | None, env: Mapping[str, str] | None = None) -> int:
    """Worker count: explicit flag, then CODEGUARDIAN_JOBS, then the CPU count."""
    if requested is None:
        env = os.environ if env is None else env
        try:
            requested = int(env.get("CODEGUARDIAN_JOBS", ""))
        except ValueError:
            requested = None
    if requested is None:
        return min(8, os.cpu_count() or 1)
    return max(1, min(64, requested))


def _analyze_chunk(chunk: list[tuple[str, bytes]]) -> list[list[CachedHit]]:
    return [hits_to_cached(analyze(path, data)) for path, data in chunk]


def analyze_parallel(files: list[tuple[str, bytes]],
                     jobs: int) -> list[list[CachedHit]] | None:
    """CachedHit lists in input order, or None if parallelism is not viable.

    Deterministic: chunking depends only on the input list and results are
    reassembled by position, so findings and their order match a sequential
    scan exactly. Any pool failure (restricted sandbox, frozen binary
    without multiprocessing support, broken worker) returns None and the
    caller falls back to sequential analysis of the same files.
    """
    total = sum(len(data) for _, data in files)
    if jobs <= 1 or len(files) < _MIN_PARALLEL_FILES or total < _MIN_PARALLEL_BYTES \
            or total > _MAX_PARALLEL_BYTES:
        return None
    # Largest files first into the least-loaded bucket: balances workers
    # when one file dwarfs the rest, still a pure function of the input.
    buckets: list[list[tuple[int, str, bytes]]] = [[] for _ in range(jobs * 4)]
    loads = [0] * len(buckets)
    for index, (path, data) in sorted(
            enumerate(files), key=lambda item: (-len(item[1][1]), item[0])):
        bucket = min(range(len(buckets)), key=lambda i: (loads[i], i))
        buckets[bucket].append((index, path, data))
        loads[bucket] += len(data)
    chunks = [[(path, data) for _, path, data in bucket]
              for bucket in buckets if bucket]
    try:
        from concurrent.futures import ProcessPoolExecutor

        with ProcessPoolExecutor(max_workers=jobs) as pool:
            results = list(pool.map(_analyze_chunk, chunks))
    except Exception:  # pool unavailable/broken: sequential is always correct
        return None
    ordered: list[list[CachedHit]] = [[] for _ in files]
    for filled, chunk_results in zip(
            (b for b in buckets if b), results, strict=True):
        for (index, _, _), hits in zip(filled, chunk_results, strict=True):
            ordered[index] = hits
    return ordered
