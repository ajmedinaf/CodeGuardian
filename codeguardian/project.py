"""One review session: findings, proposals and the human's decisions.

Nothing here writes to the project except accept() and undo().
"""

from __future__ import annotations

import difflib
import itertools
import threading
from collections.abc import Callable
from pathlib import Path
from typing import Any

from . import audit, models, runtime, scan_cache
from .ai import Assistant, activate
from .errors import GuardianError
from .files import digest, discover, read_source, redact, write_source
from .patches import apply_fix, check_patch, unified_diff
from .reports import load_report
from .rules import RULES, Fix, analyze
from .sandbox import Sandbox
from .scan_cache import CachedHit, ScanCache, analyze_parallel, hits_to_cached, resolve_jobs

_ORDER = {"high": 0, "medium": 1, "low": 2}
_RETAINED_CAP = 64 * 1024 * 1024  # uncached file bytes held between passes
_TEST_FOLDERS = {"test", "tests", "testing", "__tests__", "docs", "examples"}


def area_of(path: str) -> str:
    """"tests" for tests, docs and examples; "source" for the code that ships."""
    *folders, name = path.split("/")
    stem = name.rsplit(".", 1)[0]
    testing = (_TEST_FOLDERS & set(folders) or stem in {"tests", "conftest"}
               or stem.startswith("test_") or stem.endswith("_test"))
    return "tests" if testing else "source"


class Project:
    def __init__(self, root: Path, assistant: Assistant, report: Path | None = None,
                 sandbox: Sandbox | None = None, *, use_cache: bool = True,
                 cache_dir: Path | None = None, jobs: int | None = None):
        if not root.is_dir():
            if root.is_file():
                raise GuardianError(
                    f"{root} is a file, not a folder. Pass the folder that "
                    "contains it, e.g. `codeguardian " + str(root.parent) + "`.")
            raise GuardianError(
                f"Folder not found: {root}. Check the path, or pass a "
                "repository URL to clone and review it.")
        self.root = root.resolve()
        self.assistant = assistant
        self.sandbox = sandbox
        # Incremental scan cache (see scan_cache): findings for files whose
        # content hash is unchanged, invalidated by any rule/config change.
        # Opt out with use_cache=False, --no-cache or CODEGUARDIAN_NO_CACHE=1.
        self.jobs = resolve_jobs(jobs)
        self.cache_stats = {"hits": 0, "misses": 0}
        self._scan_cache: ScanCache | None = None
        if use_cache and not scan_cache.cache_disabled():
            directory = cache_dir if cache_dir is not None \
                else scan_cache.default_cache_dir()
            cache_file = scan_cache.cache_path(directory, self.root)
            # A cache inside the project would scan (and churn on) itself.
            if not cache_file.resolve().is_relative_to(self.root):
                self._scan_cache = ScanCache(
                    cache_file, scan_cache.rules_fingerprint(rules=RULES), RULES)
        self._imported = load_report(report, self.root) if report else []
        self._lock = threading.RLock()
        self._findings: dict[str, dict[str, Any]] = {}
        self._decided: dict[str, dict[str, Any]] = {}  # id -> finding with status accepted/rejected
        self._history: list[dict[str, Any]] = []  # accepted changes, newest last
        self._proposals: dict[str, dict[str, Any]] = {}
        self._anchors: list[tuple[dict[str, Any], str]] = []
        self._places: dict[str, tuple[str, int]] = {}  # id -> (identity, last line)
        self._serial = itertools.count()
        # path -> (file stamp, rows, content hash, cacheable hits or None)
        self._cache: dict[str, tuple[tuple[int, int, int, int],
                                     list[dict[str, Any]], str,
                                     list[CachedHit] | None]] = {}
        self._skipped: dict[str, str] = {}  # path -> why it could not be read
        self._activation: dict[str, Any] = {"status": "idle", "done": 0, "total": 0, "error": ""}
        for item in self._imported:
            try:
                lines = read_source(self.root, item["path"]).decode("utf-8").split("\n")
                self._anchors.append((item, lines[item["line"] - 1]))
            except (GuardianError, IndexError):
                continue
        self.scan()

    # -- findings -----------------------------------------------------------

    @staticmethod
    def _row(path: str, line: int, text: str, sha: str, rule: str, severity: str,
             title: str, message: str,
             fixer: Callable[[], Fix | None] | None,
             confidence: str = "high", has_fixer: bool = False) -> dict[str, Any]:
        return {
            "key": f"{rule}\0{path}\0{text.strip()}", "rule": rule, "severity": severity,
            "confidence": confidence,
            "title": title, "message": message, "path": path, "line": line,
            "snippet": redact(text.strip())[:200], "sha": sha, "fixer": fixer,
            # A cached/parallel finding has no fixer closure (they cannot be
            # stored or sent between processes); has_fixer says one exists
            # and propose() rebuilds it by re-analysing that single file.
            "has_fixer": has_fixer or fixer is not None,
        }

    def _rows_from_hits(
            self, path: str, lines: list[str], sha: str, hits: list[CachedHit],
            fixers: list[Callable[[], Fix | None] | None] | None = None,
    ) -> list[dict[str, Any]]:
        """Finding rows from (rule, line, confidence, severity, has_fixer)."""
        rows: list[dict[str, Any]] = []
        for index, (rule, line, confidence, severity, has_fixer) in enumerate(hits):
            if not 1 <= line <= len(lines):
                continue  # a rule must never crash the whole scan
            default_severity, title, message = RULES[rule]
            fixer = fixers[index] if fixers is not None else None
            rows.append(self._row(path, line, lines[line - 1], sha, rule,
                                  severity or default_severity, title, message, fixer,
                                  confidence, has_fixer))
        return rows

    def _collect(self) -> list[dict[str, Any]]:
        """Run the rules and relocate imported findings on the current files.

        Per file, cheapest first: the in-memory stamp cache, then the
        on-disk content-hash cache, then the rules -- in parallel across
        files when there is enough uncached work to justify processes.
        Rows are assembled in discovery order either way, so findings and
        their order are identical to a plain sequential scan.
        """
        listing_skipped: dict[str, str] = {}
        names, escaping = discover(self.root, listing_skipped)
        self.files_scanned = len(names)
        self._skipped = {p: why for p, why in self._skipped.items() if p in names}
        self._skipped.update(listing_skipped)
        rows_by_path: dict[str, list[dict[str, Any]]] = {}
        # (path, data or None, content hash, stamp). Data is retained only
        # up to a cap: holding every uncached file (and its split lines)
        # until the rules run would turn a 5,000-file scan into a memory
        # problem the sequential scan never had. Past the cap the file is
        # simply re-read when its turn comes; the page cache makes that
        # cheap, and the hash is recomputed so a mid-scan edit is honest.
        misses: list[tuple[str, bytes | None, str, tuple[int, int, int, int]]] = []
        retained = 0
        keep: set[str] = set()
        for path in names:
            try:
                info = (self.root / path).stat()
            except OSError:
                rows_by_path[path] = []
                continue
            stamp = (info.st_mtime_ns, info.st_ctime_ns, info.st_size, info.st_ino)
            cached = self._cache.get(path)
            if cached and cached[0] == stamp:
                rows_by_path[path] = cached[1]
                if cached[3] is not None:
                    keep.add(path)
                    if self._scan_cache is not None:
                        self._scan_cache.put(path, cached[2], cached[3])
                continue
            try:
                data = read_source(self.root, path)
            except GuardianError as exc:
                self._skipped[path] = str(exc)
                rows_by_path[path] = []
                self._cache[path] = (stamp, [], "", None)
                continue
            self._skipped.pop(path, None)
            lines = data.decode("utf-8").split("\n")
            sha = digest(data)
            hits = self._scan_cache.get(path, sha, len(lines)) \
                if self._scan_cache is not None else None
            if hits is not None:
                rows = self._rows_from_hits(path, lines, sha, hits)
                rows_by_path[path] = rows
                self._cache[path] = (stamp, rows, sha, hits)
                keep.add(path)
            else:
                retained += len(data)
                misses.append((path, data if retained <= _RETAINED_CAP else None,
                               sha, stamp))
        if misses:
            self._analyse_misses(misses, rows_by_path, keep)
        if self._scan_cache is not None:
            self._scan_cache.prune(keep)
            self._scan_cache.save()
            self.cache_stats = {"hits": self._scan_cache.hits,
                                "misses": self._scan_cache.misses}
        found = [dict(row) for path in names for row in rows_by_path[path]]
        for path in escaping:
            severity, title, message = RULES["agent/symlink-escape"]
            found.append(self._row(path, 1, path, "", "agent/symlink-escape",
                                   severity, title, message, None))
        anchor_data: dict[str, bytes | None] = {}
        for item, anchor in self._anchors:
            if item["path"] not in anchor_data:
                try:
                    anchor_data[item["path"]] = read_source(self.root, item["path"])
                except GuardianError:
                    anchor_data[item["path"]] = None
            anchor_bytes = anchor_data[item["path"]]
            if anchor_bytes is None:
                continue
            lines = anchor_bytes.decode("utf-8").split("\n")
            matches = [n for n, text in enumerate(lines, 1) if text == anchor]
            if matches:  # edits move lines; follow the one the report pointed at
                line = min(matches, key=lambda n: abs(n - item["line"]))
                found.append(self._row(
                    item["path"], line, anchor, digest(anchor_bytes), item["rule"],
                    item["severity"],
                    item["message"][:90] or item["rule"], item["message"], None))
        return found

    def _analyse_misses(
            self,
            misses: list[tuple[str, bytes | None, str, tuple[int, int, int, int]]],
            rows_by_path: dict[str, list[dict[str, Any]]], keep: set[str]) -> None:
        """Run the rules on cache misses, parallel when viable, else here."""
        ready: list[tuple[str, bytes, str, tuple[int, int, int, int]]] = []
        for path, data, sha, stamp in misses:
            if data is None:  # past the retained cap: re-read, re-hash
                try:
                    data = read_source(self.root, path)
                except GuardianError as exc:
                    self._skipped[path] = str(exc)
                    rows_by_path[path] = []
                    self._cache[path] = (stamp, [], "", None)
                    continue
                sha = digest(data)
            ready.append((path, data, sha, stamp))
        parallel = analyze_parallel(
            [(path, data) for path, data, _, _ in ready], self.jobs)
        for index, (path, data, sha, stamp) in enumerate(ready):
            if parallel is not None:
                hits, fixers = parallel[index], None
            else:
                analysed = analyze(path, data)
                hits = hits_to_cached(analysed)
                fixers = [hit.fixer for hit in analysed]
            lines = data.decode("utf-8").split("\n")
            rows = self._rows_from_hits(path, lines, sha, hits, fixers)
            rows_by_path[path] = rows
            self._cache[path] = (stamp, rows, sha, hits)
            keep.add(path)
            if self._scan_cache is not None:
                self._scan_cache.put(path, sha, hits)

    def scan(self) -> None:
        """Re-read the project, keeping each finding's id (and decision) stable."""
        with self._lock:
            found = self._collect()
            accepted = {i for i, f in self._decided.items() if f["status"] == "accepted"}
            # Identical lines share an identity, so pair them up by closeness.
            known: dict[str, list[tuple[str, int]]] = {}
            for fid, (key, line) in self._places.items():
                if fid not in accepted:
                    known.setdefault(key, []).append((fid, line))
            # Pair by closeness per identity. The naive all-pairs list is
            # quadratic in identical findings (a generated file with tens of
            # thousands of identical lines would hang the scan); sorting
            # both sides by line and matching neighbours is equivalent for
            # points on a line and stays linearithmic.
            ids: dict[int, str] = {}
            by_key: dict[str, list[int]] = {}
            for n, f in enumerate(found):
                if f["key"] in known:
                    by_key.setdefault(f["key"], []).append(n)
            for key, indexes in by_key.items():
                candidates = sorted(known[key], key=lambda pair: pair[1])
                indexes.sort(key=lambda n: found[n]["line"])
                # Nearest candidate, advancing a single pointer: both
                # sides are sorted by line, so this stays linear.
                cursor = 0
                for n in indexes:
                    if cursor >= len(candidates):
                        break
                    line = found[n]["line"]
                    while (cursor + 1 < len(candidates)
                           and abs(candidates[cursor + 1][1] - line)
                           < abs(candidates[cursor][1] - line)):
                        cursor += 1
                    ids[n] = candidates[cursor][0]
                    cursor += 1
            self._findings = {}
            for n, finding in enumerate(found):
                key = finding.pop("key")
                fid = ids.get(n) or digest(f"{key}\0{next(self._serial)}".encode())[:16]
                self._places[fid] = (key, finding["line"])
                self._findings[fid] = {"id": fid, **finding}
            self._proposals = {}

    def _moved(self, path: str, before: bytes, after: bytes) -> None:
        """Shift remembered line numbers after CodeGuardian edits a file."""
        matcher = difflib.SequenceMatcher(
            None, before.split(b"\n"), after.split(b"\n"), autojunk=False)
        blocks = matcher.get_opcodes()
        for fid, (key, line) in self._places.items():
            if key.split("\0")[1] != path:
                continue
            for tag, i1, i2, j1, j2 in blocks:
                if i1 <= line - 1 < i2:
                    offset = line - 1 - i1 if tag == "equal" else min(line - 1 - i1, j2 - j1)
                    self._places[fid] = (key, j1 + offset + 1)
                    break

    def _finding(self, fid: str) -> dict[str, Any]:
        finding = self._findings.get(fid)
        if finding is None:
            raise GuardianError("That finding is no longer there. Re-scan.")
        return finding

    @staticmethod
    def _public(finding: dict[str, Any], status: str) -> dict[str, Any]:
        return {k: v for k, v in finding.items()
                if k not in {"fixer", "sha", "has_fixer"}} | {
            "status": status, "area": area_of(finding["path"])}

    def state(self) -> dict[str, Any]:
        with self._lock:
            rows = [self._public(f, "open") for i, f in self._findings.items()
                    if i not in self._decided]
            rows += [self._public(f, f["status"]) for f in self._decided.values()]
            rows.sort(key=lambda f: (_ORDER.get(f["severity"], 1),
                                     _ORDER.get(str(f.get("confidence") or ""), 1),
                                     f["area"] != "source", f["path"], f["line"]))
            return {
                "project": self.root.name, "files": self.files_scanned, "findings": rows,
                "skipped": [{"path": p, "reason": why}
                            for p, why in sorted(self._skipped.items())[:50]],
                "ai": {"label": self.assistant.label, "external": self.assistant.external,
                       "available": self.assistant.provider != "none",
                       "local": self.assistant.tier_state(),
                       "activation": dict(self._activation)},
                "tests": self.sandbox is not None,
                "can_undo": self._history[-1]["id"] if self._history else None,
            }

    # -- proposals ----------------------------------------------------------

    def propose(self, fid: str, engine: str = "auto") -> dict[str, Any]:
        """Build (or return the cached) proposal. Never touches the project."""
        with self._lock:
            finding = dict(self._finding(fid))
            path = finding["path"]
            data = read_source(self.root, path)
            if digest(data) != finding["sha"]:  # rule fixes hold offsets from the scan
                self.scan()
                raise GuardianError("The file changed on disk. Open the finding again.")
            cached = self._proposals.get(fid)
            if cached and cached["base"] == digest(data) and engine == "auto":
                public: dict[str, Any] = cached["public"]
                return public
        fix = None
        if engine == "auto" and finding["fixer"]:
            fix = finding["fixer"]()
        elif engine == "auto" and finding.get("has_fixer"):
            # Cached/parallel finding: the fixer closure was never stored
            # (it can embed source text), so rebuild it from this one file.
            # The digest check above guarantees the content is unchanged.
            for hit in analyze(path, data):
                if hit.rule == finding["rule"] and hit.line == finding["line"] \
                        and hit.fixer:
                    fix = hit.fixer()
                    break
        source = "rule"
        if fix is None:
            source = "demo" if self.assistant.provider == "demo" else "ai"
            fix = self.assistant.propose(path, data, finding)  # slow: outside the lock
        after = apply_fix(path, data, fix)
        public = {
            "finding": fid, "digest": digest(data + b"\0" + after)[:24], "source": source,
            "explanation": fix.explanation, "diff": unified_diff(path, data, after),
            "checks": check_patch(path, data, after, finding["rule"]),
        }
        with self._lock:
            self._proposals[fid] = {"base": digest(data), "after": after, "public": public}
        return public

    def _shown(self, fid: str, shown: str) -> dict[str, Any]:
        proposal = self._proposals.get(fid)
        if not proposal or proposal["public"]["digest"] != shown:
            raise GuardianError("The proposal changed since you saw it. Review it again.")
        return proposal

    # -- decisions ----------------------------------------------------------

    def accept(self, fid: str, shown: str) -> None:
        """Apply exactly the diff the human saw, or nothing."""
        with self._lock:
            finding = self._finding(fid)
            proposal = self._shown(fid, shown)
            before = read_source(self.root, finding["path"])
            if digest(before) != proposal["base"]:
                self.scan()
                raise GuardianError("The file changed on disk. Review the new proposal.")
            write_source(self.root, finding["path"], proposal["after"])
            self._moved(finding["path"], before, proposal["after"])
            self._history.append({"id": fid, "path": finding["path"], "before": before,
                                  "after": proposal["after"]})
            self._decided[fid] = self._public(finding, "accepted") | {
                "diff": proposal["public"]["diff"]}
            audit.record(self.root, "accepted", finding)
            self.scan()

    def reject(self, *fids: str) -> None:
        """Dismiss findings. No file is written, so several can be dismissed at once."""
        with self._lock:
            chosen = [(fid, self._finding(fid)) for fid in fids if fid not in self._decided]
            for fid, finding in chosen:
                self._decided[fid] = self._public(finding, "rejected")
                audit.record(self.root, "rejected", finding)

    def undo(self, fid: str) -> None:
        with self._lock:
            decided = self._decided.get(fid)
            if decided is None:
                raise GuardianError("Nothing to undo")
            if decided["status"] == "accepted":
                change = self._history[-1]
                if change["id"] != fid:
                    raise GuardianError("Undo the most recent change first")
                if read_source(self.root, change["path"]) != change["after"]:
                    raise GuardianError("The file was edited afterwards, so it is left as is")
                write_source(self.root, change["path"], change["before"])
                self._moved(change["path"], change["after"], change["before"])
                self._history.pop()
            audit.record(self.root, "undone", decided)
            del self._decided[fid]
            self.scan()

    def activate_ai(self, tier_name: str = "") -> dict[str, Any]:
        """Start the one-click local model download in the background."""
        with self._lock:
            if self._activation["status"] == "downloading":
                return dict(self._activation)
            tier = models.TIERS.get(tier_name) or self.assistant.tier or models.recommend(
                models.detect_hardware())
            pending = (0 if models.downloaded(tier) else tier.size) \
                + runtime.download_size()
            self._activation = {"status": "downloading", "done": 0,
                                "total": pending, "error": "", "tier": tier.name}

        def progress(done: int, total: int) -> None:
            with self._lock:
                self._activation.update(done=done, total=total)

        def work() -> None:
            try:
                assistant = activate(tier, progress=progress)
                with self._lock:
                    self.assistant.close()
                    self.assistant = assistant
                    self._activation.update(status="ready", done=self._activation["total"])
            except GuardianError as exc:
                with self._lock:
                    self._activation.update(status="error", error=str(exc))
            except Exception as exc:  # never leave the UI stuck on "downloading"
                with self._lock:
                    self._activation.update(
                        status="error",
                        error=f"Activation failed ({type(exc).__name__}). "
                              "Check disk space and connection, then retry.")

        threading.Thread(target=work, daemon=True).start()
        return dict(self._activation)

    def run_tests(self, fid: str, shown: str) -> dict[str, Any]:
        if self.sandbox is None:
            raise GuardianError("Test sandbox is not configured")
        with self._lock:
            finding = self._finding(fid)
            proposal = self._shown(fid, shown)
            path, after = finding["path"], proposal["after"]
        return self.sandbox.check(self.root, path, after)
