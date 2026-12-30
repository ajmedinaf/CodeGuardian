"""One review session: findings, proposals and the human's decisions.

Nothing here writes to the project except accept() and undo().
"""

from __future__ import annotations

import difflib
import itertools
import threading
from pathlib import Path

from . import audit, models, runtime
from .ai import Assistant, activate
from .errors import GuardianError
from .files import digest, escaping_symlinks, read_source, redact, source_files, write_source
from .patches import apply_fix, check_patch, unified_diff
from .reports import load_report
from .rules import RULES, analyze
from .sandbox import Sandbox

_ORDER = {"high": 0, "medium": 1, "low": 2}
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
                 sandbox: Sandbox | None = None):
        if not root.is_dir():
            raise GuardianError(f"Not a folder: {root}")
        self.root = root.resolve()
        self.assistant = assistant
        self.sandbox = sandbox
        self._imported = load_report(report, self.root) if report else []
        self._lock = threading.RLock()
        self._findings: dict[str, dict] = {}
        self._decided: dict[str, dict] = {}  # id -> finding with status accepted/rejected
        self._history: list[dict] = []  # accepted changes, newest last
        self._proposals: dict[str, dict] = {}
        self._anchors: list[tuple[dict, str]] = []
        self._places: dict[str, tuple[str, int]] = {}  # id -> (identity, last line)
        self._serial = itertools.count()
        self._cache: dict[str, tuple[tuple, list[dict]]] = {}  # path -> (file stamp, rows)
        self._skipped: dict[str, str] = {}  # path -> why it could not be read
        self._activation: dict = {"status": "idle", "done": 0, "total": 0, "error": ""}
        for item in self._imported:
            try:
                lines = read_source(self.root, item["path"]).decode("utf-8").split("\n")
                self._anchors.append((item, lines[item["line"] - 1]))
            except (GuardianError, IndexError):
                continue
        self.scan()

    # -- findings -----------------------------------------------------------

    @staticmethod
    def _row(path, line, text, sha, rule, severity, title, message, fixer,
             confidence="high") -> dict:
        return {
            "key": f"{rule}\0{path}\0{text.strip()}", "rule": rule, "severity": severity,
            "confidence": confidence,
            "title": title, "message": message, "path": path, "line": line,
            "snippet": redact(text.strip())[:200], "sha": sha, "fixer": fixer,
        }

    def _file_rows(self, path: str) -> list[dict]:
        """Rule findings for one file, re-analysed only when the file changed."""
        try:
            info = (self.root / path).stat()
        except OSError:
            return []
        stamp = (info.st_mtime_ns, info.st_size, info.st_ino)
        cached = self._cache.get(path)
        if cached and cached[0] == stamp:
            return cached[1]
        rows = []
        try:
            data = read_source(self.root, path)
        except GuardianError as exc:
            data = None
            self._skipped[path] = str(exc)
        if data is not None:
            self._skipped.pop(path, None)
            lines = data.decode("utf-8").split("\n")
            sha = digest(data)
            for hit in analyze(path, data):
                severity, title, message = RULES[hit.rule]
                rows.append(self._row(path, hit.line, lines[hit.line - 1], sha, hit.rule,
                                      hit.severity or severity, title, message, hit.fixer,
                                      hit.confidence))
        self._cache[path] = (stamp, rows)
        return rows

    def _collect(self) -> list[dict]:
        """Run the rules and relocate imported findings on the current files."""
        names = source_files(self.root)
        self.files_scanned = len(names)
        self._skipped = {p: why for p, why in self._skipped.items() if p in names}
        found = [dict(row) for path in names for row in self._file_rows(path)]
        for path in escaping_symlinks(self.root):
            severity, title, message = RULES["agent/symlink-escape"]
            found.append(self._row(path, 1, path, "", "agent/symlink-escape",
                                   severity, title, message, None))
        for item, anchor in self._anchors:
            try:
                data = read_source(self.root, item["path"])
            except GuardianError:
                continue
            lines = data.decode("utf-8").split("\n")
            matches = [n for n, text in enumerate(lines, 1) if text == anchor]
            if matches:  # edits move lines; follow the one the report pointed at
                line = min(matches, key=lambda n: abs(n - item["line"]))
                found.append(self._row(
                    item["path"], line, anchor, digest(data), item["rule"], item["severity"],
                    item["message"][:90] or item["rule"], item["message"], None))
        return found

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
            pairs = sorted(
                (abs(line - f["line"]), n, fid)
                for n, f in enumerate(found)
                for fid, line in known.get(f["key"], ()))
            ids: dict[int, str] = {}
            used: set[str] = set()
            for _, n, fid in pairs:
                if n not in ids and fid not in used:
                    ids[n] = fid
                    used.add(fid)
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

    def _finding(self, fid: str) -> dict:
        finding = self._findings.get(fid)
        if finding is None:
            raise GuardianError("That finding is no longer there. Re-scan.")
        return finding

    @staticmethod
    def _public(finding: dict, status: str) -> dict:
        return {k: v for k, v in finding.items() if k not in {"fixer", "sha"}} | {
            "status": status, "area": area_of(finding["path"])}

    def state(self) -> dict:
        with self._lock:
            rows = [self._public(f, "open") for i, f in self._findings.items()
                    if i not in self._decided]
            rows += [self._public(f, f["status"]) for f in self._decided.values()]
            rows.sort(key=lambda f: (_ORDER[f["severity"]],
                                     _ORDER.get(f.get("confidence"), 1),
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

    def propose(self, fid: str, engine: str = "auto") -> dict:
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
                return cached["public"]
        fix = None
        if engine == "auto" and finding["fixer"]:
            fix = finding["fixer"]()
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

    def _shown(self, fid: str, shown: str) -> dict:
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

    def activate_ai(self, tier_name: str = "") -> dict:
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

        def work() -> None:
            try:
                assistant = activate(
                    tier, progress=lambda done, total: self._activation.update(
                        done=done, total=total))
                with self._lock:
                    self.assistant.close()
                    self.assistant = assistant
                    self._activation.update(status="ready", done=self._activation["total"])
            except GuardianError as exc:
                self._activation.update(status="error", error=str(exc))

        threading.Thread(target=work, daemon=True).start()
        return dict(self._activation)

    def run_tests(self, fid: str, shown: str) -> dict:
        if self.sandbox is None:
            raise GuardianError("Test sandbox is not configured")
        with self._lock:
            finding = self._finding(fid)
            proposal = self._shown(fid, shown)
            path, after = finding["path"], proposal["after"]
        return self.sandbox.check(self.root, path, after)
