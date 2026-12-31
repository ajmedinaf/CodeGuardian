"""Shared scaffolding for the text-scanning rule packs.

rules_web (JS/TS, Go, PHP, Ruby, C/C++, Python extras) and rules_more
(C#, Java) mask comments and string contents before matching, but their
masking differs per language family, so each keeps its own ``_views``.
What they share lives here: blanking a span, line lookup, and the scanned
file object rules match against (call parsing, statement bounds, hits,
byte offsets for fixes). rules_agent reuses ``line_of``.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator

from .rules import Fix, Hit


def blank(chars: list[str], start: int, end: int) -> None:
    """Replace chars[start:end] with spaces, keeping newlines (offsets hold)."""
    for i in range(start, min(end, len(chars))):
        if chars[i] != "\n":
            chars[i] = " "


def line_of(text: str, pos: int) -> int:
    """1-based line number of char offset `pos` in `text`."""
    return text.count("\n", 0, pos) + 1


class ScannedFile:
    """One file decoded and masked by the pack's ``views`` function.

    ``plain`` has comments blanked but string literals intact (rules that
    must read a literal); ``masked`` blanks string contents too, keeping
    interpolations visible. Both preserve length, so offsets map straight
    back to ``text``.
    """

    def __init__(self, data: bytes, lang: str,
                 views: Callable[[str, str], tuple[str, str]]):
        self.lang = lang
        self.text = data.decode("utf-8", "replace")
        self.plain, self.masked = views(self.text, lang)
        self.hits: list[Hit] = []
        self._byte_at: list[int] | None = None

    @property
    def byte_at(self) -> list[int]:
        """Char index -> byte offset in the original data (for Fix spans)."""
        if self._byte_at is None:
            if self.text.isascii():
                self._byte_at = list(range(len(self.text) + 1))
            else:
                offsets = [0] * (len(self.text) + 1)
                total = 0
                for idx, ch in enumerate(self.text):
                    offsets[idx] = total
                    total += len(ch.encode("utf-8", "replace"))
                offsets[len(self.text)] = total
                self._byte_at = offsets
        return self._byte_at

    def line(self, pos: int) -> int:
        return line_of(self.text, pos)

    def add(self, rule: str, pos: int, confidence: str = "high",
            severity: str | None = None, fix: Fix | None = None) -> None:
        fixer = (lambda fix=fix: fix) if fix is not None else None
        self.hits.append(Hit(rule, self.line(pos), fixer, confidence, severity))

    def make_fix(self, spans: list[tuple[int, int, str]], explanation: str) -> Fix:
        return Fix([(self.byte_at[s], self.byte_at[e], new) for s, e, new in spans],
                   explanation)

    def call_args(self, open_paren: int) -> tuple[list[tuple[int, int]], int] | None:
        """Top-level argument spans for the '(' at open_paren, and its close."""
        text, depth, start = self.masked, 0, open_paren + 1
        args: list[tuple[int, int]] = []
        i = open_paren
        while i < len(text):
            c = text[i]
            if c in "([{":
                depth += 1
            elif c in ")]}":
                depth -= 1
                if depth == 0:
                    if text[start:i].strip() or args:
                        args.append((start, i))
                    return args, i
            elif c == "," and depth == 1:
                args.append((start, i))
                start = i + 1
            i += 1
        return None

    def calls(self, pattern: str) -> Iterator[tuple[re.Match[str], list[tuple[int, int]], int]]:
        """Yield (match, arg_spans, close_paren) for calls matching pattern.

        The pattern must end at the call name; the '(' may follow whitespace.
        """
        for m in re.finditer(pattern, self.masked):
            paren = re.compile(r"\s*\(").match(self.masked, m.end())
            if not paren:
                continue
            parsed = self.call_args(paren.end() - 1)
            if parsed:
                yield m, parsed[0], parsed[1]

    def arg(self, span: tuple[int, int]) -> str:
        return self.masked[span[0]:span[1]]

    def statement(self, pos: int) -> tuple[int, int]:
        """Rough statement bounds around pos (for context checks)."""
        start = max(self.masked.rfind(";", 0, pos), self.masked.rfind("\n", 0, pos)) + 1
        ends = [e for e in (self.masked.find(";", pos), self.masked.find("\n", pos))
                if e >= 0]
        return start, min(ends) if ends else len(self.masked)
