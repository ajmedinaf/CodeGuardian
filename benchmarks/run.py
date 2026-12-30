"""Precision/recall of the built-in rules on the labelled corpus.

Usage: python benchmarks/run.py
"""

import collections
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from cases import CASES  # noqa: E402
from cases_agent import CASES_AGENT  # noqa: E402
from cases_infra import CASES_INFRA  # noqa: E402
from cases_more import CASES_MORE  # noqa: E402
from cases_web import CASES_WEB  # noqa: E402

from codeguardian.rules import analyze  # noqa: E402

# (path, expected rules, content) across every rule pack.
ALL_CASES = (
    [("case.py", list(expected), code) for expected, code in CASES]
    + [(path, list(expected), code) for path, expected, code in CASES_WEB]
    + [(path, list(expected), code) for path, expected, code in CASES_INFRA]
    + [(path, list(expected), code) for path, expected, code in CASES_AGENT]
    + [(path, list(expected), code) for path, expected, code in CASES_MORE]
)


def measure() -> dict[str, tuple[int, int, int]]:
    """rule -> (true positives, false positives, false negatives)"""
    counts: dict[str, list[int]] = collections.defaultdict(lambda: [0, 0, 0])
    for path, expected, code in ALL_CASES:
        found = [hit.rule for hit in analyze(path, code.encode())]
        for rule in set(expected) | set(found):
            counts[rule][0] += min(expected.count(rule), found.count(rule))
            counts[rule][1] += max(0, found.count(rule) - expected.count(rule))
            counts[rule][2] += max(0, expected.count(rule) - found.count(rule))
    return {rule: tuple(values) for rule, values in sorted(counts.items())}


def main() -> None:
    totals = [0, 0, 0]
    for rule, (tp, fp, fn) in measure().items():
        precision = tp / (tp + fp) if tp + fp else 1.0
        recall = tp / (tp + fn) if tp + fn else 1.0
        print(f"{rule:28} precision {precision:.2f}  recall {recall:.2f}  "
              f"(tp={tp} fp={fp} fn={fn})")
        for index, value in enumerate((tp, fp, fn)):
            totals[index] += value
    tp, fp, fn = totals
    print(f"{'TOTAL':28} precision {tp / (tp + fp):.2f}  recall {tp / (tp + fn):.2f}  "
          f"(tp={tp} fp={fp} fn={fn}, {len(ALL_CASES)} cases)")


if __name__ == "__main__":
    main()
