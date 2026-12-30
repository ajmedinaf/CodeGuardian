import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "benchmarks"))

from cases import CASES  # noqa: E402
from run import measure  # noqa: E402

from codeguardian.rules import analyze  # noqa: E402


def test_corpus_cases_match_labels():
    for expected, code in CASES:
        found = tuple(hit.rule for hit in analyze("case.py", code.encode()))
        assert found == expected, code


def test_precision_and_recall_stay_perfect_on_corpus():
    for rule, (tp, fp, fn) in measure().items():
        assert fp == 0, rule
        assert fn == 0, rule
        assert tp > 0, rule
