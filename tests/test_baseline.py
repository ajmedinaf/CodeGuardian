import json

import pytest

from codeguardian.baseline import (
    BASELINE_FILENAME,
    Baseline,
    BaselineError,
    build_baseline,
    default_baseline_path,
    filter_findings,
    fingerprint,
    load_baseline,
    write_baseline,
)


def finding(**overrides):
    row = {
        "id": "abc123",
        "rule": "py/eval",
        "severity": "high",
        "confidence": "high",
        "title": "eval() runs any code it is given",
        "message": "If the text comes from a user, they can run commands.",
        "path": "app/main.py",
        "line": 10,
        "snippet": "x = eval(s)",
        "status": "open",
        "area": "source",
    }
    return row | overrides


def test_fingerprint_ignores_line_number_and_indentation():
    assert fingerprint(finding()) == fingerprint(finding(line=250))
    assert fingerprint(finding()) == fingerprint(finding(snippet="    x  =  eval(s)  "))
    assert fingerprint(finding()) == fingerprint(finding(path="./app/main.py"))
    assert fingerprint(finding()) == fingerprint(finding(path="app\\main.py"))


def test_fingerprint_changes_with_rule_file_or_line_text():
    base = fingerprint(finding())
    assert fingerprint(finding(rule="py/pickle")) != base
    assert fingerprint(finding(path="app/other.py")) != base
    assert fingerprint(finding(snippet="x = eval(other)")) != base


def test_known_finding_stays_known_after_lines_move():
    baseline = build_baseline([finding(line=10)])
    moved = [finding(line=99)]
    result = filter_findings(moved, baseline)
    assert result.summary == {"new": 0, "known": 1, "resolved": 0}
    assert result.known[0]["line"] == 99


def test_new_and_resolved_are_reported():
    baseline = build_baseline([finding(), finding(rule="py/pickle", snippet="y = pickle.loads(b)")])
    result = baseline.compare([finding(line=40), finding(snippet="z = eval(t)", line=41)])
    assert result.summary == {"new": 1, "known": 1, "resolved": 1}
    assert result.new[0]["snippet"] == "z = eval(t)"
    assert result.resolved[0]["rule"] == "py/pickle"
    assert result.resolved[0]["count"] == 1


def test_identical_copies_are_matched_by_count():
    baseline = build_baseline([finding(line=3), finding(line=7)])
    assert len(baseline) == 2
    assert baseline.entries[0]["count"] == 2
    assert baseline.entries[0]["line"] == 3  # informational: first occurrence

    three = [finding(line=n) for n in (20, 30, 40)]
    assert baseline.compare(three).summary == {"new": 1, "known": 2, "resolved": 0}
    one = [finding(line=20)]
    result = baseline.compare(one)
    assert result.summary == {"new": 0, "known": 1, "resolved": 1}
    assert result.resolved[0]["count"] == 1
    assert baseline.compare([]).summary == {"new": 0, "known": 0, "resolved": 2}


def test_decided_findings_are_not_baselined_or_compared():
    baseline = build_baseline([finding(status="rejected"), finding(status="accepted")])
    assert len(baseline) == 0
    assert baseline.compare([finding(status="rejected")]).summary == {
        "new": 0, "known": 0, "resolved": 0}
    # Findings without a status (raw scan rows) count as open.
    assert len(build_baseline([{k: v for k, v in finding().items() if k != "status"}])) == 1


def test_write_and_load_round_trip(tmp_path):
    path = default_baseline_path(tmp_path)
    assert path.name == BASELINE_FILENAME == ".codeguardian-baseline.json"
    written = write_baseline([finding(), finding(path="a.py", line=1)], path)
    document = json.loads(path.read_text())
    assert document["version"] == 1
    assert document["tool"] == "codeguardian"
    assert [entry["path"] for entry in document["entries"]] == ["a.py", "app/main.py"]
    loaded = load_baseline(path)
    assert loaded.entries == written.entries
    assert loaded.compare([finding(line=500)]).summary == {
        "new": 0, "known": 1, "resolved": 1}
    # Regenerating an unchanged baseline is a byte-identical no-op.
    before = path.read_bytes()
    write_baseline([finding(), finding(path="a.py", line=1)], path)
    assert path.read_bytes() == before


def test_baseline_never_stores_a_secret_from_the_snippet(tmp_path):
    secret = "-".join(["example", "not", "real", "value"])
    row = finding(rule="py/secret", snippet=f'password = "{secret}"')
    path = tmp_path / BASELINE_FILENAME
    write_baseline([row], path)
    assert secret not in path.read_text()
    # The redacted identity still matches the finding Project would report.
    redacted = finding(rule="py/secret", snippet='password = "***REDACTED***"')
    assert fingerprint(row) == fingerprint(redacted)


def test_missing_baseline_is_a_clear_error(tmp_path):
    with pytest.raises(BaselineError, match="not found"):
        load_baseline(tmp_path / BASELINE_FILENAME)
    with pytest.raises(BaselineError, match="not found"):
        Baseline.load(tmp_path)  # a folder is not a baseline file


@pytest.mark.parametrize("content", [
    "not json at all",
    "[1, 2, 3]",
    '{"version": 1}',
    '{"version": 1, "entries": {}}',
    '{"version": 1, "entries": [{"fingerprint": "xyz", "rule": "r", "path": "a.py"}]}',
    '{"version": 1, "entries": [{"fingerprint": "' + "a" * 64 + '", "path": "a.py"}]}',
    '{"version": 1, "entries": [{"fingerprint": "' + "a" * 64
    + '", "rule": "r", "path": "a.py", "count": 0}]}',
    '{"version": 1, "entries": [{"fingerprint": "' + "a" * 64
    + '", "rule": "r", "path": "a.py", "count": true}]}',
])
def test_corrupt_baseline_is_a_clear_error(tmp_path, content):
    path = tmp_path / BASELINE_FILENAME
    path.write_text(content)
    with pytest.raises(BaselineError):
        load_baseline(path)


def test_future_baseline_version_is_rejected_with_guidance(tmp_path):
    path = tmp_path / BASELINE_FILENAME
    path.write_text('{"version": 99, "entries": []}')
    with pytest.raises(BaselineError, match="Unsupported baseline version 99"):
        load_baseline(path)


def test_duplicate_fingerprints_are_corrupt(tmp_path):
    entry = {"fingerprint": "b" * 64, "rule": "py/eval", "path": "a.py", "count": 1}
    path = tmp_path / BASELINE_FILENAME
    path.write_text(json.dumps({"version": 1, "entries": [entry, entry]}))
    with pytest.raises(BaselineError, match="duplicate fingerprint"):
        load_baseline(path)


def test_empty_baseline_makes_everything_new(tmp_path):
    path = tmp_path / BASELINE_FILENAME
    write_baseline([], path)
    assert load_baseline(path).compare([finding()]).summary == {
        "new": 1, "known": 0, "resolved": 0}
