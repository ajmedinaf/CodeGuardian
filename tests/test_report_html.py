"""Standalone HTML report: content, grouping, and XSS-proofing.

The report embeds content from the scanned repository, which may be
malicious, so escaping is tested on every field that reaches the page.
"""

from datetime import UTC, datetime

from codeguardian import __version__, audit
from codeguardian.report_html import (
    load_audit_entries,
    render_html_report,
    render_state_html_report,
    write_html_report,
    write_state_html_report,
)

WHEN = datetime(2026, 12, 30, 21, 0, tzinfo=UTC)


def finding(**overrides):
    row = {
        "id": "abc123", "rule": "py/eval", "severity": "high", "confidence": "high",
        "title": "eval() runs any code it is given",
        "message": "If the text comes from a user, they can run commands.",
        "path": "app.py", "line": 3, "snippet": "eval(request.args['x'])",
        "status": "open", "area": "source",
    }
    return row | overrides


def test_report_is_standalone_and_printable():
    page = render_html_report([finding()], project_name="shop", generated_at=WHEN)
    assert page.startswith("<!DOCTYPE html>")
    assert "<style>" in page and "@media print" in page and "@page" in page
    assert "Content-Security-Policy" in page and "default-src 'none'" in page
    # No scripts and no external resources of any kind.
    assert "<script" not in page
    assert "http://" not in page and "https://" not in page
    assert "<link" not in page and "src=" not in page and "href=" not in page
    assert "CodeGuardian report — shop" in page
    assert "2026-12-30 21:00 UTC" in page
    assert f"CodeGuardian\n{__version__}" in page or f"CodeGuardian {__version__}" in page


def test_summary_counts_by_severity_confidence_and_status():
    rows = [
        finding(),
        finding(rule="py/weak-hash", severity="medium", confidence="medium",
                status="rejected", path="b.py", line=1),
        finding(rule="py/bare-except", severity="low", confidence="low",
                status="accepted", path="c.py", line=2),
        finding(rule="py/pickle", severity="high", confidence="low",
                status="open", path="d.py", line=4),
    ]
    page = render_html_report(rows, files_scanned=42,
                              skipped=[{"path": "big.py", "reason": "too large"}],
                              generated_at=WHEN)
    assert "<b>4</b><span>Findings</span>" in page
    assert "<b>2</b><span>Open</span>" in page
    assert "<b>1</b><span>Accepted</span>" in page
    assert "<b>1</b><span>Rejected</span>" in page
    assert "<b>42</b><span>Files scanned</span>" in page
    assert "<b>1</b><span>Files skipped</span>" in page
    # Level table: 2 high severity / 1 high confidence, 1 low / 2 low.
    assert '<span class="badge sev-high">High</span></td><td>2</td><td>1</td>' in page
    assert '<span class="badge sev-low">Low</span></td><td>1</td><td>2</td>' in page
    assert "Skipped files (1)" in page and "big.py" in page and "too large" in page


def test_findings_grouped_by_severity_and_sorted_within_group():
    rows = [
        finding(rule="py/bare-except", severity="low", title="Bare except",
                path="z.py", line=9),
        finding(rule="py/pickle", title="pickle.loads on data", path="b.py", line=2),
        finding(path="a.py", line=7),
        finding(path="a.py", line=1, rule="py/os-system", title="Shell command"),
        finding(rule="py/weak-hash", severity="medium", title="Weak hash",
                path="m.py", line=5),
    ]
    page = render_html_report(rows, generated_at=WHEN)
    headings = [page.index(f">{label}</span>") for label in ("High", "Medium", "Low")]
    assert headings == sorted(headings)
    assert "High</span> 3 findings" in page
    # Within the high group: a.py:1, a.py:7, then b.py:2.
    assert page.index("a.py:1") < page.index("a.py:7") < page.index("b.py:2")
    assert "eval() runs any code" in page
    assert "py/eval" in page and "If the text comes from a user" in page
    assert "eval(request.args" in page  # evidence snippet
    assert '<span class="badge st-open">Open</span>' in page


def test_decisions_derived_from_status_and_diff_shown():
    rows = [
        finding(status="accepted", diff="-eval(x)\n+ast.literal_eval(x)"),
        finding(rule="py/pickle", status="rejected", path="b.py"),
        finding(rule="py/weak-hash", severity="medium", path="c.py"),
    ]
    page = render_html_report(rows, generated_at=WHEN)
    assert "Decisions and audit trail" in page
    assert "Decisions in this review" in page
    assert "ast.literal_eval(x)" in page
    decisions = page.split("Decisions in this review")[1]
    assert "py/eval" in decisions and "py/pickle" in decisions
    assert "py/weak-hash" not in decisions  # still open: not a decision


def test_audit_trail_and_verification_rendered(tmp_path):
    audit.record(tmp_path, "accepted",
                 {"rule": "py/eval", "path": "app.py", "line": 3,
                  "severity": "high", "sha": "abc"})
    entries = load_audit_entries(tmp_path)
    assert len(entries) == 1
    page = render_html_report([finding(status="accepted")],
                              audit_entries=entries,
                              audit_verification=audit.verify(tmp_path),
                              generated_at=WHEN)
    assert "Recorded decisions (hash-chained log)" in page
    assert "Audit chain intact" in page and "1 recorded decisions" in page
    assert entries[0]["hash"] in page

    broken = render_html_report([], audit_verification=(False, 1, "line 2 was modified"),
                                generated_at=WHEN)
    assert "Audit chain broken" in broken and "line 2 was modified" in broken
    assert load_audit_entries(tmp_path / "nowhere") == []


def test_empty_report_is_honest():
    page = render_html_report([], files_scanned=3, generated_at=WHEN)
    assert "<b>0</b><span>Findings</span>" in page
    assert "No findings" in page and "not that the code is free of problems" in page
    assert "Decisions and audit trail" not in page
    assert "What this report does not prove" in page
    assert "false positives" in page and "not signed" in page


def test_every_repo_controlled_field_is_escaped():
    payload = '<script>alert("xss")</script>'
    attr_payload = '"><img src=x onerror=alert(1)>'
    rows = [finding(
        rule=payload, title=payload, message=attr_payload, path=f"{payload}.py",
        snippet=f"eval('{payload}')", diff=payload, area=payload,
        severity=payload, confidence=attr_payload, status=payload,
    )]
    page = render_html_report(
        rows, project_name=payload, generated_at=payload, version=attr_payload,
        skipped=[{"path": payload, "reason": attr_payload}],
        decisions=[{"status": payload, "rule": payload, "path": payload, "line": 1}],
        audit_entries=[{"time": payload, "event": payload, "rule": payload,
                        "path": payload, "line": 1, "severity": payload,
                        "hash": attr_payload}],
        audit_verification=(False, 0, payload),
    )
    assert "<script" not in page
    assert "<img" not in page
    assert "onerror=alert(1)>" not in page
    assert "&lt;script&gt;" in page
    assert "&quot;&gt;&lt;img" in page
    # Unknown severity/confidence/status fall into the "Other" group
    # instead of reaching a class name.
    assert 'class="badge sev-other">Other</span> 1 finding' in page
    assert 'class="badge st-other">' in page


def test_malformed_findings_do_not_crash():
    rows = [
        {},
        {"rule": None, "severity": "HIGH", "confidence": None, "path": None,
         "line": "3", "status": "Accepted", "title": 42, "message": None},
        "not a dict",
        None,
    ]
    page = render_html_report(rows, files_scanned=-1, generated_at=WHEN)
    assert "<b>2</b><span>Findings</span>" in page  # non-dicts dropped
    assert "Files scanned" not in page  # invalid count omitted
    assert "(unknown file)" in page
    assert '<span class="badge st-accepted">Accepted</span>' in page


def test_long_fields_are_truncated_and_marked():
    page = render_html_report(
        [finding(message="x" * 50_000, snippet="y" * 50_000)], generated_at=WHEN)
    assert "… [truncated]" in page
    assert "x" * 5_000 not in page and "y" * 5_000 not in page


def test_state_adapter_and_writers(tmp_path):
    state = {
        "project": "shop", "files": 7, "findings": [finding()],
        "skipped": [{"path": "vendor.js", "reason": "binary"}],
    }
    page = render_state_html_report(state, generated_at=WHEN)
    assert "CodeGuardian report — shop" in page
    assert "<b>7</b><span>Files scanned</span>" in page
    assert "vendor.js" in page

    target = write_state_html_report(tmp_path / "out" / "report.html", state,
                                     generated_at=WHEN)
    assert target.read_text(encoding="utf-8") == page

    other = write_html_report(tmp_path / "plain.html", [finding()],
                              project_name="shop", generated_at=WHEN)
    assert "CodeGuardian report — shop" in other.read_text(encoding="utf-8")


def test_render_is_deterministic_for_fixed_inputs():
    rows = [finding(), finding(rule="py/pickle", path="b.py", status="rejected")]
    first = render_html_report(rows, project_name="shop", generated_at=WHEN)
    second = render_html_report(list(rows), project_name="shop", generated_at=WHEN)
    assert first == second
