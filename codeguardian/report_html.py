"""Standalone, printable HTML report for a CodeGuardian review.

One self-contained file: embedded CSS, no JavaScript, no external
resources, and a restrictive Content-Security-Policy meta tag. Print it
from any browser ("Save as PDF") to get a PDF; the project deliberately
has zero runtime dependencies, so no PDF library is bundled.

Security: a report embeds content from the scanned repository (file
names, code snippets, imported messages, diffs), which may be actively
malicious. Every value that comes from a finding, a decision or the
audit log is HTML-escaped before interpolation, enum-like values
(severity, confidence, status) are normalised against an allowlist
before they reach a class name, and the CSP forbids scripts outright.
Treat the generated file as sensitive anyway: snippets may show code
from the reviewed project.

Typical use from the CLI / server (the coordinator wires this up)::

    from .report_html import load_audit_entries, write_state_html_report

    write_state_html_report(
        "codeguardian-report.html", project.state(),
        audit_entries=load_audit_entries(project.root),
        audit_verification=audit.verify(project.root),
    )
"""

from __future__ import annotations

import html
import json
from collections import Counter
from collections.abc import Iterable, Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from . import __version__, audit

__all__ = [
    "load_audit_entries",
    "render_html_report",
    "render_state_html_report",
    "write_html_report",
    "write_state_html_report",
]

_SEVERITIES = ("high", "medium", "low")
_CONFIDENCES = ("high", "medium", "low")
_STATUSES = ("open", "accepted", "rejected")
_SEVERITY_LABEL = {"high": "High", "medium": "Medium", "low": "Low", "other": "Other"}
_STATUS_LABEL = {"open": "Open", "accepted": "Accepted", "rejected": "Rejected"}
_EVENT_LABEL = {"accepted": "Accepted", "rejected": "Rejected", "undone": "Undone"}

# Caps keep a hostile or broken repository from producing a gigantic
# report; truncation is always marked in the output.
_MAX_TEXT = 2_000        # titles, messages, reasons
_MAX_NAME = 500          # paths, rule ids, project name
_MAX_SNIPPET = 1_000
_MAX_DIFF = 8_000
_MAX_HASH = 128


# Bidi overrides/isolates can visually reorder a path or title in the
# report (Trojan Source style); they have no legitimate use in a finding.
_BIDI = dict.fromkeys([*range(0x202A, 0x202F), *range(0x2066, 0x206A)], None)


def _esc(value: Any, limit: int = _MAX_TEXT) -> str:
    """Escape any repo-controlled value for HTML text/attribute use."""
    text = "" if value is None else str(value).translate(_BIDI)
    if len(text) > limit:
        text = text[:limit] + "… [truncated]"
    return html.escape(text, quote=True)


def _norm(value: Any, allowed: tuple[str, ...]) -> str:
    text = str(value or "").strip().lower()
    return text if text in allowed else "other"


def _line(value: Any) -> int | None:
    return value if type(value) is int and value > 0 else None


def _location(row: Mapping[str, Any]) -> str:
    path = _esc(row.get("path") or "(unknown file)", _MAX_NAME)
    line = _line(row.get("line"))
    return f"{path}:{line}" if line else path


def _when(value: datetime | str | None) -> str:
    if isinstance(value, datetime):
        moment = value if value.tzinfo else value.replace(tzinfo=UTC)
        return moment.astimezone(UTC).strftime("%Y-%m-%d %H:%M UTC")
    if value:
        return _esc(value, _MAX_NAME)
    return datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC")


def _epoch(value: Any) -> str:
    if type(value) in (int, float):
        try:
            return datetime.fromtimestamp(value, UTC).strftime("%Y-%m-%d %H:%M UTC")
        except (OverflowError, OSError, ValueError):
            pass
    return _esc(value, _MAX_NAME) if value not in (None, "") else "—"


_CSS = """
:root{color-scheme:light}
*{box-sizing:border-box}
body{margin:0;font:15px/1.55 -apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;
color:#1a1d21;background:#f4f5f7}
main{max-width:1080px;margin:0 auto;padding:32px 24px 48px}
header,section,footer{background:#fff;border:1px solid #dfe3e8;border-radius:10px;
padding:24px 28px;margin-bottom:20px}
h1{font-size:26px;margin:0 0 4px}
h2{font-size:19px;margin:0 0 14px;border-bottom:2px solid #eceff3;padding-bottom:8px}
h3{font-size:16px;margin:22px 0 10px}
.meta{color:#5a6470;margin:0}
.cards{display:flex;flex-wrap:wrap;gap:12px;margin:16px 0}
.card{flex:1 1 140px;border:1px solid #dfe3e8;border-radius:8px;padding:12px 16px}
.card b{display:block;font-size:26px;line-height:1.2}
.card span{color:#5a6470;font-size:13px}
table{border-collapse:collapse;width:100%;margin:8px 0 4px}
th,td{text-align:left;vertical-align:top;padding:8px 10px;border-bottom:1px solid #eceff3}
th{font-size:12px;text-transform:uppercase;letter-spacing:.04em;color:#5a6470}
code{font:13px/1.45 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;
background:#f4f5f7;border-radius:4px;padding:1px 5px;word-break:break-all}
pre{background:#f4f5f7;border-radius:6px;padding:10px 12px;overflow-x:auto;
font:13px/1.45 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;white-space:pre-wrap;
word-break:break-word;margin:8px 0 0}
.badge{display:inline-block;border-radius:999px;padding:1px 10px;font-size:12.5px;
font-weight:600;white-space:nowrap}
.sev-high{background:#fde8e8;color:#9b1c1c}.sev-medium{background:#fdf0d5;color:#8a5a00}
.sev-low{background:#e8eefc;color:#274690}.sev-other{background:#eceff3;color:#3d454f}
.st-open{background:#eceff3;color:#3d454f}.st-accepted{background:#e2f4e5;color:#17652c}
.st-rejected{background:#fde8e8;color:#9b1c1c}.st-other{background:#eceff3;color:#3d454f}
.title{font-weight:600}
.rule{color:#5a6470;font-size:13px}
.loc{white-space:nowrap}
.hash{font-size:11.5px;color:#5a6470}
.empty{color:#5a6470}
.ok{color:#17652c;font-weight:600}.bad{color:#9b1c1c;font-weight:600}
footer{color:#5a6470;font-size:13.5px}
footer ul{margin:8px 0 0;padding-left:20px}
@media print{
  @page{margin:16mm 14mm}
  body{background:#fff}
  main{max-width:none;padding:0}
  header,section,footer{border:none;border-radius:0;padding:0 0 18px;margin:0}
  h2,h3{break-after:avoid}
  tr{break-inside:avoid}
  thead{display:table-header-group}
  a{color:inherit;text-decoration:none}
}
"""


def _summary(findings: list[Mapping[str, Any]], files_scanned: int | None,
             skipped: list[Mapping[str, Any]]) -> str:
    by_severity = Counter(_norm(f.get("severity"), _SEVERITIES) for f in findings)
    by_confidence = Counter(_norm(f.get("confidence"), _CONFIDENCES) for f in findings)
    by_status = Counter(_norm(f.get("status"), _STATUSES) for f in findings)
    cards = [("Findings", len(findings)), ("Open", by_status["open"]),
             ("Accepted", by_status["accepted"]), ("Rejected", by_status["rejected"])]
    if by_status["other"]:
        cards.append(("Other status", by_status["other"]))
    if files_scanned is not None:
        cards.append(("Files scanned", files_scanned))
    cards.append(("Files skipped", len(skipped)))
    card_html = "".join(
        f'<div class="card"><b>{count}</b><span>{label}</span></div>'
        for label, count in cards)
    rows = []
    for key in (*_SEVERITIES, "other"):
        if by_severity[key] or by_confidence[key] or key != "other":
            rows.append(
                f'<tr><td><span class="badge sev-{key}">{_SEVERITY_LABEL[key]}</span></td>'
                f"<td>{by_severity[key]}</td><td>{by_confidence[key]}</td></tr>")
    return f"""<section><h2>Executive summary</h2>
<div class="cards">{card_html}</div>
<table><thead><tr><th>Level</th><th>Findings by severity</th>
<th>Findings by confidence</th></tr></thead>
<tbody>{''.join(rows)}</tbody></table>
<p class="meta">Confidence is the rule's own certainty (tainted or certain
data flow = high; unknown origin = medium; no external source found = low),
not a probability that the finding is exploitable.</p></section>"""


def _finding_row(finding: Mapping[str, Any]) -> str:
    status = _norm(finding.get("status"), _STATUSES)
    status_label = _STATUS_LABEL.get(status, _esc(finding.get("status") or "unknown", 100))
    confidence = _norm(finding.get("confidence"), _CONFIDENCES)
    confidence_label = (_SEVERITY_LABEL[confidence] if confidence != "other"
                        else _esc(finding.get("confidence") or "unknown", 100))
    area = finding.get("area")
    area_html = f' <span class="rule">({_esc(area, 100)})</span>' if area else ""
    snippet = finding.get("snippet")
    snippet_html = (f"<pre>{_esc(snippet, _MAX_SNIPPET)}</pre>" if snippet else "")
    diff = finding.get("diff")
    diff_html = (f'<pre>{_esc(diff, _MAX_DIFF)}</pre>' if diff else "")
    return f"""<tr>
<td><span class="title">{_esc(finding.get("title") or finding.get("rule") or "Finding")}</span><br>
<span class="rule"><code>{_esc(finding.get("rule") or "unknown rule", _MAX_NAME)}</code></span></td>
<td class="loc"><code>{_location(finding)}</code>{area_html}</td>
<td>{confidence_label}</td>
<td><span class="badge st-{status}">{status_label}</span></td>
<td>{_esc(finding.get("message"))}{snippet_html}{diff_html}</td></tr>"""


def _findings_section(findings: list[Mapping[str, Any]]) -> str:
    if not findings:
        return ('<section><h2>Findings</h2><p class="empty">No findings. '
                "That means the rules found nothing in the scanned files — "
                "not that the code is free of problems.</p></section>")
    parts = ["<section><h2>Findings by severity</h2>"]
    for key in (*_SEVERITIES, "other"):
        group = [f for f in findings if _norm(f.get("severity"), _SEVERITIES) == key]
        if not group:
            continue
        group.sort(key=lambda f: (str(f.get("path") or ""), _line(f.get("line")) or 0,
                                  str(f.get("rule") or "")))
        label = _SEVERITY_LABEL[key]
        noun = "finding" if len(group) == 1 else "findings"
        parts.append(f'<h3><span class="badge sev-{key}">{label}</span> '
                     f"{len(group)} {noun}</h3>")
        parts.append(
            "<table><thead><tr><th>Rule</th><th>Location</th><th>Confidence</th>"
            "<th>Status</th><th>Why it matters / evidence</th></tr></thead><tbody>"
            + "".join(_finding_row(f) for f in group) + "</tbody></table>")
    parts.append("</section>")
    return "".join(parts)


def _skipped_section(skipped: list[Mapping[str, Any]]) -> str:
    if not skipped:
        return ""
    rows = "".join(
        f'<tr><td><code>{_esc(item.get("path") or "(unknown file)", _MAX_NAME)}</code></td>'
        f"<td>{_esc(item.get('reason'))}</td></tr>"
        for item in skipped)
    return (f"<section><h2>Skipped files ({len(skipped)})</h2>"
            "<p class=\"meta\">These files were not analysed, so nothing in "
            "this report says anything about them.</p>"
            f"<table><thead><tr><th>File</th><th>Reason</th></tr></thead>"
            f"<tbody>{rows}</tbody></table></section>")


def _decisions_section(decisions: list[Mapping[str, Any]],
                       audit_entries: list[Mapping[str, Any]],
                       verification: tuple[bool, int, str] | Mapping[str, Any] | None) -> str:
    if not decisions and not audit_entries and verification is None:
        return ""
    parts = ["<section><h2>Decisions and audit trail</h2>"]
    if decisions:
        rows = []
        for item in decisions:
            status = _norm(item.get("status") or item.get("event"), _STATUSES)
            label = _STATUS_LABEL.get(
                status, _esc(item.get("status") or item.get("event") or "unknown", 100))
            rows.append(
                f'<tr><td><span class="badge st-{status}">{label}</span></td>'
                f'<td><code>{_esc(item.get("rule") or "unknown rule", _MAX_NAME)}</code></td>'
                f'<td class="loc"><code>{_location(item)}</code></td></tr>')
        parts.append("<h3>Decisions in this review</h3>"
                     "<table><thead><tr><th>Decision</th><th>Rule</th>"
                     f"<th>Location</th></tr></thead><tbody>{''.join(rows)}</tbody></table>")
    if verification is not None:
        if isinstance(verification, Mapping):
            ok = bool(verification.get("ok"))
            raw_count = verification.get("entries", verification.get("count", 0))
            problem = verification.get("problem", "")
        else:
            ok, raw_count, problem = verification
        # Interpolated unescaped below, so it must be a plain integer.
        count = raw_count if type(raw_count) is int and raw_count >= 0 else 0
        if ok:
            verdict = (f'<span class="ok">Audit chain intact</span> '
                       f"({count} recorded decisions).")
        else:
            verdict = (f'<span class="bad">Audit chain broken</span> after '
                       f"{count} entries: {_esc(problem)}")
        parts.append(f"<p>{verdict}</p>")
    if audit_entries:
        rows = []
        for entry in audit_entries:
            event = str(entry.get("event") or "").strip().lower()
            label = _EVENT_LABEL.get(event, _esc(entry.get("event") or "unknown", 100))
            severity = _norm(entry.get("severity"), _SEVERITIES)
            rows.append(
                f"<tr><td>{_epoch(entry.get('time'))}</td><td>{label}</td>"
                f'<td><code>{_esc(entry.get("rule") or "unknown rule", _MAX_NAME)}</code></td>'
                f'<td class="loc"><code>{_location(entry)}</code></td>'
                f'<td><span class="badge sev-{severity}">'
                f"{_SEVERITY_LABEL[severity]}</span></td>"
                f'<td><code class="hash">{_esc(entry.get("hash"), _MAX_HASH)}</code></td></tr>')
        parts.append("<h3>Recorded decisions (hash-chained log)</h3>"
                     "<table><thead><tr><th>Time</th><th>Event</th><th>Rule</th>"
                     "<th>Location</th><th>Severity</th><th>Entry hash</th></tr></thead>"
                     f"<tbody>{''.join(rows)}</tbody></table>")
    parts.append("</section>")
    return "".join(parts)


_FOOTER = """<footer><h2>What this report does not prove</h2>
<ul>
<li>Findings come from deterministic static rules (plus any imported
SARIF/SonarQube results). They can be false positives, and real problems
the rules do not cover will be missing: no findings is not a clean bill
of health, and a finding is not proof of exploitability.</li>
<li>Only the scanned files were analysed. Skipped files, generated code,
dependencies and runtime behaviour are out of scope.</li>
<li>Confidence is a heuristic about data-flow origin, not a measured
probability.</li>
<li>The audit log is hash-chained, so editing or deleting an entry breaks
the chain — but it is not signed. Anyone with write access to the project
could rewrite the whole log and recompute the chain.</li>
<li>This file embeds code snippets from the reviewed project. Treat it as
sensitive and do not publish it without checking its contents.</li>
</ul></footer>"""


def render_html_report(
    findings: Iterable[Mapping[str, Any]],
    *,
    project_name: str = "",
    files_scanned: int | None = None,
    skipped: Iterable[Mapping[str, Any]] = (),
    decisions: Iterable[Mapping[str, Any]] | None = None,
    audit_entries: Iterable[Mapping[str, Any]] = (),
    audit_verification: tuple[bool, int, str] | Mapping[str, Any] | None = None,
    generated_at: datetime | str | None = None,
    version: str | None = None,
) -> str:
    """Render the standalone HTML report and return it as a string.

    ``findings`` are the public finding dicts from ``Project.state()``
    (``rule``, ``severity``, ``confidence``, ``title``, ``message``,
    ``path``, ``line``, ``snippet``, ``status``, ``area``, optional
    ``diff``); missing or malformed fields are tolerated. ``decisions``
    defaults to the findings whose status is accepted/rejected.
    ``audit_entries`` are parsed ``.codeguardian/audit.jsonl`` rows (see
    :func:`load_audit_entries`) and ``audit_verification`` is the tuple
    returned by ``audit.verify()``.
    """
    finding_rows = [f for f in findings if isinstance(f, Mapping)]
    skipped_rows = [s for s in skipped if isinstance(s, Mapping)]
    audit_rows = [e for e in audit_entries if isinstance(e, Mapping)]
    if decisions is None:
        decision_rows = [f for f in finding_rows
                         if _norm(f.get("status"), _STATUSES) in ("accepted", "rejected")]
    else:
        decision_rows = [d for d in decisions if isinstance(d, Mapping)]
    scanned = files_scanned if type(files_scanned) is int and files_scanned >= 0 else None
    name = _esc(project_name, _MAX_NAME)
    heading = f"CodeGuardian report — {name}" if name else "CodeGuardian report"
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; \
style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'">
<title>{heading}</title>
<style>{_CSS}</style>
</head>
<body>
<main>
<header>
<h1>{heading}</h1>
<p class="meta">Generated {_when(generated_at)} · CodeGuardian
{_esc(version or __version__, 100)} · deterministic findings, human decisions</p>
</header>
{_summary(finding_rows, scanned, skipped_rows)}
{_findings_section(finding_rows)}
{_skipped_section(skipped_rows)}
{_decisions_section(decision_rows, audit_rows, audit_verification)}
{_FOOTER}
</main>
</body>
</html>
"""


def render_state_html_report(
    state: Mapping[str, Any],
    *,
    audit_entries: Iterable[Mapping[str, Any]] = (),
    audit_verification: tuple[bool, int, str] | Mapping[str, Any] | None = None,
    generated_at: datetime | str | None = None,
    version: str | None = None,
) -> str:
    """Render a report straight from ``Project.state()``."""
    return render_html_report(
        state.get("findings") or (),
        project_name=str(state.get("project") or ""),
        files_scanned=state.get("files"),
        skipped=state.get("skipped") or (),
        audit_entries=audit_entries,
        audit_verification=audit_verification,
        generated_at=generated_at,
        version=version,
    )


def write_html_report(path: str | Path, findings: Iterable[Mapping[str, Any]],
                      **kwargs: Any) -> Path:
    """Render :func:`render_html_report` and write it to ``path`` (UTF-8)."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(render_html_report(findings, **kwargs), encoding="utf-8")
    return target


def write_state_html_report(path: str | Path, state: Mapping[str, Any],
                            **kwargs: Any) -> Path:
    """Render :func:`render_state_html_report` and write it to ``path``."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(render_state_html_report(state, **kwargs), encoding="utf-8")
    return target


def load_audit_entries(root: str | Path) -> list[dict]:
    """Parsed audit-log entries for a project; ``[]`` if there is no log.

    Malformed lines are skipped here — pair this with ``audit.verify()``
    and pass its result as ``audit_verification`` so a broken chain is
    reported instead of silently hidden.
    """
    path = audit.audit_path(Path(root))
    if path.parent.is_symlink() or path.is_symlink():
        return []  # never follow a planted link out of the project
    try:
        if path.stat().st_size > audit.MAX_AUDIT_BYTES:
            return []
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return []
    entries = []
    for line in lines:
        if not line.strip():
            continue
        try:
            entry = json.loads(line)
        except ValueError:
            continue
        if isinstance(entry, dict):
            entries.append(entry)
    return entries
