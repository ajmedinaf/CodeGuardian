#!/usr/bin/env python3
"""Produce a two-column IEEE-style paper from a SUCCESSFUL live Jenkins run.

This generator fails closed: it will not construct a 'real run' report from
offline showcase scenarios, a missing SonarQube CE task or a failed build.
Every finding is sourced from SonarQube's archived issue JSON; every proposed
change comes from CodeGuardian's archived result JSON, never from examples.

Requires ReportLab. No API calls or external credentials.
"""

from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import sys
import textwrap
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_JUSTIFY, TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import (
    BaseDocTemplate, Frame, KeepTogether, PageBreak, PageTemplate, Paragraph,
    Preformatted, Spacer, Table, TableStyle, NextPageTemplate,
)


REPO = Path(__file__).resolve().parents[1]
EXPECTED_APACHE_COMMIT = "852d9c23b94127feafc1649d9c7f13d4df338845"
BLUE = colors.HexColor("#17324c")
GREY = colors.HexColor("#59616b")
SHADE = colors.HexColor("#f2f5f8")
LIGHT_BLUE = colors.HexColor("#eaf2f9")


def load(path: Path, *, required=True) -> dict:
    if not path.is_file():
        if required:
            raise RuntimeError("Missing recorded pipeline evidence: " + path.name)
        return {}
    try:
        obj = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise RuntimeError("Invalid evidence JSON: " + path.name) from exc
    if not isinstance(obj, dict):
        raise RuntimeError("Unexpected JSON root in " + path.name)
    return obj


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def pick_ce_status(obj: dict) -> str:
    task = obj.get("task", obj)
    return str(task.get("status", "") if isinstance(task, dict) else "")


def require_live_run(folder: Path, *, allow_failed_build: bool = False) -> dict:
    """Reject previously simulated cases and unsupported publication claims."""
    root = folder.resolve()
    meta = load(root / "jenkins-build-api.json")
    sonar = load(root / "sonar-issues.json")
    ce = load(root / "sonar-ce-task.json")
    model = load(root / "codeguardian-results.json")
    patch = load(root / "model-patch-verification.json", required=False)
    provenance = load(root / "provenance.json")
    commit_file = root / "apache-commit.txt"

    if meta.get("building") is not False:
        raise RuntimeError("Jenkins build is still running")
    if meta.get("result") != "SUCCESS":
        # Failed *patch compilation* is itself valuable empirical evidence,
        # but must be explicitly opted into and labeled FAILED in the paper.
        if not (
            allow_failed_build and meta.get("result") in {"FAILURE", "UNSTABLE"}
            and patch.get("status") == "PARTIAL_FAILURE"
            and patch.get("source_restored_byte_for_byte") is True
            and isinstance(patch.get("summary"), dict)
            and patch["summary"].get("attempted_count", 0) > 0
            and patch["summary"].get("failed_count", 0) > 0
        ):
            raise RuntimeError("Jenkins build has not finished successfully")
    if pick_ce_status(ce) != "SUCCESS":
        raise RuntimeError("SonarQube Compute Engine has not reported SUCCESS")
    if not commit_file.is_file() or commit_file.read_text(encoding="utf-8").strip() != EXPECTED_APACHE_COMMIT:
        raise RuntimeError("Archived Apache commit does not match the pinned release")
    if "issues" not in sonar or not isinstance(sonar["issues"], list):
        raise RuntimeError("Real SonarQube issues JSON is missing the issues array")
    info = sonar.get("export_metadata", {})
    if info.get("kind") != "live_sonarqube_api_export":
        raise RuntimeError("SonarQube issues were not exported from the live API")
    if info.get("api_endpoint") != "/api/issues/search":
        raise RuntimeError("Unexpected issue provenance")
    if type(info.get("api_total")) is not int:
        raise RuntimeError("Missing SonarQube-reported total")
    for finding in sonar["issues"]:
        if not isinstance(finding, dict) or not finding.get("key") or not finding.get("rule"):
            raise RuntimeError("Non-authentic or incomplete issue record")
        if not str(finding["component"]).startswith(info.get("project_key", "") + ":"):
            raise RuntimeError("Issue outside scanned SonarQube project")
    if model.get("tool") != "CodeGuardian" or not isinstance(model.get("suggestions", []), list):
        raise RuntimeError("Missing CodeGuardian model review output")
    if not provenance or not meta.get("number"):
        raise RuntimeError("Jenkins provenance is incomplete")
    if not (root / "sonar-report-task.txt").is_file():
        raise RuntimeError("SonarScanner upload metadata is absent")
    return {
        "metadata": meta,
        "ce": ce,
        "sonar": sonar,
        "model": model,
        "patch": patch,
        "provenance": provenance,
        "folder": root,
    }


def xml(value) -> str:
    return escape(str(value or ""), {"'": "&#39;", '"': "&quot;"})


def styles() -> dict[str, ParagraphStyle]:
    return {
        "body": ParagraphStyle(
            "IEEE-body", fontName="Times-Roman", fontSize=9.0, leading=11.1,
            alignment=TA_JUSTIFY, spaceAfter=5.3,
        ),
        "abstract": ParagraphStyle(
            "IEEE-abstract", fontName="Times-Roman", fontSize=8.7, leading=10.8,
            alignment=TA_JUSTIFY, spaceAfter=5,
        ),
        "head": ParagraphStyle(
            "IEEE-section", fontName="Times-Roman", fontSize=10, leading=12,
            alignment=TA_CENTER, spaceBefore=10, spaceAfter=8,
        ),
        "sub": ParagraphStyle(
            "IEEE-sub", fontName="Times-Italic", fontSize=9.1, leading=11,
            alignment=TA_LEFT, spaceBefore=6, spaceAfter=5,
        ),
        "small": ParagraphStyle(
            "IEEE-small", fontName="Times-Roman", fontSize=7.4, leading=9.0,
            alignment=TA_LEFT, spaceAfter=4,
        ),
        "table": ParagraphStyle(
            "IEEE-table", fontName="Times-Roman", fontSize=7.0, leading=8.4,
            alignment=TA_LEFT,
        ),
        "caption": ParagraphStyle(
            "IEEE-caption", fontName="Times-Roman", fontSize=7.4, leading=9,
            alignment=TA_CENTER, spaceBefore=3, spaceAfter=5,
        ),
    }


def paragraph(text: str, style: ParagraphStyle) -> Paragraph:
    return Paragraph(text, style)


def ptext(value: str, style: ParagraphStyle) -> Paragraph:
    return Paragraph(xml(value), style)


def safe_code_lines(code: str, width: int = 51, limit: int = 10) -> list[str]:
    lines: list[str] = []
    for original in (code or "").splitlines()[:limit]:
        line = original.expandtabs(4).strip()
        # Wrap at whitespace, not inside Java identifiers or function names.
        # These are presentation-only breaks; the complete exact model output
        # remains preserved in codeguardian-results.json and the HTML report.
        wrapped = textwrap.wrap(
            line, width=width, subsequent_indent="    ",
            break_long_words=False, break_on_hyphens=False,
        )
        lines.extend(wrapped or [""])
    if len((code or "").splitlines()) > limit:
        lines.append("... (remaining lines omitted)")
    return lines or ["(no code)"]


class TwoColumnPaper(BaseDocTemplate):
    def __init__(self, filename: str, run: dict, **kwargs):
        super().__init__(filename, pagesize=A4, leftMargin=42, rightMargin=42,
                         topMargin=39, bottomMargin=46, **kwargs)
        self.run = run
        width, height = A4
        gap = 21
        column = (width - 84 - gap) / 2
        first_top = height - 192
        later_top = height - 57
        left_first = Frame(42, 49, column, first_top - 49,
                           id="front-left", leftPadding=0, rightPadding=0,
                           topPadding=0, bottomPadding=0)
        right_first = Frame(42 + column + gap, 49, column, first_top - 49,
                            id="front-right", leftPadding=0, rightPadding=0,
                            topPadding=0, bottomPadding=0)
        left_later = Frame(42, 47, column, later_top - 47,
                           id="later-left", leftPadding=0, rightPadding=0,
                           topPadding=0, bottomPadding=0)
        right_later = Frame(42 + column + gap, 47, column, later_top - 47,
                            id="later-right", leftPadding=0, rightPadding=0,
                            topPadding=0, bottomPadding=0)
        self.addPageTemplates([
            PageTemplate(id="First", frames=[left_first, right_first], onPage=self.first_page),
            PageTemplate(id="Later", frames=[left_later, right_later], onPage=self.later_page),
        ])

    def first_page(self, canv, doc):
        width, height = A4
        canv.saveState()
        canv.setFillColor(colors.black)
        canv.setFont("Times-Bold", 15.2)
        canv.drawCentredString(width / 2, height - 61,
                               "CodeGuardian: Real Jenkins and SonarQube")
        canv.drawCentredString(width / 2, height - 81,
                               "Analysis of Apache Commons Compress 1.28.0")
        canv.setFont("Times-Roman", 11)
        canv.drawCentredString(width / 2, height - 112, "CodeGuardian Project")
        canv.setFont("Times-Roman", 9.5)
        canv.drawCentredString(width / 2, height - 130,
                               "Reproducible software engineering experiment")
        canv.setFont("Times-Italic", 8.1)
        canv.setFillColor(GREY)
        canv.drawCentredString(width / 2, height - 151,
                               "Empirical report - Jenkins #" +
                               str(self.run["metadata"].get("number", "?")) +
                               " " + str(self.run["metadata"].get("result", "UNKNOWN")) +
                               " - Sonar CE " + pick_ce_status(self.run["ce"]))
        canv.restoreState()
        self.footer(canv, doc)

    def later_page(self, canv, doc):
        width, height = A4
        canv.saveState()
        canv.setStrokeColor(colors.HexColor("#bfcbd5"))
        canv.setLineWidth(.6)
        canv.line(42, height - 43, width - 42, height - 43)
        canv.setFont("Times-Italic", 7.5)
        canv.setFillColor(GREY)
        canv.drawString(42, height - 37, "CodeGuardian - Verified Java Analysis")
        canv.restoreState()
        self.footer(canv, doc)

    @staticmethod
    def footer(canv, doc):
        width, _ = A4
        canv.saveState()
        canv.setFont("Times-Roman", 8)
        canv.setFillColor(GREY)
        canv.drawCentredString(width / 2, 27, str(doc.page))
        canv.restoreState()


def build_story(run: dict, maximum: int = 3) -> list:
    s = styles()
    sonar = run["sonar"]
    model = run["model"]
    patch = run.get("patch", {})
    reviewed = load(run["folder"] / "sonar-review-selection.json", required=False)
    progressive = load(run["folder"] / "review-summary.json", required=False)
    audit_dir = run["folder"] / "post-build-functional-validation"
    focused = load(audit_dir / "model-patch-verification.json", required=False)
    baseline_path = audit_dir / "baseline-focused-maven.log"
    if focused:
        original_checks = patch.get("verifications", [])
        new_checks = focused.get("verifications", [])
        if (not isinstance(original_checks, list) or not isinstance(new_checks, list)
                or len(original_checks) != len(new_checks)
                or len(original_checks) != len(model.get("suggestions", []))
                or focused.get("source_restored_byte_for_byte") is not True
                or not all(
                    a.get("sonar_key") == b.get("sonar_key")
                    and a.get("suggestion_id") == b.get("suggestion_id")
                    and a.get("sha256_before") == b.get("sha256_before")
                    and a.get("sha256_after_undo") == b.get("sha256_after_undo")
                    and a.get("maven_build_success") == b.get("maven_build_success")
                    for a, b in zip(original_checks, new_checks)
                )):
            raise RuntimeError("Post-build functional verification does not match Jenkins model patches")
        if not baseline_path.is_file():
            raise RuntimeError("Missing independent post-build baseline test evidence")
        baseline = baseline_path.read_text(encoding="utf-8", errors="replace")
        if "Tests run: 93, Failures: 0, Errors: 0, Skipped: 0" not in baseline or "BUILD SUCCESS" not in baseline:
            raise RuntimeError("Baseline focused JUnit tests were not confirmed successful")
    meta = run["metadata"]
    prov = run["provenance"]
    info = sonar["export_metadata"]
    findings = sonar["issues"]
    proposals = model.get("suggestions", [])
    summary = model.get("summary", {})
    accepted = [p for p in proposals if isinstance(p, dict)]
    build = meta.get("number")

    story: list = [
        NextPageTemplate("Later"),
        paragraph("<i>Abstract - </i>"
                  "This report presents an executed CodeGuardian integration "
                  "experiment on Apache Commons Compress 1.28.0. Jenkins checked "
                  "out a pinned upstream commit, built the Java project, and "
                  "submitted a scan to SonarQube Community Build. Actual "
                  "SonarQube issue records were retrieved from its Web API "
                  "after Compute Engine completion. CodeGuardian then processed "
                  "these findings and produced structured results using the "
                  "configured local AI adapter. Each reported issue and code "
                  "proposal is linked to archived build evidence. The report "
                  "distinguishes static-analysis detection, source applicability "
                  "and unverified behavioral correctness.", s["abstract"]),
        paragraph("<i>Keywords - </i>static analysis, SonarQube, Jenkins, "
                  "LLM-assisted code review, traceability, Java, CI.", s["small"]),
        *([paragraph(
            "<b>Build status: " + xml(meta.get("result")) + ".</b> Jenkins marked "
            "this run as non-successful because some AI-generated patches did not "
            "compile. The SonarQube "
            "Compute Engine and source restoration were successful. "
            "Failures are included in the evidence; no failed patch is reported "
            "as a verified correction.", s["body"])]
          if meta.get("result") in {"FAILURE", "UNSTABLE"} else []),
        paragraph("I. INTRODUCTION", s["head"]),
        paragraph("CodeGuardian combines automated static analysis and controlled "
                  "language-model proposals. The experiment was designed to "
                  "avoid relying on illustrative defects: SonarQube findings "
                  "must be present in the actual archived API response. The "
                  "target repository is Apache Commons Compress, a public "
                  "Java compression library [1].", s["body"]),
        paragraph("II. METHODOLOGY", s["head"]),
        paragraph("<i>A. Execution pipeline</i>", s["sub"]),
        paragraph("A Jenkins Pipeline job [2] checked out the official "
                  "rel/commons-compress-1.28.0 Git tag and asserted the exact "
                  "Git commit. Maven compiled the production and test Java "
                  "sources without executing the test suite. SonarScanner for "
                  "Maven uploaded the analysis [3]. Once the SonarQube Compute "
                  "Engine task reported SUCCESS, a paginated export preserved "
                  "the original issue objects, their keys, rules, severity, "
                  "messages and source ranges. The CodeGuardian preview "
                  "adapter read only the actual export [4].", s["body"]),
    ]

    steps = [
        ["1", "Jenkins: upstream checkout + commit verification"],
        ["2", "Maven: test-compile (no test execution)"],
        ["3", "SonarScanner: upload + CE SUCCESS"],
        ["4", "SonarQube Web API: issues/search export"],
        ["5", "CodeGuardian + local Ollama: proposal validation"],
        ["6", "Jenkins: archive JSON, HTML and provenance"],
    ]
    table = Table([[ptext(a, s["table"]), ptext(b, s["table"])] for a, b in steps],
                  colWidths=[17, 227], hAlign="CENTER")
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), SHADE),
        ("ROWBACKGROUNDS", (0, 0), (-1, -1), [colors.white, SHADE]),
        ("LEFTPADDING", (0, 0), (-1, -1), 5),
        ("RIGHTPADDING", (0, 0), (-1, -1), 4),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ("LINEBELOW", (0, -1), (-1, -1), .5, colors.black),
    ]))
    story += [table, paragraph("Fig. 1. Actual CI processing stages; not a simulated pipeline.", s["caption"]),
              paragraph("<i>B. Source and environment</i>", s["sub"])]
    facts = [
        ("Repository", "apache/commons-compress"),
        ("Release", "1.28.0"),
        ("Commit", EXPECTED_APACHE_COMMIT),
        ("Jenkins build", "#" + str(build) + ", " + str(meta.get("result"))),
        ("SonarQube CE task", "SUCCESS"),
        ("Sonar project", str(info.get("project_key", ""))),
        ("Sonar reported issues", str(info.get("api_total"))),
        ("Exported Java issues", str(len(findings))),
        ("LLM review queue", str(len(reviewed.get("issues", [])))),
        ("LLM-reviewed issues", str(progressive.get("attempted_count", len(reviewed.get("issues", []))))),
        ("CodeGuardian proposals", str(len(accepted))),
    ]
    for name, value in facts:
        story.append(paragraph("<b>" + xml(name) + ":</b> " + xml(value), s["small"]))

    story.extend([
        paragraph("III. RESULTS", s["head"]),
        paragraph("<i>A. SonarQube issues retrieved from the running server</i>", s["sub"]),
        paragraph(
            "SonarQube reported <b>" + str(info.get("api_total")) +
            "</b> issues for the analyzed project. The Java-source export "
            "contains <b>" + str(len(findings)) +
            "</b> issue records. The following entries preserve their original "
            "Sonar keys, rules, severities and locations. No manually authored "
            "scenario was merged into this list.", s["body"],
        ),
    ])
    if findings:
        severities = Counter(str(issue.get("severity", "")).upper() for issue in findings)
        rules = Counter(str(issue.get("rule", "")) for issue in findings)
        data = [[ptext("Severity", s["table"]), ptext("Java findings", s["table"])]]
        data.extend([
            [ptext(level, s["table"]), ptext(str(count), s["table"])]
            for level, count in sorted(severities.items(), key=lambda kv: (-kv[1], kv[0]))
        ])
        summary_table = Table(data, colWidths=[116, 125], hAlign="CENTER")
        summary_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), LIGHT_BLUE),
            ("LINEBELOW", (0, 0), (-1, 0), .6, BLUE),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, SHADE]),
            ("LEFTPADDING", (0, 0), (-1, -1), 6),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ]))
        story.extend([summary_table, paragraph(
            "Table I. Observed issue severity distribution in production Java sources.",
            s["caption"],
        )])
        leading_rules = ", ".join(
            f"{key} ({value})" for key, value in rules.most_common(5)
        )
        story.append(paragraph(
            "<b>Most frequent rules:</b> " + xml(leading_rules) + ".",
            s["small"],
        ))
    if not findings:
        story.append(paragraph("The live scan exported zero Java-source issues. "
                               "The pipeline was executed, but no defect count "
                               "can be asserted for this release.", s["body"]))
    else:
        for idx, issue in enumerate(findings[:maximum], 1):
            key = str(issue.get("key", ""))
            rule = str(issue.get("rule", ""))
            sev = str(issue.get("severity", ""))
            loc = str(issue.get("component", "")).split(":", 1)[-1]
            line = (issue.get("textRange") or {}).get("startLine") or issue.get("line", "")
            message = str(issue.get("message", "")).strip()
            title = f"{idx}. {key} | {sev} | {rule}"
            story.extend([
                paragraph("<b>" + xml(title) + "</b>", s["small"]),
                paragraph("<i>" + xml(loc) + ":" + xml(line) + "</i>", s["small"]),
                paragraph(xml(message), s["body"]),
            ])
        if len(findings) > maximum:
            story.append(paragraph(
                "Only the first " + str(maximum) + " entries are printed; "
                "the archived JSON contains the other " +
                str(len(findings) - maximum) + " original issues.", s["small"],
            ))

    if progressive:
        review_description = (
            "All <b>" + str(len(reviewed.get("issues", []))) +
            "</b> eligible real issues were queued for progressive review. "
            "By the end of this Jenkins build, the model had attempted <b>" +
            str(progressive.get("attempted_count", 0)) + "</b> issue(s), "
            "including <b>" + str(progressive.get("success_count", 0)) +
            "</b> successfully analyzed and <b>" +
            str(progressive.get("failed_count", 0)) +
            "</b> failed attempts; <b>" +
            str(progressive.get("remaining_count", 0)) +
            "</b> remained unprocessed. Completed reviews are checkpointed "
            "and may be resumed in future builds. CodeGuardian accepted <b>" +
            str(len(accepted)) + "</b> source-validated suggestions. "
            "The number queued is not the number reviewed or corrected. "
            "Model proposals alone do not prove semantic equivalence."
        )
    else:
        review_description = (
            "CodeGuardian returned <b>" + str(len(accepted)) +
            "</b> reviewable suggestions. To bound inference cost, this historical "
            "build deliberately selected <b>" + str(len(reviewed.get("issues", []))) +
            "</b> issue(s) rather than reviewing all " + str(len(findings)) +
            " findings. The full original SonarQube export is archived. "
            "A source-applicable replacement does not prove semantic equivalence."
        )
    story.extend([
        paragraph("<i>B. CodeGuardian correction proposals</i>", s["sub"]),
        paragraph(review_description, s["body"]),
    ])
    if not accepted:
        story.append(paragraph(
            "No proposed replacement passed the current review and source "
            "applicability gates. The actual SonarQube findings above remain "
            "valid static-analysis observations; no correction is invented.",
            s["body"],
        ))
    else:
        for idx, item in enumerate(accepted[:5], 1):
            source_key = item.get("sonar_key", "")
            file_path = item.get("file", "")
            line = item.get("line", "")
            story.append(paragraph(
                "<b>Correction " + str(idx) + ":</b> issue " + xml(source_key) +
                ", " + xml(file_path) + ":" + xml(line), s["small"],
            ))
            story.append(ptext(item.get("problem", ""), s["body"]))
            for label, value in [
                ("Original", item.get("original_code", "")),
                ("CodeGuardian proposal", item.get("proposed_code", "")),
            ]:
                lines = safe_code_lines(str(value))
                f = Preformatted("\n".join(lines), ParagraphStyle(
                    "listing" + str(idx) + label,
                    fontName="Courier", fontSize=6.4, leading=8.3,
                    backColor=SHADE, leftIndent=5, rightIndent=5,
                ))
                story.append(paragraph("<i>" + label + "</i>", s["small"]))
                story.append(f)
            story.append(Spacer(1, 6))
        if len(accepted) > 5:
            story.append(paragraph(
                "The remaining " + str(len(accepted) - 5) +
                " proposals are archived in codeguardian-results.json.", s["small"],
            ))

    story.extend([
        paragraph("<i>C. Compilation and reversible application of model patches</i>", s["sub"]),
    ])
    if patch:
        status = patch.get("status", "UNKNOWN")
        multi = patch.get("summary", {})
        if multi:
            story.append(paragraph(
                "CodeGuardian attempted to apply and compile <b>" +
                str(multi.get("attempted_count", 0)) + "</b> distinct accepted patches. "
                "Maven <i>test-compile</i> succeeded for <b>" +
                str(multi.get("compiled_count", 0)) + "</b>; <b>" +
                str(multi.get("failed_count", 0)) + "</b> did not pass verification "
                "and <b>" + str(multi.get("not_attempted_count", 0)) +
                "</b> were not verified. Each patch was checked independently "
                "and undone before the next attempt. Final restoration status: <b>" +
                ("verified" if patch.get("source_restored_byte_for_byte") else "NOT verified") +
                "</b>. This compiles Java source and tests but does not execute JUnit "
                "or establish equivalent runtime behavior.", s["body"],
            ))
        elif status == "COMPILED" and patch.get("maven_build_success") is True:
            story.append(paragraph(
                "The first accepted model proposal was temporarily applied "
                "to the actual Maven checkout with CodeGuardian's production "
                "apply transaction. Maven then executed <i>test-compile</i> "
                "successfully. The undo transaction restored the original "
                "source file; the SHA-256 digest before and after undo is "
                "<b>" + ("identical" if patch.get("source_restored_byte_for_byte") else "different") +
                "</b>. This validates Java compilation of that change, "
                "but does not mean tests were executed or behavior was proven equivalent.",
                s["body"],
            ))
        elif status == "NO_VALIDATED_PROPOSAL":
            story.append(paragraph(
                "No replacement was accepted by CodeGuardian. Consequently "
                "no temporary patch was compiled.", s["body"]
            ))
        else:
            story.append(paragraph(
                "The temporary patch check reported " + xml(status) +
                ". A successfully compiled correction cannot be asserted. "
                "See model-patch-verification.json for the observed reason.",
                s["body"],
            ))
    else:
        story.append(paragraph(
            "No patch compilation record was archived; the analysis output "
            "does not establish compilation of any suggested correction.",
            s["body"],
        ))
    if focused:
        metrics = focused["summary"]
        story.extend([
            paragraph("<i>D. Independent post-build JUnit regression check</i>", s["sub"]),
            paragraph(
                "After Jenkins finished, the same model proposals were applied "
                "individually to the pinned source checkout, compiled and "
                "tested using existing matching JUnit test classes where available. "
                "This was a <b>separate post-build audit</b>, not part of the "
                "Jenkins #" + xml(str(build)) + " run. Original source restoration "
                "was verified for every attempt. The restored baseline passed "
                "<b>93</b> existing focused tests (zero failures and zero errors). "
                "Of the <b>" + str(metrics.get("compiled_count", 0)) +
                "</b> compiler-passing proposals, <b>" +
                str(metrics.get("unit_test_failed_count", 0)) +
                "</b> failed existing JUnit tests. <b>" +
                str(metrics.get("unit_test_passed_count", 0)) +
                "</b> passed focused JUnit tests. A compiler-passing proposal "
                "without a matching test class is <b>not functionally proven</b>. "
                "See the separate test logs and post-build verification JSON.",
                s["body"],
            ),
        ])
    story.extend([
        paragraph("IV. DISCUSSION AND THREATS TO VALIDITY", s["head"]),
        paragraph(
            "The experiment establishes that a real Jenkins build, Maven "
            "compilation, SonarQube analysis and CodeGuardian issue-processing "
            "sequence completed under the recorded environment. It does not "
            "establish defect precision against a manually annotated ground "
            "truth, benchmark model accuracy, measure performance gains, "
            "execute Java unit tests as part of the Jenkins run, or demonstrate Bitbucket PR "
            "publication. The Maven test-compile goal compiles test sources "
            "but does not run them. Proposals should undergo further "
            "compilation, tests and human review before adoption.", s["body"]),
        paragraph("V. REPRODUCIBILITY", s["head"]),
        paragraph(
            "Every result is linked to the archived Jenkins build and its "
            "Sonar Compute Engine task. The files sonar-issues.json, "
            "sonar-issues.raw.json, codeguardian-results.json, "
            "codeguardian-report.html and provenance.json preserve "
            "the complete trace. The appendix below records checksums of "
            "the evidence used to create this report.", s["body"]),
        paragraph("REFERENCES", s["head"]),
    ])
    references = [
        "[1] Apache Software Foundation, Apache Commons Compress 1.28.0, GitHub, "
        "https://github.com/apache/commons-compress",
        "[2] Jenkins Project, Pipeline Syntax, https://www.jenkins.io/doc/book/pipeline/syntax/",
        "[3] SonarSource, SonarScanner for Maven and issue search API, "
        "https://docs.sonarsource.com/sonarqube-community-build/",
        "[4] CodeGuardian, code review agent and validation source, "
        "https://github.com/medinafdzz/CodeGuardian",
        "[5] Ollama, API Reference, https://docs.ollama.com/api/",
    ]
    for item in references:
        story.append(ptext(item, s["small"]))
    story.append(paragraph("APPENDIX: EVIDENCE HASHES", s["head"]))
    for name in (
        "sonar-issues.json",
        "codeguardian-results.json",
        "model-patch-verification.json",
    ):
        target = run["folder"] / name
        if target.is_file():
            story.append(paragraph(
                "<b>" + xml(name) + "</b> SHA-256<br/>" + sha256(target),
                s["small"],
            ))
    if focused:
        for filename in ("model-patch-verification.json", "baseline-focused-maven.log"):
            target = audit_dir / filename
            story.append(paragraph(
                "<b>post-build-functional-validation/" + xml(filename) +
                "</b> SHA-256<br/>" + sha256(target), s["small"],
            ))
    return story


def build_paper(folder: Path, output: Path, *, allow_failed_build: bool = False) -> Path:
    run = require_live_run(folder, allow_failed_build=allow_failed_build)
    output.parent.mkdir(parents=True, exist_ok=True)
    doc = TwoColumnPaper(str(output), run, title="CodeGuardian Real Jenkins SonarQube Analysis",
                         author="CodeGuardian Project")
    doc.build(build_story(run))
    if not output.is_file() or output.stat().st_size < 5000:
        raise RuntimeError("ReportLab produced no usable PDF")
    return output


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run_folder", type=Path,
                        help="Collected Jenkins build artifacts folder")
    parser.add_argument("--output", type=Path, default=Path(
        "docs/realworld-demo/local-e2e/CodeGuardian_IEEE_Real_Jenkins_Sonar.pdf"))
    parser.add_argument("--allow-failed-build", action="store_true",
                        help="Permit an explicitly labeled Jenkins FAILURE/UNSTABLE only when Sonar CE succeeded, "
                        "accepted proposals were tested, some patches failed compilation and all source files were restored")
    args = parser.parse_args()
    try:
        path = build_paper(args.run_folder, args.output, allow_failed_build=args.allow_failed_build)
    except (RuntimeError, OSError, ValueError) as exc:
        print("Refusing to label an unverified run as real: " + str(exc), file=sys.stderr)
        return 1
    print("IEEE-style real-run PDF: " + str(path.resolve()))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
