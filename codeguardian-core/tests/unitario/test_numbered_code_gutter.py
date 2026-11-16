"""Regression checks for exact verification of line numbers copied by an LLM."""

from codeguardian.models import Issue
from codeguardian.validation import normalize_issues, validate_issue


def model_issue(path, *, gutter_line=2, original_line="    return 4 - 2"):
    return Issue(
        sonar_key="sonar-api-issue",
        source="sonarqube",
        file=str(path),
        target_type="method",
        target_name="run",
        line=2,
        severity="MAJOR",
        problem="The numeric comparator might overflow.",
        solution="Use Integer.compare for a total order.",
        original_code=f"   {gutter_line}: {original_line}\n",
        proposed_code=f"   {gutter_line}:     return Integer.compare(4, 2)\n",
    )


def test_copied_context_gutter_is_removed_only_when_source_matches(tmp_path):
    source = tmp_path / "example.py"
    source.write_text("def run():\n    return 4 - 2\n", encoding="utf-8")
    normalized, dropped = normalize_issues([model_issue(source)])
    assert dropped == 0
    assert len(normalized) == 1
    assert normalized[0].original_code.strip() == "return 4 - 2"
    assert normalized[0].proposed_code.strip() == "return Integer.compare(4, 2)"


def test_wrong_gutter_line_cannot_be_silently_rewritten(tmp_path):
    source = tmp_path / "example.py"
    source.write_text("def run():\n    return 4 - 2\n", encoding="utf-8")
    normalized, _ = normalize_issues([model_issue(source, gutter_line=99)])
    assert normalized[0].original_code.startswith("99:")
    assert not validate_issue(normalized[0])[0]


def test_wrong_original_content_remains_rejected(tmp_path):
    source = tmp_path / "example.py"
    source.write_text("def run():\n    return 4 - 2\n", encoding="utf-8")
    normalized, _ = normalize_issues([model_issue(source, original_line="    return 8 - 2")])
    assert normalized[0].original_code.startswith("2:")
    assert not validate_issue(normalized[0])[0]
