"""Evidence tests for the external-source CodeGuardian demonstration harness."""

import importlib.util
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[3]
SCRIPT = ROOT / "scripts" / "showcase_demo.py"
SPEC = importlib.util.spec_from_file_location("codeguardian_showcase_demo", SCRIPT)
showcase = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(showcase)


@pytest.fixture
def external_checkout(tmp_path):
    """Mimic only the source anchor; never present this fixture as external evidence."""
    source = tmp_path / showcase.SOURCE_FILE
    source.parent.mkdir(parents=True)
    source.write_text(
        "class ZipArchiveInputStream {\n"
        "    private void closeEntry() throws IOException {\n"
        "        if (closed) {\n"
        f"{showcase.OLD_LINE}\n"
        "        }\n"
        "    }\n"
        "}\n",
        encoding="utf-8",
    )
    return tmp_path


def test_showcase_executes_real_validation_checks_without_modifying_source(external_checkout):
    source = external_checkout / showcase.SOURCE_FILE
    before = source.read_bytes()
    checks, accepted, provenance = showcase.run_checks(external_checkout)

    assert [item["status"] for item in checks] == [
        "accepted", "rejected", "rejected", "rejected",
    ]
    assert all(item["passed"] for item in checks)
    assert len(accepted) == 1
    assert accepted[0].source == "showcase_scenario"
    assert provenance["scope_name"] == "closeEntry"
    assert provenance["source_unchanged"]
    assert source.read_bytes() == before


def test_showcase_fails_closed_when_upstream_source_anchor_drifts(external_checkout):
    source = external_checkout / showcase.SOURCE_FILE
    source.write_text(source.read_text(encoding="utf-8").replace(
        showcase.OLD_LINE, '            throw new IOException("Changed upstream");'
    ), encoding="utf-8")
    with pytest.raises(RuntimeError, match="Expected unique source anchor"):
        showcase.run_checks(external_checkout)


def test_showcase_rejects_unverified_checkout(tmp_path):
    checkout = tmp_path / "unverified"
    checkout.mkdir()
    (checkout / "source.java").write_text("class External {}")
    with pytest.raises(RuntimeError, match="not a Git checkout"):
        showcase.prepare_checkout(checkout, allow_clone=False)


def test_showcase_report_discloses_authorship_and_escapes_output():
    summary = {
        "checks": [{"id": '<img src=x onerror=1>', "status": "rejected",
                    "passed": True, "reason": "Source content mismatch"}],
        "target": {"repository": showcase.UPSTREAM, "release_tag": showcase.TAG,
                   "commit_sha": showcase.EXPECTED_COMMIT, "tracked_java_sources": 408},
        "source": {"relative_path": showcase.SOURCE_FILE, "line": 473,
                   "scope_name": "closeEntry", "source_sha256_before": "abc"},
        "local_inference": {"reason": "Inference skipped"},
        "build_check": {"reason": "Maven unavailable"},
        "generated_at": "2026-11-16T00:00:00Z",
    }
    page = showcase.render_evidence(summary, {
        "suggestions": [{"original_code": '<script>alert("x")</script>',
                         "proposed_code": showcase.NEW_LINE}],
    })
    assert "neither an observed SonarQube finding" in page
    assert "&lt;img src=x onerror=1&gt;" in page
    assert "&lt;script&gt;" in page
    assert '<img src=x onerror=1>' not in page
