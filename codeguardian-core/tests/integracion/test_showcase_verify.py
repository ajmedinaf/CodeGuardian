"""The offline showcase must reproduce all claimed safety results."""

from pathlib import Path
import sys

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO / "scripts"))

from showcase_verify import run_verification  # noqa: E402


def test_showcase_verification_reports_actual_prod_checks(tmp_path):
    report = run_verification(tmp_path)
    assert report["summary"] == {"passed": 9, "total": 9, "failed": 0}
    assert (tmp_path / "report.json").exists()
    assert (tmp_path / "README.md").exists()
    assert report["cache"]["model_type"] == "deterministic_stub_no_network"
    assert report["cache"]["model_stub_calls"] == 1
    assert all(case["evidence_type"] == "executed_production_code" for case in report["cases"])
