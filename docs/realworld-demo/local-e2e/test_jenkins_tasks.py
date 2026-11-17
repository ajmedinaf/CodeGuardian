"""Offline contract tests for the Jenkins real-evidence collection helpers."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(ROOT / "scripts"))

import jenkins_tasks  # noqa: E402
import local_e2e_pipeline  # noqa: E402


class EvidenceContracts(unittest.TestCase):
    def test_scanner_task_requires_success_and_writes_real_response(self):
        with tempfile.TemporaryDirectory() as temp:
            task_file = Path(temp) / "report-task.txt"
            output = Path(temp) / "sonar-ce-task.json"
            task_file.write_text("ceTaskId=TASK-abc\n", encoding="utf-8")
            args = argparse.Namespace(
                sonar_url="http://example.invalid:9000",
                report_task=str(task_file),
                output=str(output),
                timeout=5,
            )
            payload = {"task": {"id": "TASK-abc", "status": "SUCCESS", "analysisId": "ANALYSIS-123"}}
            with patch.object(jenkins_tasks, "request_json", return_value=payload) as request:
                jenkins_tasks.wait_ce(args)
            request.assert_called_once_with(
                "http://example.invalid:9000/api/ce/task", {"id": "TASK-abc"}
            )
            self.assertEqual(json.loads(output.read_text())["task"]["analysisId"], "ANALYSIS-123")

    def test_failed_ce_is_never_classified_as_success(self):
        with tempfile.TemporaryDirectory() as temp:
            task_file = Path(temp) / "report-task.txt"
            task_file.write_text("ceTaskId=TASK-x\n", encoding="utf-8")
            args = argparse.Namespace(
                sonar_url="http://example.invalid",
                report_task=str(task_file),
                output=str(Path(temp) / "failed.json"),
                timeout=5,
            )
            with patch.object(jenkins_tasks, "request_json", return_value={"task": {"status": "FAILED"}}):
                with self.assertRaisesRegex(RuntimeError, "FAILED"):
                    jenkins_tasks.wait_ce(args)

    def test_provenance_uses_actual_export_and_agent_counts(self):
        with tempfile.TemporaryDirectory() as temp:
            evidence = Path(temp) / "evidence"
            evidence.mkdir()
            (evidence / "sonar-issues.json").write_text(
                json.dumps({"export_metadata": {
                    "api_total": 501, "exported_count": 93, "page_count": 2,
                }, "issues": []}),
                encoding="utf-8",
            )
            (evidence / "sonar-ce-task.json").write_text(
                json.dumps({"task": {"id": "TASK-a", "status": "SUCCESS", "analysisId": "ANALYSIS-b"}}),
                encoding="utf-8",
            )
            (evidence / "codeguardian-results.json").write_text(
                json.dumps({"summary": {"total_suggestions": 3}}), encoding="utf-8"
            )
            args = argparse.Namespace(
                workspace=temp,
                project_key="real-apache",
                output=str(evidence / "provenance.json"),
            )
            jenkins_tasks.provenance(args)
            payload = json.loads((evidence / "provenance.json").read_text())
            self.assertEqual(payload["sonarqube_unresolved_issues"], 501)
            self.assertEqual(payload["sonarqube_java_issues_exported"], 93)
            self.assertEqual(payload["sonarqube_ce"]["analysis_id"], "ANALYSIS-b")
            self.assertEqual(payload["codeguardian_validated_suggestions"], 3)

    def test_provenance_does_not_confuse_queued_with_model_reviewed(self):
        with tempfile.TemporaryDirectory() as temp:
            evidence = Path(temp) / "evidence"
            evidence.mkdir()
            (evidence / "sonar-review-selection.json").write_text(json.dumps({
                "issues": [{"key": f"SONAR-{i}"} for i in range(4)],
            }), encoding="utf-8")
            (evidence / "review-summary.json").write_text(json.dumps({
                "attempted_count": 2,
                "attempted_sonar_keys": ["SONAR-0", "SONAR-1"],
                "remaining_count": 2,
            }), encoding="utf-8")
            (evidence / "model-patch-verification.json").write_text(json.dumps({
                "status": "PARTIAL_FAILURE",
                "summary": {"attempted_count": 2, "compiled_count": 1, "failed_count": 1},
            }), encoding="utf-8")
            args = argparse.Namespace(
                workspace=temp, project_key="fixture-only",
                output=str(evidence / "provenance.json"),
            )
            jenkins_tasks.provenance(args)
            payload = json.loads((evidence / "provenance.json").read_text())
            self.assertEqual(payload["sonarqube_review_queue_count"], 4)
            self.assertEqual(payload["sonarqube_original_issue_keys_reviewed"], ["SONAR-0", "SONAR-1"])
            self.assertEqual(payload["llm_review_summary"]["remaining_count"], 2)
            self.assertEqual(payload["model_patch_compile"]["summary"]["compiled_count"], 1)

    def test_pipeline_xml_and_bundle_include_real_production_sources(self):
        import xml.etree.ElementTree as xml
        import zipfile

        job = xml.fromstring(local_e2e_pipeline.job_xml())
        script = job.find("./definition/script")
        self.assertIsNotNone(script)
        self.assertIn("withCredentials", script.text)
        self.assertIn("sonar-maven-plugin", script.text)
        self.assertIn("review_real_sonar_many.py", script.text)
        self.assertIn('MAX_ISSUES', script.text)
        self.assertIn('REVIEW_SECONDS', script.text)
        self.assertIn('review-progress.json', script.text)
        self.assertIn('verify_patch.py', script.text)
        self.assertIn("sonar_real_export.py", script.text)
        with tempfile.TemporaryDirectory() as temp:
            archive = Path(temp) / "agent.zip"
            _, count = local_e2e_pipeline.make_bundle(archive)
            self.assertGreater(count, 20)
            with zipfile.ZipFile(archive) as bundle:
                self.assertIn("codeguardian-core/codeguardian/runtime.py", bundle.namelist())
                self.assertIn("local_e2e/jenkins_tasks.py", bundle.namelist())
                self.assertIn("local_e2e/sonar_real_export.py", bundle.namelist())
                self.assertIn("local_e2e/review_real_sonar_many.py", bundle.namelist())
                self.assertIn("local_e2e/verify_patch.py", bundle.namelist())

    def test_progressive_run_all_uses_only_archived_real_model_counts(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            job = "fixture-local"
            metrics = [
                (1, {"project_key": "fixture-sonar", "attempted_count": 4,
                     "remaining_count": 3, "processed_this_run": 4}),
                (2, {"project_key": "fixture-sonar", "attempted_count": 7,
                     "remaining_count": 0, "processed_this_run": 3}),
            ]

            def fake_run(args):
                number, summary = metrics.pop(0)
                destination = root / (job + "-" + str(number))
                destination.mkdir()
                (destination / "review-summary.json").write_text(json.dumps(summary), encoding="utf-8")
                return number

            args = SimpleNamespace(
                job=job, sonar_project_key="fixture-sonar", max_builds=4, stall_runs=2,
            )
            with patch.object(local_e2e_pipeline, "EVIDENCE_DIR", root), \
                 patch.object(local_e2e_pipeline, "run", side_effect=fake_run) as mocked, \
                 patch.dict("os.environ", {"JENKINS_API_TOKEN": "unit-test-only"}):
                local_e2e_pipeline.run_all(args)
            self.assertEqual(mocked.call_count, 2)

    def test_progressive_run_all_stops_after_stalled_builds(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            job = "fixture-local"
            runs = [1, 2]

            def fake_run(args):
                number = runs.pop(0)
                directory = root / (job + "-" + str(number))
                directory.mkdir()
                (directory / "review-summary.json").write_text(json.dumps({
                    "project_key": "fixture-sonar", "attempted_count": 10,
                    "remaining_count": 387, "processed_this_run": 0,
                }), encoding="utf-8")
                return number

            args = SimpleNamespace(job=job, sonar_project_key="fixture-sonar",
                                   max_builds=9, stall_runs=2)
            with patch.object(local_e2e_pipeline, "EVIDENCE_DIR", root), \
                 patch.object(local_e2e_pipeline, "run", side_effect=fake_run) as mocked, \
                 patch.dict("os.environ", {"JENKINS_API_TOKEN": "unit-test-only"}):
                local_e2e_pipeline.run_all(args)
            self.assertEqual(mocked.call_count, 2)


if __name__ == "__main__":
    unittest.main()
