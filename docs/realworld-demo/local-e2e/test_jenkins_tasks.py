"""Offline contract tests for the Jenkins real-evidence collection helpers."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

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


if __name__ == "__main__":
    unittest.main()
