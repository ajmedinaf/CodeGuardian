"""Verifier tests: report tampering, temporary source materialization and gates."""

from __future__ import annotations

import json
import io
from pathlib import Path
import subprocess

import pytest

from codeguardian import service, verify


@pytest.fixture
def source_repo(tmp_path):
    repo = tmp_path / "project"
    repo.mkdir()
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "test@example.test"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "Tests"], check=True)
    (repo / "src").mkdir()
    (repo / "tests").mkdir()
    (repo / "src" / "__init__.py").write_text("", encoding="utf-8")
    (repo / "src" / "mathlib.py").write_text(
        "def calculate(value):\n"
        "    result = value + 1\n"
        "    return result\n",
        encoding="utf-8",
    )
    (repo / "tests" / "test_mathlib.py").write_text(
        "import unittest\n"
        "from src.mathlib import calculate\n"
        "class TestCalculate(unittest.TestCase):\n"
        "    def test_calculation(self):\n"
        "        self.assertEqual(calculate(2), 3)\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "test repo"], check=True)
    return repo


def review_file(source_repo, destination, replacement):
    source = service.safe_source(source_repo, "src/mathlib.py", 2, scope="function")
    change = service.validate_change(source, replacement)
    report = {
        "schema_version": 1,
        "product": "CodeGuardian",
        "mode": "review_only",
        "repository": source_repo.name,
        "commit": service.git_commit(source_repo),
        "changes_applied": False,
        "deployment_authorized": False,
        "suggestions": [{
            "id": "TEST-1", "sonar_key": "SYNTHETIC-1", "file": source["file"],
            "line": 2, "start_line": source["start_line"], "end_line": source["end_line"],
            "scope_kind": "function", "original_code": source["original"],
            "source_sha256": source["sha256"], **change,
        }],
    }
    destination.write_text(json.dumps(report), encoding="utf-8")
    return source, report


def test_report_revalidation_blocks_tampered_source_and_diff(source_repo, tmp_path):
    source = service.safe_source(source_repo, "src/mathlib.py", 2, "function")
    replacement = source["original"].replace("value + 1", "(value + 1)")
    report_file = tmp_path / "review.json"
    _, report = review_file(source_repo, report_file, replacement)
    item = report["suggestions"][0]
    assert verify._candidate(source_repo, item, "python")[1] != source["raw"]
    for field, value in (
        ("start_line", 9999), ("source_sha256", "0" * 64),
        ("diff", "untrusted"), ("original_code", "fake"),
        ("scope_kind", "line"), ("patched_sha256", "1" * 64),
    ):
        invalid = dict(item, **{field: value})
        with pytest.raises(service.GuardianError):
            verify._candidate(source_repo, invalid, "python")


def test_materialize_only_tracked_files_and_reject_symlink(source_repo, tmp_path):
    (source_repo / "secrets-untracked.txt").write_text("untracked", encoding="utf-8")
    files = verify._tracked_files(source_repo)
    sandbox = tmp_path / "safe"
    sandbox.mkdir()
    verify._materialize(files, sandbox)
    assert not (sandbox / "secrets-untracked.txt").exists()
    assert (sandbox / "src" / "mathlib.py").is_file()
    for bad in ("../outside.py", "src\\evil.py", "src/:evil.py"):
        with pytest.raises(service.GuardianError):
            verify._source_path(bad)


def test_verification_report_produces_gated_success_without_modifying_repo(
    source_repo, tmp_path, monkeypatch,
):
    original = (source_repo / "src" / "mathlib.py").read_bytes()
    current = service.safe_source(source_repo, "src/mathlib.py", 2, "function")["original"]
    report_path = tmp_path / "review.json"
    review_file(source_repo, report_path, current.replace("value + 1", "(value + 1)"))
    called = []
    monkeypatch.setattr(verify, "_resolve_image", lambda image: "sha256:" + "a" * 64)

    def fake_gates(workspace, image, language, logs, prefix, timeout, cache):
        assert language == "python" and image.startswith("sha256:")
        called.append((prefix, (workspace / "src/mathlib.py").read_text()))
        return {"status": "TESTS_PASS", "test_counts": {
            "tests": 1, "failures": 0, "errors": 0, "skipped": 0,
        }}

    monkeypatch.setattr(verify, "_gates", fake_gates)
    output = tmp_path / "proof.json"
    result = verify.verify(
        repository=source_repo, report_path=report_path, output=output,
        language="python", image="trusted:test",
    )
    assert result["status"] == "VALIDATED"
    assert len(called) == 2 and called[0][0] == "baseline"
    assert "value + 1" in called[0][1] and "(value + 1)" in called[1][1]
    assert result["automatic_merge_authorized"] is False
    assert json.loads(output.read_text())["status"] == "VALIDATED"
    assert (source_repo / "src/mathlib.py").read_bytes() == original


@pytest.mark.parametrize("baseline_state,expected", [
    ("TEST_FAILED_OR_ENVIRONMENT", "BLOCKED_UNHEALTHY_BASELINE"),
    ("COMPILE_FAILED_OR_ENVIRONMENT", "BLOCKED_UNHEALTHY_BASELINE"),
    ("TESTS_PASS", "TEST_FAILED_OR_ENVIRONMENT"),
])
def test_verification_fails_closed_on_baseline_or_candidate(
    source_repo, tmp_path, monkeypatch, baseline_state, expected,
):
    original = service.safe_source(source_repo, "src/mathlib.py", 2, "function")["original"]
    report_path = tmp_path / "review.json"
    review_file(source_repo, report_path, original.replace("value + 1", "value + 2"))
    monkeypatch.setattr(verify, "_resolve_image", lambda image: "sha256:" + "a" * 64)

    def fake_gates(workspace, image, language, logs, prefix, timeout, cache):
        return {"status": baseline_state if prefix == "baseline" else "TEST_FAILED_OR_ENVIRONMENT"}

    monkeypatch.setattr(verify, "_gates", fake_gates)
    result = verify.verify(
        repository=source_repo, report_path=report_path, output=tmp_path / "proof.json",
        language="python", image="trusted:test",
    )
    assert result["status"] == "NOT_VALIDATED"
    assert result["proposals"][0]["status"] == expected
    assert result["automatic_merge_authorized"] is False


def test_candidate_cannot_reduce_test_count_or_increase_skips(
    source_repo, tmp_path, monkeypatch,
):
    original = service.safe_source(source_repo, "src/mathlib.py", 2, "function")["original"]
    report_path = tmp_path / "review.json"
    review_file(source_repo, report_path, original.replace("value + 1", "(value + 1)"))
    monkeypatch.setattr(verify, "_resolve_image", lambda image: "sha256:" + "a" * 64)

    def fake_gates(workspace, image, language, logs, prefix, timeout, cache):
        counts = ({"tests": 3, "failures": 0, "errors": 0, "skipped": 1}
                  if prefix == "baseline" else
                  {"tests": 2, "failures": 0, "errors": 0, "skipped": 1})
        return {"status": "TESTS_PASS", "test_counts": counts}

    monkeypatch.setattr(verify, "_gates", fake_gates)
    outcome = verify.verify(
        repository=source_repo, report_path=report_path,
        output=tmp_path / "proof.json", language="python", image="trusted:test",
    )
    assert outcome["status"] == "NOT_VALIDATED"
    assert outcome["proposals"][0]["status"] == "TEST_COVERAGE_REGRESSED"


def test_gates_require_actual_tests_not_only_exit_zero(tmp_path, monkeypatch):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    logs = tmp_path / "logs"
    logs.mkdir()

    def fake_phase(workspace, image_id, language, phase, log, timeout, cache):
        log.write_text("Ran 0 tests in 0.001s\nOK\n", encoding="utf-8")
        return {"exit_code": 0, "timed_out": False, "log": log.name}

    monkeypatch.setattr(verify, "_phase", fake_phase)
    result = verify._gates(workspace, "sha256:" + "a" * 64, "python", logs, "zero", 30, None)
    assert result["status"] == "INCONCLUSIVE_NO_PASSING_TEST_EVIDENCE"


def test_java_surefire_evidence_counts_are_checked(tmp_path):
    reports = tmp_path / "target" / "surefire-reports"
    reports.mkdir(parents=True)
    a = reports / "TEST-a.xml"
    b = reports / "TEST-b.xml"
    a.write_text('<testsuite tests="3" failures="0" errors="0" skipped="1"/>', encoding="utf-8")
    b.write_text('<testsuite tests="2" failures="0" errors="0" skipped="0"/>', encoding="utf-8")
    totals = verify._test_counts(tmp_path, "java", tmp_path / "unused.log")
    assert totals == {"tests": 5, "failures": 0, "errors": 0, "skipped": 1}
    b.write_text('<testsuite tests="2" failures="1" errors="0" skipped="0"/>', encoding="utf-8")
    assert verify._test_counts(tmp_path, "java", tmp_path / "unused.log")["failures"] == 1
    b.write_text('<testsuite tests="not-a-number" failures="0" errors="0"/>', encoding="utf-8")
    assert verify._test_counts(tmp_path, "java", tmp_path / "unused.log") is None


def test_verifier_forbids_writing_proof_inside_checked_out_project(source_repo, tmp_path):
    original = service.safe_source(source_repo, "src/mathlib.py", 2, "function")["original"]
    report = tmp_path / "review.json"
    review_file(source_repo, report, original.replace("value + 1", "(value + 1)"))
    with pytest.raises(service.GuardianError, match="outside"):
        verify.verify(
            repository=source_repo, report_path=report,
            output=source_repo / "proof.json", language="python", image="trusted:test",
        )
    assert not (source_repo / "proof.json").exists()


def test_docker_worker_uses_restricted_flags_and_no_host_api_token(tmp_path, monkeypatch):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    image = "sha256:" + "b" * 64
    monkeypatch.setenv("SONAR_TOKEN", "must-never-appear")
    seen = []

    class FakeProcess:
        stdout = io.BytesIO(b"Unit smoke output\n")

        def wait(self, timeout):
            return 0

    def fake_popen(args, **kwargs):
        seen.append((args, kwargs))
        Path(args[args.index("--cidfile") + 1]).write_text("a" * 64)
        return FakeProcess()

    monkeypatch.setattr(verify.subprocess, "Popen", fake_popen)
    monkeypatch.setattr(verify.subprocess, "run",
                        lambda *args, **kwargs: subprocess.CompletedProcess(args, 0))
    report = verify._phase(workspace, image, "python", "compile", tmp_path / "compile.log", 30, None)
    assert report["exit_code"] == 0
    command, kwargs = seen[0]
    for item in ("--network", "none", "--read-only", "--cap-drop",
                 "ALL", "--user", "10001:10001", "--pull", "never"):
        assert item in command
    assert "exec" in command[command.index("--tmpfs") + 1]
    assert command[command.index("--entrypoint") + 1] == "python"
    assert "must-never-appear" not in repr(command)
    assert "SONAR_TOKEN" not in kwargs["env"]


def test_docker_worker_caps_untrusted_stdout_and_kills_on_timeout(tmp_path, monkeypatch):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    seen = {"killed": 0, "removed": 0}

    class FakeProcess:
        stdout = io.BufferedReader(io.BytesIO(b"x" * (verify.MAX_LOG_BYTES + 1024)))

        def wait(self, timeout):
            if seen["killed"] == 0:
                raise subprocess.TimeoutExpired(["docker", "run"], timeout)
            return -9

        def kill(self):
            seen["killed"] += 1

    def fake_popen(args, **kwargs):
        Path(args[args.index("--cidfile") + 1]).write_text("a" * 64)
        return FakeProcess()

    def fake_run(args, **kwargs):
        if args[:3] == ["docker", "rm", "-f"]:
            seen["removed"] += 1
        return subprocess.CompletedProcess(args, 0)

    monkeypatch.setattr(verify.subprocess, "Popen", fake_popen)
    monkeypatch.setattr(verify.subprocess, "run", fake_run)
    log = tmp_path / "bounded.log"
    result = verify._phase(workspace, "sha256:" + "c" * 64, "python", "test", log, 30, None)
    assert result["timed_out"] is True
    assert seen == {"killed": 1, "removed": 1}
    assert log.stat().st_size < verify.MAX_LOG_BYTES + 100
    assert b"[LOG TRUNCATED]" in log.read_bytes()


def test_remote_docker_daemon_is_rejected_before_source_transfer(monkeypatch):
    monkeypatch.setenv("DOCKER_HOST", "tcp://untrusted.example:2375")
    with pytest.raises(service.GuardianError, match="Remote Docker"):
        verify._resolve_image("maven:3.9-eclipse-temurin-21")
