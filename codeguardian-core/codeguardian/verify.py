"""Credential-free Docker verification of immutable CodeGuardian review reports.

This is a separate trusted host-side command. The model reviewer never owns the
Docker socket. Untrusted build/test code only runs in temporary restricted
containers, never on the host and never with Sonar/model credentials.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import xml.etree.ElementTree as ET

from .cli import _clean_checkout
from .service import GuardianError, atomic_json, git_commit, safe_source, sha256, validate_change


MAX_TRACKED_FILES = 25_000
MAX_SOURCE_BYTES = 256 * 1024 * 1024
MAX_REPORT_BYTES = 24 * 1024 * 1024
MAX_LOG_BYTES = 4 * 1024 * 1024
IMAGE_DEFAULTS = {
    "java": "maven:3.9-eclipse-temurin-21",
    "python": "python:3.11-slim-bookworm",
}


def _read_report(path: Path) -> dict:
    if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_REPORT_BYTES:
        raise GuardianError("Review report is missing, symlinked or oversized")
    try:
        report = json.loads(path.read_text(encoding="utf-8"))  # NOSONAR: explicit CLI report path checked above
    except (OSError, UnicodeError, ValueError) as exc:
        raise GuardianError("Review report is not valid JSON") from exc
    if (not isinstance(report, dict) or report.get("product") != "CodeGuardian"
            or report.get("mode") != "review_only" or report.get("schema_version") != 1
            or not isinstance(report.get("suggestions"), list)
            or len(report["suggestions"]) > 20):
        raise GuardianError("Unsupported or oversized CodeGuardian review report")
    return report


def _source_path(relative: str) -> Path:
    if (not isinstance(relative, str) or not relative or len(relative) > 500
            or "\\" in relative or re.search(r"[\x00-\x1f:*?\"<>|]", relative)):
        raise GuardianError("Unsafe tracked source path")
    path = PurePosixPath(relative)
    if path.is_absolute() or any(part in {"", ".", "..", ".git"} for part in path.parts):
        raise GuardianError("Unsafe tracked source path")
    return Path(*path.parts)


def _tracked_files(repo: Path) -> list[tuple[Path, Path]]:
    try:
        raw = subprocess.check_output(
            ["git", "-C", str(repo), "ls-files", "--stage", "-z"],
            timeout=30, stderr=subprocess.DEVNULL,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise GuardianError("Could not inventory tracked files") from exc
    result = []
    root = repo.resolve(strict=True)
    size = 0
    for item in raw.split(b"\x00"):
        if not item:
            continue
        if len(result) >= MAX_TRACKED_FILES:
            raise GuardianError("Repository exceeds tracked-file safety limit")
        try:
            header, relative = item.split(b"\t", 1)
            mode, _, stage = header.split(b" ")
            path = _source_path(relative.decode("utf-8"))
        except (UnicodeError, ValueError) as exc:
            raise GuardianError("Malformed Git index entry") from exc
        if mode not in {b"100644", b"100755"} or stage != b"0":
            raise GuardianError("Symlinks, submodules and unresolved Git stages are unsupported")
        source = repo / path
        if (not source.is_file() or source.is_symlink()
                or not source.resolve(strict=True).is_relative_to(root)
                or any((repo.joinpath(*path.parts[:i])).is_symlink()
                       for i in range(1, len(path.parts)))):
            raise GuardianError("Unsafe or missing tracked file")
        size += source.stat().st_size
        if size > MAX_SOURCE_BYTES:
            raise GuardianError("Repository exceeds workspace byte budget")
        result.append((source, path))
    if not result:
        raise GuardianError("Repository contains no tracked files")
    return result


def _materialize(files: list[tuple[Path, Path]], destination: Path) -> None:
    for original, relative in files:
        target = destination / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        # The tracked inventory rejects symlinks; this scratch directory is new.
        shutil.copyfile(original, target)
        if os.name != "nt":
            target.chmod(0o755 if original.stat().st_mode & 0o111 else 0o644)


def _reconstruct(source: dict, proposed: str) -> bytes:
    # Caller must have validated the candidate using validate_change first.
    lines = source["lines"].copy()
    start = source["start_line"] - 1
    end = source["end_line"]
    original = lines[start:end]
    endings = {"\r\n" if part.endswith("\r\n") else "\n"
               for part in original if part.endswith("\n")}
    if len(endings) > 1:
        raise GuardianError("Mixed line endings cannot be reconstructed")
    newline = next(iter(endings), "\n")
    final = ("\r\n" if original[-1].endswith("\r\n") else
             "\n" if original[-1].endswith("\n") else "")
    parts = proposed.replace("\r\n", "\n").rstrip("\n").split("\n")
    lines[start:end] = [part + (final if i == len(parts) - 1 else newline)
                        for i, part in enumerate(parts)]
    return "".join(lines).encode("utf-8")


def _candidate(repo: Path, item: dict, language: str) -> tuple[dict, bytes]:
    if not isinstance(item, dict):
        raise GuardianError("Malformed proposal")
    relative = item.get("file")
    if (not isinstance(relative, str)
            or not relative.endswith(".java" if language == "java" else ".py")):
        raise GuardianError("Proposal language does not match verifier")
    kind = item.get("scope_kind")
    if kind not in {"line", "function"}:
        raise GuardianError("Review report lacks an explicit safe source scope")
    line = item.get("line")
    if type(line) is not int:
        raise GuardianError("Proposal line must be a positive integer")
    source = safe_source(repo, relative, line, scope=kind)
    for field, actual in (
        ("start_line", source["start_line"]), ("end_line", source["end_line"]),
        ("scope_kind", source["scope_kind"]), ("original_code", source["original"]),
        ("source_sha256", source["sha256"]),
    ):
        if item.get(field) != actual:
            raise GuardianError("Proposal does not match the tracked Git source: " + field)
    proposed = item.get("proposed_code")
    validated = validate_change(source, proposed)
    for field in ("patched_sha256", "diff"):
        if item.get(field) != validated[field]:
            raise GuardianError("Proposal verification fingerprint mismatch: " + field)
    after = _reconstruct(source, proposed)
    if sha256(after) != validated["patched_sha256"]:
        raise GuardianError("Reconstructed candidate hash differs from review report")
    return source, after


def _docker_environment() -> dict:
    # Never give host API tokens, signing keys or repository credentials to Docker.
    allowed = {
        "PATH", "PATHEXT", "SYSTEMROOT", "WINDIR", "COMSPEC",
        "TEMP", "TMP", "USERPROFILE", "HOME", "DOCKER_HOST", "DOCKER_CONTEXT",
    }
    return {key: value for key, value in os.environ.items() if key.upper() in allowed}


def _resolve_image(image: str) -> str:
    if not isinstance(image, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:/@-]{0,200}", image):
        raise GuardianError("Unsafe verifier image reference")
    # A remote Docker context would transfer proprietary source to another
    # machine. Only local Unix/npipe engines are supported in this release.
    explicit_host = os.getenv("DOCKER_HOST", "").strip()
    if explicit_host and not explicit_host.startswith(("unix://", "npipe://")):
        raise GuardianError("Remote Docker engines are disabled for source privacy")
    if shutil.which("docker") is None:
        raise GuardianError("Docker CLI missing. Install Docker Desktop/Engine and restart CodeGuardian")
    try:
        context = subprocess.run(
            ["docker", "context", "show"], capture_output=True, text=True,
            timeout=20, env=_docker_environment(),
        )
        if context.returncode or not context.stdout.strip():
            raise GuardianError("Could not identify the Docker context")
        endpoint = subprocess.run(
            ["docker", "context", "inspect", context.stdout.strip(),
             "--format", "{{.Endpoints.docker.Host}}"],
            capture_output=True, text=True, timeout=20, env=_docker_environment(),
        )
        if (endpoint.returncode or
                not endpoint.stdout.strip().startswith(("unix://", "npipe://"))):
            raise GuardianError("Docker must use a local Unix/npipe engine")
        daemon = subprocess.run(
            ["docker", "info", "--format", "{{.ServerVersion}}"],
            capture_output=True, text=True, timeout=20, env=_docker_environment(),
        )
        if daemon.returncode or not daemon.stdout.strip():
            raise GuardianError("Docker daemon is unavailable. Start Docker Desktop/Engine and retry")
        result = subprocess.run(
            ["docker", "image", "inspect", image, "--format", "{{.Id}}"],
            capture_output=True, text=True, timeout=20, env=_docker_environment(),
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise GuardianError("Docker preflight failed or timed out. Check Docker Desktop/Engine") from exc
    digest = result.stdout.strip()
    if result.returncode or not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
        raise GuardianError("Verifier image missing locally: " + image +
                            ". Install it manually with `docker pull " + image + "`")
    return digest


def _phase(
    workspace: Path, image_id: str, language: str, phase: str,
    log: Path, timeout: int, cache_volume: str | None,
) -> dict:
    cidfile = log.with_suffix(".cid")
    args = [
        "docker", "run", "--rm", "--pull", "never",
        "--cidfile", str(cidfile.resolve()),
        "--network", "none", "--read-only", "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges", "--pids-limit", "512",
        "--memory", "4g", "--cpus", "2",
        "--user", "10001:10001",
        # JNI/JNA libraries used by Java test suites need an executable /tmp.
        # This does not grant host filesystem or network access to the worker.
        "--tmpfs", "/tmp:rw,exec,nosuid,nodev,size=256m,mode=1777",
        "--mount", "type=bind,src=" + str(workspace.resolve()) + ",dst=/workspace",
        "--workdir", "/workspace", "--env", "HOME=/tmp",
    ]
    if cache_volume:
        args.extend(["--mount", "type=volume,src=" + cache_volume + ",dst=/deps,readonly"])
    if language == "java":
        if cache_volume:
            args.extend(["--env", "MAVEN_OPTS=-Dmaven.repo.local=/deps"])
        command = (["mvn", "-o", "-B", "-ntp", "-DskipTests", "test-compile"]
                   if phase == "compile" else ["mvn", "-o", "-B", "-ntp", "test"])
    else:
        command = (["python", "-m", "compileall", "-q", "-f", "/workspace"]
                   if phase == "compile" else ["python", "-m", "unittest", "discover", "-s", "tests", "-v"])
    args.extend(["--entrypoint", command[0], image_id, *command[1:]])
    try:
        process = subprocess.Popen(
            args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            env=_docker_environment(),
        )
    except OSError as exc:
        raise GuardianError("Docker verification process could not start") from exc

    capture_errors = []

    def capture() -> None:
        # Always drain Docker stdout, but never let untrusted output fill host disk.
        try:
            retained = 0
            with log.open("wb") as stream:
                while True:
                    chunk = process.stdout.read1(64 * 1024)
                    if not chunk:
                        break
                    remaining = MAX_LOG_BYTES - retained
                    if remaining > 0:
                        saved = chunk[:remaining]
                        stream.write(saved)
                        retained += len(saved)
                        if len(saved) < len(chunk):
                            stream.write(b"\n[LOG TRUNCATED]\n")
                    elif retained == MAX_LOG_BYTES:
                        stream.write(b"\n[LOG TRUNCATED]\n")
                        retained += 1
        except (OSError, ValueError) as exc:
            capture_errors.append(exc)

    reader = threading.Thread(target=capture, daemon=True)
    reader.start()
    try:
        exit_code = process.wait(timeout=timeout)
        timed_out = False
    except subprocess.TimeoutExpired:
        timed_out, exit_code = True, None
        process.kill()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass
    finally:
        reader.join(timeout=10)
        # Killing the docker CLI need not stop the daemon-side container.
        # A Docker-generated CID is the only identifier accepted for cleanup.
        if cidfile.is_file():
            cid = cidfile.read_text(encoding="ascii", errors="ignore").strip()
            if re.fullmatch(r"[a-f0-9]{64}", cid):
                try:
                    subprocess.run(["docker", "rm", "-f", cid], capture_output=True,
                                   timeout=20, env=_docker_environment())
                except (OSError, subprocess.SubprocessError):
                    pass
            cidfile.unlink(missing_ok=True)
    if reader.is_alive() or capture_errors or not log.is_file():
        raise GuardianError("Verifier could not capture container output")
    return {"exit_code": exit_code, "timed_out": timed_out,
            "log": log.name, "log_sha256": sha256(log.read_bytes())}


def _test_counts(workspace: Path, language: str, log: Path) -> dict | None:
    if language == "python":
        raw = log.read_text(encoding="utf-8", errors="replace")
        match = re.search(r"Ran (\d+) tests? in ", raw)
        skipped = re.search(r"OK \(skipped=(\d+)\)", raw)
        return ({"tests": int(match.group(1)), "failures": 0, "errors": 0,
                 "skipped": int(skipped.group(1)) if skipped else 0}
                if match else None)
    reports = list(workspace.rglob("surefire-reports/TEST-*.xml"))
    if not reports or len(reports) > 5000:
        return None
    totals = {"tests": 0, "failures": 0, "errors": 0, "skipped": 0}
    for path in reports:
        if (path.is_symlink()
                or any(parent.is_symlink() for parent in path.parents
                       if parent != workspace and parent.is_relative_to(workspace))
                or path.stat().st_size > 1024 * 1024):
            return None
        try:
            root = ET.parse(path).getroot()
            if root.tag not in {"testsuite", "testsuites"}:
                return None
            for field in totals:
                if field not in root.attrib:
                    if field == "skipped":
                        continue
                    return None
                number = int(root.attrib[field])
                if number < 0 or number > 1_000_000:
                    return None
                totals[field] += number
        except (OSError, ValueError, ET.ParseError):
            return None
    return totals if totals["tests"] > 0 else None


def _gates(
    workspace: Path, image: str, language: str, logs: Path,
    prefix: str, timeout: int, cache_volume: str | None,
) -> dict:
    result = {"status": "INCONCLUSIVE", "compilation": None, "tests": None}
    compile_log = logs / (prefix + "-compile.log")
    result["compilation"] = _phase(workspace, image, language, "compile", compile_log, timeout, cache_volume)
    if result["compilation"]["exit_code"] != 0 or result["compilation"]["timed_out"]:
        result["status"] = "COMPILE_FAILED_OR_ENVIRONMENT"
        return result
    test_log = logs / (prefix + "-tests.log")
    result["tests"] = _phase(workspace, image, language, "test", test_log, timeout, cache_volume)
    if result["tests"]["exit_code"] != 0 or result["tests"]["timed_out"]:
        result["status"] = "TEST_FAILED_OR_ENVIRONMENT"
        return result
    counts = _test_counts(workspace, language, test_log)
    result["test_counts"] = counts
    if (not counts or counts["tests"] <= counts["skipped"]
            or counts["failures"] or counts["errors"]):
        result["status"] = "INCONCLUSIVE_NO_PASSING_TEST_EVIDENCE"
    else:
        result["status"] = "TESTS_PASS"
    return result


def verify(
    *, repository: Path, report_path: Path, output: Path, language: str,
    image: str, timeout: int = 600, max_candidates: int = 3,
    maven_cache_volume: str | None = None,
) -> dict:
    if language not in IMAGE_DEFAULTS or not 30 <= timeout <= 1800 or not 1 <= max_candidates <= 20:
        raise GuardianError("Invalid verifier language, timeout or candidate budget")
    if maven_cache_volume and (language != "java" or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}", maven_cache_volume)):
        raise GuardianError("Invalid Maven cache volume")
    if output.suffix != ".json" or output.is_symlink() or not output.parent.is_dir():
        raise GuardianError("Verification report must have an existing, safe .json parent")
    repo = repository.resolve(strict=True)
    if not repo.is_dir() or repository.is_symlink():
        raise GuardianError("Invalid repository path")
    if output.resolve(strict=False).is_relative_to(repo):
        raise GuardianError("Verification outputs must be outside the source checkout")
    _clean_checkout(repo)
    commit = git_commit(repo)
    review = _read_report(report_path)
    if (review.get("commit") != commit or review.get("repository") != repo.name
            or review.get("changes_applied") is not False
            or review.get("deployment_authorized") is not False):
        raise GuardianError("Review provenance does not match the pristine checkout")
    entries = review["suggestions"]
    if not entries:
        raise GuardianError("Review contains no suggestions to verify")
    if len(entries) > max_candidates:
        raise GuardianError("Review exceeds verification budget; use a bounded report")
    candidates = []
    for item in entries:
        source, after = _candidate(repo, item, language)
        candidates.append((item, source, after))
    tracked = _tracked_files(repo)
    image_id = _resolve_image(image)
    if git_commit(repo) != commit:
        raise GuardianError("Repository changed during verification preparation")
    _clean_checkout(repo)
    log_dir = output.parent / (output.stem + "-logs")
    if log_dir.is_symlink() or (log_dir.exists() and any(log_dir.iterdir())):
        raise GuardianError("Verification log destination is a symlink or already contains files")
    log_dir.mkdir(exist_ok=True)
    result = {
        "schema_version": 1, "product": "CodeGuardian",
        "mode": "isolated_verification", "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "repository": repo.name, "commit": commit, "source_report_sha256": sha256(report_path.read_bytes()),  # NOSONAR: validated report path
        "language": language, "worker_image_id": image_id,
        "isolation": {"network": "none", "user": "10001:10001", "read_only_root": True,
                      "capabilities": "none", "host_source_mounted": False,
                      "docker_socket_mounted": False},
        "baseline": None, "proposals": [], "source_modified": False,
        "changes_applied_to_original": False, "automatic_merge_authorized": False,
    }
    with tempfile.TemporaryDirectory(prefix="codeguardian-verify-") as temp:
        temp_root = Path(temp)
        # Freeze an immutable tracked-file snapshot once. Candidate workspaces
        # must never be recopied from a potentially changing host checkout or
        # from baseline outputs (which contain compiled classes and test files).
        snapshot = temp_root / "snapshot"
        snapshot.mkdir()
        _materialize(tracked, snapshot)
        if git_commit(repo) != commit:
            raise GuardianError("Git revision changed while snapshotting sources")
        _clean_checkout(repo)
        frozen = [(snapshot / relative, relative) for _, relative in tracked]
        baseline = temp_root / "baseline"
        baseline.mkdir()
        _materialize(frozen, baseline)
        if language == "java" and not (baseline / "pom.xml").is_file():
            raise GuardianError("Java verification requires a tracked root pom.xml")
        if language == "python" and not (baseline / "tests").is_dir():
            raise GuardianError("Python verification requires tracked unittest tests/")
        result["baseline"] = _gates(
            baseline, image_id, language, log_dir, "baseline", timeout, maven_cache_volume,
        )
        if result["baseline"]["status"] == "TESTS_PASS":
            for index, (item, source, patched) in enumerate(candidates, 1):
                workspace = temp_root / ("candidate-" + str(index))
                workspace.mkdir()
                _materialize(frozen, workspace)
                target = workspace / _source_path(source["file"])
                if sha256(target.read_bytes()) != source["sha256"]:
                    raise GuardianError("Temporary source differs from verified baseline")
                target.write_bytes(patched)
                if sha256(target.read_bytes()) != item["patched_sha256"]:
                    raise GuardianError("Candidate patch changed during materialization")
                verdict = _gates(
                    workspace, image_id, language, log_dir,
                    "candidate-" + str(index), timeout, maven_cache_volume,
                )
                # A proposal cannot silently shrink the suite or increase
                # skipped tests while still claiming validation success.
                if verdict["status"] == "TESTS_PASS":
                    original_tests = result["baseline"]["test_counts"]
                    candidate_tests = verdict["test_counts"]
                    if (candidate_tests["tests"] < original_tests["tests"]
                            or candidate_tests["skipped"] > original_tests["skipped"]
                            or (candidate_tests["tests"] - candidate_tests["skipped"])
                            < (original_tests["tests"] - original_tests["skipped"])):
                        verdict["status"] = "TEST_COVERAGE_REGRESSED"
                verdict.update({"sonar_key": item.get("sonar_key"), "id": item.get("id"),
                                "file": source["file"], "start_line": source["start_line"],
                                "end_line": source["end_line"],
                                "patched_sha256": item["patched_sha256"]})
                result["proposals"].append(verdict)
        else:
            result["proposals"] = [
                {"id": item.get("id"), "sonar_key": item.get("sonar_key"),
                 "status": "BLOCKED_UNHEALTHY_BASELINE"}
                for item, _, _ in candidates
            ]
    # Fail closed if the tracked checkout was edited by another process.
    if git_commit(repo) != commit:
        raise GuardianError("Original Git revision changed during isolated verification")
    _clean_checkout(repo)
    result["status"] = (
        "VALIDATED" if result["proposals"] and
        all(item["status"] == "TESTS_PASS" for item in result["proposals"])
        else "NOT_VALIDATED"
    )
    atomic_json(output, result)
    return result


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="codeguardian-verify",
        description="Credential-free, Docker-isolated compile/test gate; never applies upstream changes",
    )
    parser.add_argument("--repository", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True, help="Original CodeGuardian review JSON")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--language", choices=("java", "python"), required=True)
    parser.add_argument("--image", help="Locally installed, trusted verifier image (resolved to SHA-256)")
    parser.add_argument("--maven-cache-volume", help="Optional explicitly curated credential-free Maven volume (offline, read-only)")
    parser.add_argument("--timeout", type=int, default=600, help="Seconds per compile/test gate (30–1800)")
    parser.add_argument("--max-candidates", type=int, default=3, help="Maximum independent candidates (1–20)")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        outcome = verify(
            repository=args.repository, report_path=args.report, output=args.output,
            language=args.language, image=args.image or IMAGE_DEFAULTS[args.language],
            timeout=args.timeout, max_candidates=args.max_candidates,
            maven_cache_volume=args.maven_cache_volume,
        )
    except (GuardianError, OSError) as exc:
        print("CodeGuardian verification failed closed: " + str(exc), file=sys.stderr)
        return 3
    print("CodeGuardian verification | " + outcome["status"] +
          " | candidates=" + str(len(outcome["proposals"])) +
          " | upstream=UNCHANGED | merge=DENIED")
    return 0 if outcome["status"] == "VALIDATED" else 2


if __name__ == "__main__":
    raise SystemExit(main())
