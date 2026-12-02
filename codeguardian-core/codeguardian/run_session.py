"""One-action local orchestration of the existing review and isolated verifier.

The web process never imports a target project or executes its build on the host.
The existing reviewer and verifier remain separate child processes: only the
reviewer receives model/Sonar credentials; verification gets an allowlisted env.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
import copy
import json
import os
import re
import subprocess
import sys
import threading
from urllib.parse import urlsplit
from uuid import uuid4

from .cli import _clean_checkout
from .service import GuardianError, git_commit, secure_endpoint
from .verify import IMAGE_DEFAULTS, _docker_environment, _resolve_image


MAX_INPUT_BYTES = 8192
MAX_REPORT_BYTES = 24 * 1024 * 1024
DEFAULT_MODEL = "auto"
PROJECT_RE = re.compile(r"[\w.:-]{1,255}", re.ASCII)
MODEL_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}")
IMAGE_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/@-]{0,200}")
VOLUME_RE = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}")


def _string(value: object, name: str, *, maximum: int = 1024) -> str:
    if not isinstance(value, str) or len(value) > maximum or "\x00" in value:
        raise GuardianError(name + " must be a valid string")
    return value.strip()


@dataclass(frozen=True)
class RunRequest:
    repository: Path
    project: str
    sonar_url: str
    sonar_hosts: str
    sonar_token: str
    provider: str
    model: str
    verify_requested: bool
    max_issues: int
    image: str
    maven_cache_volume: str | None
    allow_external_code: bool
    language: str | None
    scanner: str = "sonar"
    allow_model_download: bool = False
    allow_scanner_download: bool = False

    @classmethod
    def from_json(cls, data: object) -> "RunRequest":
        if not isinstance(data, dict):
            raise GuardianError("The review request must be a JSON object")
        allowed = {
            "repository", "project", "sonar_url", "sonar_token", "provider",
            "model", "verify", "max_issues", "image", "maven_cache_volume",
            "allow_external_code", "scanner", "allow_model_download", "allow_scanner_download",
        }
        if set(data) - allowed:
            raise GuardianError("Unsupported review option")
        raw_path = _string(data.get("repository"), "Repository path", maximum=2048)
        if not raw_path:
            raise GuardianError("Select a Git repository folder")
        supplied_path = Path(raw_path).expanduser()
        if supplied_path.is_symlink():
            raise GuardianError("Repository root cannot be a symlink")
        try:
            repo = supplied_path.resolve(strict=True)
        except OSError as exc:
            raise GuardianError("Repository folder does not exist") from exc
        if not repo.is_dir():
            raise GuardianError("Repository path is not a folder")
        git_commit(repo)
        scanner = _string(data.get("scanner", "sonar" if data.get("project") else "opengrep"),
                          "Scanner", maximum=16)
        if scanner not in {"sonar", "opengrep"}:
            raise GuardianError("Choose OpenGrep or SonarQube")

        project = _string(data.get("project", ""), "SonarQube project", maximum=255)
        if scanner == "sonar" and not PROJECT_RE.fullmatch(project):
            raise GuardianError("Enter a valid SonarQube project key")
        sonar_url = _string(
            data.get("sonar_url", os.getenv("SONARQUBE_HOST_URL") or "http://127.0.0.1:9000"),
            "SonarQube URL",
        ).rstrip("/")
        host = ""
        if scanner == "sonar":
            host = urlsplit(sonar_url).hostname or ""
            if not host:
                raise GuardianError("Enter a valid SonarQube URL")
            # SonarQube hosts are supplied explicitly and remote HTTP is blocked.
            sonar_url = secure_endpoint(sonar_url, allow_hosts=host, loopback=True)
        else:
            sonar_url = ""
        provider = _string(data.get("provider", "ollama"), "Provider", maximum=16)
        if provider not in {"ollama", "openai"}:
            raise GuardianError("Provider must be Ollama or OpenAI")
        default_model = ("auto" if scanner == "opengrep" else "qwen2.5-coder:3b") if provider == "ollama" else "gpt-4o-mini"
        model = _string(data.get("model") or default_model, "Model", maximum=128)
        if not MODEL_RE.fullmatch(model):
            raise GuardianError("Invalid model identifier")
        token = _string(data.get("sonar_token", ""), "SonarQube token", maximum=4096)
        external = data.get("allow_external_code", False)
        if type(external) is not bool:
            raise GuardianError("Invalid external transfer consent")
        if provider == "openai" and not external:
            raise GuardianError("OpenAI requires explicit consent to send source code")
        download = data.get("allow_model_download", False)
        if type(download) is not bool:
            raise GuardianError("Invalid local model download consent")
        scanner_download = data.get("allow_scanner_download", False)
        if type(scanner_download) is not bool:
            raise GuardianError("Invalid local scanner download consent")
        verify_requested = data.get("verify", True)
        if type(verify_requested) is not bool:
            raise GuardianError("Invalid verification option")
        max_issues = data.get("max_issues", 1)
        if type(max_issues) is not int or not 1 <= max_issues <= 3:
            raise GuardianError("Review supports 1–3 issues in the local app")
        image = _string(data.get("image", ""), "Docker image", maximum=201)
        if image and not IMAGE_RE.fullmatch(image):
            raise GuardianError("Invalid Docker image reference")
        cache = _string(data.get("maven_cache_volume", ""), "Maven cache", maximum=128)
        if cache and not VOLUME_RE.fullmatch(cache):
            raise GuardianError("Invalid Maven cache volume")
        # Automatic verification has narrowly specified supported layouts.
        language = "java" if (repo / "pom.xml").is_file() else (
            "python" if (repo / "tests").is_dir() and
            any((repo / "tests").rglob("test*.py")) else None
        )
        if repo == Path.home().resolve() or (Path.home() / ".codeguardian").resolve().is_relative_to(repo):
            raise GuardianError("Use a project repository, not your home directory")
        return cls(
            repository=repo, project=project, sonar_url=sonar_url,
            sonar_hosts=host, sonar_token=token, provider=provider, model=model,
            verify_requested=verify_requested, max_issues=max_issues,
            image=image, maven_cache_volume=cache or None,
            allow_external_code=external, language=language, scanner=scanner,
            allow_model_download=download, allow_scanner_download=scanner_download,
        )


def _read_json(path: Path) -> dict:
    if not path.is_file() or path.is_symlink() or path.stat().st_size > MAX_REPORT_BYTES:
        raise GuardianError("Run report was not created or exceeds the limit")
    try:
        result = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, ValueError) as exc:
        raise GuardianError("Run report is not valid JSON") from exc
    if not isinstance(result, dict):
        raise GuardianError("Run report must be a JSON object")
    return result


def _run_process(argv: list[str], environment: dict[str, str], timeout: int, cwd: Path) -> int:
    try:
        process = subprocess.run(
            argv, cwd=cwd, env=environment, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, timeout=timeout,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise GuardianError("The CodeGuardian worker could not complete") from exc
    # Never surface stderr or stdout: LLM/server failures may include private
    # source, tokens or environment details. Outcomes come from signed-off JSON.
    return process.returncode


def _snapshot_checkout(source: Path, folder: Path) -> Path:
    """Review the committed HEAD in a separate checkout, including dirty repositories."""
    target = folder / "checkout"
    commit = git_commit(source)
    # Never copy the developer's uncommitted changes or execute Git hooks.
    env = os.environ.copy()
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["GIT_CONFIG_GLOBAL"] = os.devnull
    env["GIT_TERMINAL_PROMPT"] = "0"
    commands = (
        ["git", "-c", "core.hooksPath=" + str(folder / "empty-hooks"), "clone",
         "--no-hardlinks", "--no-checkout", "--", str(source), str(target)],
        ["git", "-C", str(target), "-c", "core.hooksPath=" + str(folder / "empty-hooks"),
         "checkout", "--detach", commit],
    )
    for argv in commands:
        try:
            result = subprocess.run(argv, cwd=folder, env=env,
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                    timeout=180, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        except (OSError, subprocess.SubprocessError) as exc:
            raise GuardianError("Could not prepare a separate Git checkout") from exc
        if result.returncode:
            raise GuardianError("Could not create an isolated checkout of the committed revision")
    if git_commit(target) != commit:
        raise GuardianError("Source revision changed while preparing the snapshot")
    _clean_checkout(target)
    return target


class RunSession:
    """At most one background run with bounded, downloadable local evidence."""

    def __init__(self, runs_root: Path | None = None) -> None:
        self.root = runs_root or Path.home() / ".codeguardian" / "runs"
        self._lock = threading.Lock()
        self._status: dict = {
            "state": "idle", "stage": "ready",
            "detail": "Choose a repository to begin.",
            "id": None, "summary": None, "verification": None, "candidates": [],
            "report_ready": False, "proof_ready": False,
        }
        self._run_dir: Path | None = None
        self._restore_latest()

    def _restore_latest(self) -> None:
        """Keep yesterday's evidence one click away after reopening the app."""
        if not self.root.is_dir() or self.root.is_symlink():
            return
        try:
            folders = sorted(self.root.iterdir(), reverse=True)
        except OSError:
            return
        for folder in folders[:30]:
            if not folder.is_dir() or folder.is_symlink():
                continue
            try:
                review = _read_json(folder / "review.json")
                if (review.get("product") != "CodeGuardian" or
                        review.get("mode") != "review_only" or
                        review.get("changes_applied") is not False):
                    continue
                proof = None
                if (folder / "proof.json").is_file() and not (folder / "proof.json").is_symlink():
                    result = _read_json(folder / "proof.json")
                    if (result.get("product") == "CodeGuardian" and
                            result.get("mode") == "isolated_verification" and
                            result.get("commit") == review.get("commit")):
                        proof = result
                self._run_dir = folder
                self._status = {
                    "state": "finished", "stage": "done",
                    "detail": "Previous review restored. Start another review or download its evidence.",
                    "id": folder.name, "summary": review.get("summary"),
                    "verification": ({"status": proof.get("status"),
                                       "baseline": proof.get("baseline"),
                                       "proposals": proof.get("proposals", [])}
                                      if proof else
                                      {"status": "NOT_RUN", "reason": "No matching proof saved"}),
                    "candidates": self._candidates(review, proof),
                    "report_ready": True, "proof_ready": proof is not None,
                }
                return
            except (GuardianError, OSError, ValueError):
                continue

    def snapshot(self) -> dict:
        with self._lock:
            return copy.deepcopy(self._status)

    def _change(self, **changes: object) -> None:
        with self._lock:
            self._status.update(changes)

    def start(self, data: object) -> str:
        with self._lock:
            if self._status["state"] == "running":
                raise GuardianError("A review is already running")
        request = RunRequest.from_json(data)
        with self._lock:
            if self._status["state"] == "running":
                raise GuardianError("A review is already running")
            self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
            rid = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid4().hex[:12]
            folder = self.root / rid
            folder.mkdir(mode=0o700)
            self._run_dir = folder
            self._status = {
                "state": "running", "stage": "reviewing",
                "detail": ("Preparing permitted local downloads, then scanning source. "
                           "First setup can take longer." if
                           request.allow_model_download or request.allow_scanner_download else
                           "Scanning source and generating bounded proposals."),
                "id": rid, "summary": None, "verification": None, "candidates": [],
                "report_ready": False, "proof_ready": False,
            }
        thread = threading.Thread(target=self._execute, args=(request, folder), daemon=True)
        thread.start()
        return rid

    def _execute(self, request: RunRequest, folder: Path) -> None:
        review_file = folder / "review.json"
        proof_file = folder / "proof.json"
        try:
            checkout = _snapshot_checkout(request.repository, folder)
            environment = os.environ.copy()
            if request.sonar_token:
                environment["SONAR_TOKEN"] = request.sonar_token
            review_args = [
                sys.executable, "-m", "codeguardian.cli",
                "--repository", str(checkout),
                "--scanner", request.scanner,
                "--output", str(review_file),
                "--sonar-url", request.sonar_url, "--sonar-hosts", request.sonar_hosts,
                "--provider", request.provider, "--model", request.model,
                "--scope", "auto", "--max-issues", str(request.max_issues),
            ]
            if request.scanner == "sonar":
                review_args.extend(["--project", request.project])
            if request.allow_model_download and request.provider == "ollama":
                review_args.append("--install-model")
            if request.allow_scanner_download and request.scanner == "opengrep":
                review_args.append("--install-scanner")
            if request.allow_external_code:
                review_args.append("--allow-external-code")
            exit_code = _run_process(
                review_args, environment,
                timeout=(request.max_issues * 180 + 60 +
                         (3600 if request.allow_model_download else 0) +
                         (300 if request.allow_scanner_download else 0)),
                cwd=folder,
            )
            # No model or Sonar secrets are sent to the verifier.
            del environment
            if exit_code not in (0, 2) or not review_file.is_file():
                raise GuardianError(
                    "Review failed. Check the local scanner, model availability, "
                    "or optional SonarQube connection."
                )
            review = _read_json(review_file)
            if review.get("product") != "CodeGuardian" or review.get("mode") != "review_only":
                raise GuardianError("Reviewer produced an unsupported report")
            proposals = review.get("suggestions") or []
            self._change(
                summary=review.get("summary"),
                candidates=self._candidates(review, None),
                report_ready=True,
            )
            if not proposals:
                self._change(
                    state="finished", stage="done",
                    detail="No accepted proposals. Review the rejected findings in the report.",
                    verification={"status": "NOT_RUN", "reason": "No accepted proposals"},
                )
                return
            if not request.verify_requested:
                self._change(
                    state="finished", stage="done",
                    detail="Review saved. Verification was disabled.",
                    verification={"status": "NOT_RUN", "reason": "Verification disabled"},
                )
                return
            if request.language is None:
                self._change(
                    state="finished", stage="done",
                    detail="Review saved; this repository has no supported Maven or unittest test layout.",
                    verification={"status": "NOT_RUN", "reason": "Unsupported test layout"},
                )
                return
            self._change(
                stage="verifying",
                detail="Running a clean baseline and each accepted patch in isolated Docker.",
            )
            verifier_args = [
                sys.executable, "-m", "codeguardian.verify",
                "--repository", str(checkout),
                "--report", str(review_file), "--output", str(proof_file),
                "--language", request.language,
                "--image", request.image or IMAGE_DEFAULTS[request.language],
                "--max-candidates", str(request.max_issues),
            ]
            if request.maven_cache_volume:
                verifier_args.extend(["--maven-cache-volume", request.maven_cache_volume])
            clean_env = _docker_environment()
            # Python launched from the installed package works without keeping
            # SONAR_TOKEN/OPENAI_API_KEY or arbitrary inherited env variables.
            status = _run_process(verifier_args, clean_env, timeout=4 * 1800 + 120, cwd=folder)
            if status not in (0, 2) or not proof_file.is_file():
                reason = "Verifier environment unavailable"
                try:
                    _resolve_image(request.image or IMAGE_DEFAULTS[request.language])
                except GuardianError as exc:
                    reason = str(exc)
                self._change(
                    state="finished", stage="done",
                    detail="Review saved; verification did not complete. " + reason,
                    verification={"status": "NOT_RUN", "reason": "Verifier environment unavailable"},
                )
                return
            proof = _read_json(proof_file)
            if (proof.get("product") != "CodeGuardian" or
                    proof.get("mode") != "isolated_verification" or
                    proof.get("commit") != review.get("commit")):
                raise GuardianError("Verifier report does not match the review revision")
            self._change(
                state="finished", stage="done", proof_ready=True,
                detail=("Available tests passed for all proposed changes." if
                        proof.get("status") == "VALIDATED" else
                        "One or more proposals did not pass the verification gates."),
                verification={
                    "status": proof.get("status"),
                    "baseline": proof.get("baseline"),
                    "proposals": proof.get("proposals", []),
                },
                candidates=self._candidates(review, proof),
            )
        except GuardianError as exc:
            self._change(state="error", stage="failed", detail=str(exc))
        except Exception:
            # Internal exception details are never returned to the browser.
            self._change(
                state="error", stage="failed",
                detail="CodeGuardian stopped unexpectedly. Check the local environment.",
            )

    @staticmethod
    def _candidates(review: dict, proof: dict | None) -> list[dict]:
        results = proof.get("proposals", []) if proof else []
        candidates = []
        for proposal in review.get("suggestions", [])[:3]:
            verified = next((
                item for item in results
                if item.get("sonar_key") == proposal.get("sonar_key")
                and item.get("patched_sha256") == proposal.get("patched_sha256")
            ), None)
            candidates.append({
                "id": proposal.get("id"), "file": proposal.get("file"),
                "rule": proposal.get("rule"), "message": proposal.get("message"),
                "rationale": proposal.get("rationale"), "diff": proposal.get("diff"),
                "status": verified.get("status") if verified else "NOT_VERIFIED",
                "test_counts": verified.get("test_counts") if verified else None,
            })
        for rejected in review.get("rejections", [])[:max(0, 3 - len(candidates))]:
            candidates.append({
                "file": rejected.get("file"), "rule": rejected.get("rule"),
                "message": rejected.get("message"),
                "rationale": rejected.get("reason"), "status": "NOT_VERIFIED",
                "diff": "", "test_counts": None,
            })
        return candidates

    def report(self, kind: str) -> dict:
        if kind not in {"review", "proof"}:
            raise GuardianError("Unknown report type")
        with self._lock:
            ready_key = "report_ready" if kind == "review" else "proof_ready"
            if self._run_dir is None or not self._status[ready_key]:
                raise GuardianError("Report is not available yet")
            location = self._run_dir / (kind + ".json")
        return _read_json(location)
