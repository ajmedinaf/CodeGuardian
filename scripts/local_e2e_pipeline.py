"""Provision, run and collect the real local Jenkins/SonarQube/CodeGuardian job.

Requires a running Jenkins with Pipeline and Credentials Binding plugins.
Secrets are supplied interactively or from environment, never persisted in job
config, bundle, downloaded artifacts, process arguments or command history.

Usage (Windows PowerShell, from the repository root):
  python scripts/local_e2e_pipeline.py doctor
  python scripts/local_e2e_pipeline.py sync-agent --jenkins-container cg-real-jenkins
  python scripts/local_e2e_pipeline.py setup
  python scripts/local_e2e_pipeline.py run
  python scripts/local_e2e_pipeline.py collect
"""

from __future__ import annotations

import argparse
import base64
from http.cookiejar import CookieJar
from getpass import getpass
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlencode, urlsplit
from urllib.request import HTTPCookieProcessor, Request, build_opener
import zipfile
from xml.sax.saxutils import escape


ROOT = Path(__file__).resolve().parents[1]
JOB_DIR = ROOT / "docs" / "realworld-demo" / "local-e2e"
PIPELINE = JOB_DIR / "Jenkinsfile"
DEFAULT_JOB = "codeguardian-apache-local-e2e"
DEFAULT_URL = "http://localhost:8080"
EVIDENCE_DIR = JOB_DIR / "runs"


def make_bundle(output: Path) -> tuple[str, int]:
    """Stage only Python agent sources and CE/issue evidence helper."""
    core = ROOT / "codeguardian-core"
    files = [
        core / "agent.py",
        core / "requirements.txt",
        core / "tools" / "codeguardian_cli.py",
        JOB_DIR / "jenkins_tasks.py",
        JOB_DIR / "verify_patch.py",
        ROOT / "scripts" / "sonar_real_export.py",
        ROOT / "scripts" / "select_real_sonar_review.py",
        ROOT / "scripts" / "review_real_sonar_many.py",
    ]
    files.extend(sorted((core / "codeguardian").rglob("*.py")))
    with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as bundle:
        for source in files:
            if not source.is_file():
                raise RuntimeError("Missing bundle source: " + str(source))
            if source == JOB_DIR / "jenkins_tasks.py":
                destination = "local_e2e/jenkins_tasks.py"
            elif source == JOB_DIR / "verify_patch.py":
                destination = "local_e2e/verify_patch.py"
            elif source == ROOT / "scripts" / "sonar_real_export.py":
                destination = "local_e2e/sonar_real_export.py"
            elif source == ROOT / "scripts" / "select_real_sonar_review.py":
                destination = "local_e2e/select_real_sonar_review.py"
            elif source == ROOT / "scripts" / "review_real_sonar_many.py":
                destination = "local_e2e/review_real_sonar_many.py"
            else:
                destination = source.relative_to(ROOT).as_posix()
            bundle.write(source, destination)
    return hashlib.sha256(output.read_bytes()).hexdigest(), len(files)


def sync_agent(container: str) -> None:
    destination = "/var/jenkins_home/codeguardian-local-e2e"
    # The container already uses the persistent /var/jenkins_home volume.
    subprocess.run(
        ["docker", "exec", "-u", "jenkins", container, "mkdir", "-p", destination],
        check=True,
    )
    with tempfile.TemporaryDirectory(prefix="codeguardian-agent-") as tempdir:
        archive = Path(tempdir) / "agent.zip"
        digest, count = make_bundle(archive)
        subprocess.run(
            ["docker", "cp", str(archive), container + ":" + destination + "/agent.zip"],
            check=True,
        )
        print("Installed current local CodeGuardian agent into " + container)
        print("Agent files: " + str(count) + "; SHA-256: " + digest)


class JenkinsClient:
    def __init__(self, url: str, user: str, token: str):
        parts = urlsplit(url)
        if parts.scheme not in ("http", "https") or not parts.netloc:
            raise ValueError("Jenkins URL must be http(s)://host:port")
        if parts.scheme == "http" and parts.hostname not in ("localhost", "127.0.0.1", "::1"):
            raise ValueError("HTTP Jenkins credentials are only allowed for localhost")
        self.base_url = url.rstrip("/") + "/"
        self.authorization = "Basic " + base64.b64encode((user + ":" + token).encode()).decode()
        self.crumb_headers: dict[str, str] = {}
        # Jenkins binds CSRF crumbs to a JSESSIONID; reuse that cookie on POST.
        self.opener = build_opener(HTTPCookieProcessor(CookieJar()))

    def request(self, method: str, path: str, body: bytes | None = None,
                content_type: str | None = None) -> tuple[bytes, dict]:
        headers = {"Authorization": self.authorization}
        if method == "POST":
            headers.update(self.crumb_headers)
        if content_type:
            headers["Content-Type"] = content_type
        url = self.base_url + path.lstrip("/")
        req = Request(url, data=body, method=method, headers=headers)
        try:
            with self.opener.open(req, timeout=45) as response:
                return response.read(), dict(response.headers.items())
        except HTTPError as exc:
            if exc.code == 403 and method == "POST" and not self.crumb_headers:
                self.load_crumb()
                if self.crumb_headers:
                    return self.request(method, path, body, content_type)
            raise RuntimeError("Jenkins HTTP " + str(exc.code) + " for " + method + " " + path) from None
        except URLError as exc:
            raise RuntimeError("Jenkins unavailable: " + str(exc.reason)) from None

    def load_crumb(self) -> None:
        try:
            raw, _ = self.request("GET", "crumbIssuer/api/json")
        except RuntimeError as exc:
            if "HTTP 404" in str(exc):
                return
            raise
        info = json.loads(raw)
        field, crumb = info.get("crumbRequestField"), info.get("crumb")
        if field and crumb:
            self.crumb_headers[field] = crumb

    def json(self, path: str) -> dict:
        body, _ = self.request("GET", path)
        result = json.loads(body)
        if not isinstance(result, dict):
            raise RuntimeError("Unexpected Jenkins JSON payload")
        return result


def job_endpoint(name: str) -> str:
    if not name or "/" in name or "\\" in name or name.startswith("."):
        raise ValueError("Use a simple Jenkins job name (no folder or slash)")
    return "job/" + quote(name, safe="") + "/"


def client_for(args: argparse.Namespace) -> JenkinsClient:
    username = args.jenkins_user or os.getenv("JENKINS_USER") or "admin"
    token = os.getenv("JENKINS_API_TOKEN") or getpass("Jenkins API token / initial admin password: ")
    if not token:
        raise RuntimeError("Jenkins credential not provided")
    return JenkinsClient(args.jenkins_url, username, token)


def job_xml() -> bytes:
    script = PIPELINE.read_text(encoding="utf-8")
    if not script.strip().startswith("// Local Jenkins Pipeline"):
        raise RuntimeError("Unexpected local Jenkinsfile content")
    # Keep the parameter job property when updating config.xml. Without it,
    # freshly created Jenkins jobs return HTTP 400 to buildWithParameters,
    # and plain builds don't inject the shell variables on their first run.
    initial_parameters = {
        "OLLAMA_MODEL": "qwen2.5-coder:3b",
        "OLLAMA_BASE_URL": "http://host.docker.internal:11435",
        "SONAR_PROJECT_KEY": "codeguardian_commons_compress_local_e2e",
        "MAX_ISSUES": "0",
        "REVIEW_SECONDS": "2100",
    }
    parameter_xml = "".join(
        "<hudson.model.StringParameterDefinition>"
        "<name>" + escape(key) + "</name>"
        "<description/>"
        "<defaultValue>" + escape(value) + "</defaultValue>"
        "<trim>false</trim>"
        "</hudson.model.StringParameterDefinition>"
        for key, value in initial_parameters.items()
    )
    document = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<flow-definition plugin="workflow-job">\n'
        '  <description>CodeGuardian real local scan of pinned Apache Commons Compress; '
        'Jenkins + SonarQube + Ollama.</description>\n'
        '  <keepDependencies>false</keepDependencies>\n'
        '  <properties><hudson.model.ParametersDefinitionProperty>'
        '<parameterDefinitions>' + parameter_xml + '</parameterDefinitions>'
        '</hudson.model.ParametersDefinitionProperty></properties>\n'
        '  <definition class="org.jenkinsci.plugins.workflow.cps.CpsFlowDefinition" '
        'plugin="workflow-cps">\n'
        '    <script>' + escape(script) + '</script>\n'
        '    <sandbox>true</sandbox>\n'
        '  </definition>\n'
        '  <triggers/>\n'
        '  <disabled>false</disabled>\n'
        '</flow-definition>\n'
    )
    return document.encode("utf-8")


def setup(args: argparse.Namespace) -> None:
    if args.sync_agent:
        sync_agent(args.jenkins_container)
    client = client_for(args)
    endpoint = job_endpoint(args.job)
    try:
        client.request("GET", endpoint + "api/json")
        exists = True
    except RuntimeError as exc:
        if "HTTP 404" in str(exc):
            exists = False
        else:
            raise
    if exists:
        client.request("POST", endpoint + "config.xml", job_xml(), "application/xml")
        print("Updated existing local Jenkins pipeline: " + args.job)
    else:
        client.request(
            "POST",
            "createItem?" + urlencode({"name": args.job}),
            job_xml(),
            "application/xml",
        )
        print("Created local Jenkins pipeline: " + args.job)
    print("Job URL: " + client.base_url + endpoint)
    print("SonarQube token: Jenkins Secret Text credentials ID 'sonarqube-token' required.")


def run(args: argparse.Namespace) -> int | None:
    client = client_for(args)
    endpoint = job_endpoint(args.job)
    params = {
        "OLLAMA_MODEL": args.ollama_model,
        "OLLAMA_BASE_URL": args.ollama_base_url,
        "SONAR_PROJECT_KEY": args.sonar_project_key,
        "MAX_ISSUES": str(args.max_issues),
        "REVIEW_SECONDS": str(args.review_seconds),
    }
    _, headers = client.request(
        "POST",
        endpoint + "buildWithParameters",
        urlencode(params).encode("utf-8"),
        "application/x-www-form-urlencoded",
    )
    queue_location = headers.get("Location") or headers.get("location")
    print("Build submitted. Job: " + client.base_url + endpoint)
    if not args.wait:
        return
    if not queue_location:
        raise RuntimeError("Jenkins did not return Queue Location; query job/lastBuild manually")
    parsed_queue = urlsplit(queue_location)
    if parsed_queue.scheme:
        requested_host = urlsplit(client.base_url).hostname
        if parsed_queue.hostname != requested_host and {
            parsed_queue.hostname, requested_host
        } - {"localhost", "127.0.0.1", "::1"}:
            raise RuntimeError("Jenkins queue Location points to an unexpected host")
        queue_path = parsed_queue.path
    else:
        queue_path = queue_location
    base_path = urlsplit(client.base_url).path
    if not queue_path.startswith(base_path):
        raise RuntimeError("Unexpected Jenkins queue path")
    queue_path = queue_path[len(base_path):]
    deadline = time.monotonic() + args.timeout
    build_number = None
    while time.monotonic() < deadline:
        payload = client.json(queue_path.rstrip("/") + "/api/json")
        if payload.get("cancelled"):
            raise RuntimeError("Jenkins queue item cancelled")
        executable = payload.get("executable") or {}
        build_number = executable.get("number")
        if build_number is not None:
            break
        time.sleep(4)
    if build_number is None:
        raise RuntimeError("Jenkins queue timeout; check the job manually")
    build_url = client.base_url + endpoint + str(build_number) + "/"
    print("Jenkins build API: " + build_url + "api/json")
    while time.monotonic() < deadline:
        payload = client.json(endpoint + str(build_number) + "/api/json")
        if not payload.get("building", True):
            print("Jenkins build finished: " + str(payload.get("result")))
            collect_build(client, args.job, str(build_number))
            if payload.get("result") not in ("SUCCESS", "UNSTABLE"):
                raise RuntimeError("Jenkins pipeline failed; inspect " + build_url + "console")
            if payload.get("result") == "UNSTABLE":
                print("Jenkins UNSTABLE: one or more AI patches failed verification; see archived Maven logs.")
            return int(build_number)
        time.sleep(8)
    raise RuntimeError("Build did not finish before timeout; see " + build_url)


def run_all(args: argparse.Namespace) -> None:
    """Run bounded Jenkins builds until the authentic Sonar queue is exhausted.

    A new build resumes checkpoints; stop on unexpected FAILURE, no new model
    attempts, or the explicit maximum build count. This does not start a
    background service, run forever, or auto-push any repository.
    """
    if args.max_builds < 1 or args.stall_runs < 1:
        raise ValueError("--max-builds and --stall-runs must be positive")
    existing_token = os.getenv("JENKINS_API_TOKEN")
    if not existing_token:
        token = getpass("Jenkins API token / initial admin password: ")
        if not token:
            raise RuntimeError("Jenkins credential not provided")
        os.environ["JENKINS_API_TOKEN"] = token
    no_progress = 0
    try:
        for sequence in range(1, args.max_builds + 1):
            print("Progressive Jenkins cycle %d/%d" % (sequence, args.max_builds))
            build_number = run(args)
            if build_number is None:
                raise RuntimeError("Cannot resume progress after an asynchronous build")
            source = EVIDENCE_DIR / (args.job + "-" + str(build_number)) / "review-summary.json"
            if not source.is_file():
                raise RuntimeError("No authenticated review summary collected for build " + str(build_number))
            summary = json.loads(source.read_text(encoding="utf-8"))
            if not isinstance(summary, dict) or summary.get("project_key") != args.sonar_project_key:
                raise RuntimeError("Review summary does not match the Jenkins project key")
            # processed_this_run counts actual model invocations, not queue slots
            processed = summary.get("processed_this_run")
            remaining = summary.get("remaining_count")
            attempted = summary.get("attempted_count")
            if not all(type(value) is int and value >= 0 for value in (processed, remaining, attempted)):
                raise RuntimeError("Incomplete real model progress evidence")
            print("Real review: attempted=%d remaining=%d processed_this_run=%d" % (
                attempted, remaining, processed
            ))
            if remaining == 0:
                print("All eligible real Sonar issues have been attempted.")
                return
            no_progress = (no_progress + 1) if processed == 0 else 0
            if no_progress >= args.stall_runs:
                print("Review stopped after %d builds without new attempts; remaining=%d" % (
                    no_progress, remaining
                ))
                return
        print("Bounded review reached max-builds=%d with unresolved queue entries; "
              "rerun run-all to continue from durable checkpoints." % args.max_builds)
    finally:
        if not existing_token:
            os.environ.pop("JENKINS_API_TOKEN", None)


def collect_build(client: JenkinsClient, job: str, number: str) -> Path:
    endpoint = job_endpoint(job) + number + "/"
    metadata = client.json(endpoint + "api/json")
    destination = EVIDENCE_DIR / (job + "-" + number)
    destination.mkdir(parents=True, exist_ok=True)
    safe_meta = {
        key: metadata.get(key)
        for key in ("number", "result", "building", "timestamp", "duration", "url", "fullDisplayName")
    }
    safe_meta["api_url"] = client.base_url + endpoint + "api/json"
    safe_meta["artifacts"] = metadata.get("artifacts", [])
    (destination / "jenkins-build-api.json").write_text(
        json.dumps(safe_meta, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    for artifact in metadata.get("artifacts", []):
        relative = artifact.get("relativePath", "")
        if not relative.startswith("evidence/") or ".." in Path(relative).parts:
            continue
        data, _ = client.request("GET", endpoint + "artifact/" + quote(relative, safe="/"))
        output = destination / Path(relative).name
        output.write_bytes(data)
        print("Archived artifact: " + str(output.relative_to(ROOT)))
    print("Jenkins build metadata: " + str((destination / "jenkins-build-api.json").relative_to(ROOT)))
    return destination


def collect(args: argparse.Namespace) -> None:
    client = client_for(args)
    number = args.build_number
    if not number:
        last = client.json(job_endpoint(args.job) + "lastBuild/api/json")
        number = str(last["number"])
    collect_build(client, args.job, number)


def doctor(args: argparse.Namespace) -> None:
    import xml.etree.ElementTree as ET

    ET.fromstring(job_xml())
    with tempfile.TemporaryDirectory(prefix="codeguardian-e2e-doctor-") as temporary:
        archive = Path(temporary) / "agent.zip"
        digest, count = make_bundle(archive)
        with zipfile.ZipFile(archive) as bundle:
            names = bundle.namelist()
            assert "codeguardian-core/agent.py" in names
            assert "local_e2e/jenkins_tasks.py" in names
            assert "local_e2e/sonar_real_export.py" in names
            assert "local_e2e/review_real_sonar_many.py" in names
    print("Jenkins inline Pipeline XML: valid")
    print("Agent ZIP: " + str(count) + " sources, SHA-256 " + digest)
    if args.docker:
        subprocess.run(["docker", "version", "--format", "{{.Server.Version}}"], check=True)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--jenkins-url", default=DEFAULT_URL)
    parser.add_argument("--jenkins-user", default="")
    parser.add_argument("--job", default=DEFAULT_JOB)
    commands = parser.add_subparsers(dest="command", required=True)
    health = commands.add_parser("doctor")
    health.add_argument("--docker", action="store_true")
    sync = commands.add_parser("sync-agent")
    sync.add_argument("--jenkins-container", default="cg-real-jenkins")
    setup_cmd = commands.add_parser("setup")
    setup_cmd.add_argument("--sync-agent", action="store_true")
    setup_cmd.add_argument("--jenkins-container", default="cg-real-jenkins")
    def add_run_args(run_parser: argparse.ArgumentParser) -> None:
        run_parser.add_argument("--ollama-model", default="qwen2.5-coder:3b")
        run_parser.add_argument("--ollama-base-url", default="http://host.docker.internal:11435")
        run_parser.add_argument("--sonar-project-key", default="codeguardian_commons_compress_local_e2e")
        run_parser.add_argument("--max-issues", type=int, default=0,
                         help="Max genuine Sonar issues in review queue (0=all)")
        run_parser.add_argument("--review-seconds", type=int, default=2100,
                         help="Time budget for model review per Jenkins run; progress resumes")
        run_parser.add_argument("--timeout", type=int, default=8000,
                                help="Seconds allowed for a complete build, including Maven")
    run_cmd = commands.add_parser("run")
    add_run_args(run_cmd)
    run_cmd.add_argument("--no-wait", action="store_false", dest="wait")
    repeat = commands.add_parser("run-all", help="Repeat real Jenkins builds and resume until all eligible Sonar issues are attempted")
    add_run_args(repeat)
    repeat.add_argument("--max-builds", type=int, default=8)
    repeat.add_argument("--stall-runs", type=int, default=2)
    repeat.set_defaults(wait=True)
    get = commands.add_parser("collect")
    get.add_argument("--build-number", default="")
    args = parser.parse_args()
    try:
        if args.command == "doctor":
            doctor(args)
        elif args.command == "sync-agent":
            sync_agent(args.jenkins_container)
        elif args.command == "setup":
            setup(args)
        elif args.command in ("run", "run-all"):
            if args.max_issues < 0:
                parser.error("--max-issues must be >= 0 (0=all)")
            if not 60 <= args.review_seconds <= 6500:
                parser.error("--review-seconds must be 60..6500")
            if args.command == "run-all":
                run_all(args)
            else:
                run(args)
        else:
            collect(args)
    except (RuntimeError, ValueError, subprocess.CalledProcessError, OSError) as exc:
        print("Local Jenkins E2E: " + str(exc), file=sys.stderr)
        raise SystemExit(1) from None


if __name__ == "__main__":
    main()
