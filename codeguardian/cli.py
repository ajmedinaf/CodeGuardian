"""Command line entry point."""

from __future__ import annotations

import argparse
import difflib
import json
import os
import shutil
import signal
import sys
import tempfile
import threading
import webbrowser
from importlib import resources
from pathlib import Path
from typing import Any

from . import __version__, audit, baseline, models, report_html, reports, runtime, update
from .ai import Assistant, activate, connect
from .clone import clone_repo, pick_folder, try_parse_repo_url
from .errors import GuardianError
from .project import Project
from .sandbox import DEFAULT_COMMAND, DEFAULT_IMAGE, Sandbox
from .server import Server

COMMANDS = ("review", "demo", "scan", "models", "audit", "update")
EPILOG = """examples:
  codeguardian demo                     try it on a sample project, offline
  codeguardian .                        review the current folder in your browser
  codeguardian models                   local AI tiers for this machine
  codeguardian models activate          download the recommended local model, once
  codeguardian . --model-tier pro       force a local model tier (lite|standard|pro)
  codeguardian . --ai-endpoint http://ai-server:11434   company server (Enterprise)
  codeguardian . --findings out.sarif   review findings from another analyser
  codeguardian scan . --fail            list findings; exit 1 if any (for CI)
  codeguardian audit verify .           check the decision log hash chain
  codeguardian https://github.com/owner/repo   clone (shallow) and review it
  codeguardian scan . --baseline --fail  CI: fail only on new findings
  codeguardian scan . --sarif out.sarif --report report.html
  codeguardian scan . --no-cache --jobs 1   full sequential scan, no cache reuse
  codeguardian update                   download a verified update
"""


def _port(text: str) -> int:
    try:
        port = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not a port number: {text}") from None
    if not 0 <= port <= 65535:
        raise argparse.ArgumentTypeError("port must be between 0 and 65535")
    return port


def _jobs(text: str) -> int:
    try:
        jobs = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not a worker count: {text}") from None
    if not 1 <= jobs <= 64:
        raise argparse.ArgumentTypeError("jobs must be between 1 and 64 (1 = sequential)")
    return jobs


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="codeguardian", epilog=EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter,
        description="Find problems, review proposed fixes, apply only the ones you accept.")
    parser.add_argument("--version", action="version", version=__version__)
    commands = parser.add_subparsers(
        dest="command", metavar="{review,demo,scan,models,audit,update}")
    web = argparse.ArgumentParser(add_help=False)
    web.add_argument("--port", type=_port, default=0, help="default: a free port")
    web.add_argument("--no-browser", action="store_true", help="only print the address")

    perf = argparse.ArgumentParser(add_help=False)
    perf.add_argument("--no-cache", action="store_true",
                      help="do not reuse cached findings for unchanged files "
                           "(also CODEGUARDIAN_NO_CACHE=1)")
    perf.add_argument("--jobs", type=_jobs, default=None, metavar="N",
                      help="parallel scan workers (default: CPU count, max 8; "
                           "1 = sequential; also CODEGUARDIAN_JOBS)")

    review = commands.add_parser("review", parents=[web, perf],
                                 help="review a folder (default)")
    review.add_argument("path", nargs="?", default=".",
                        help="folder, or a repository URL to clone and review")
    review.add_argument("--keep-clone", action="store_true",
                        help="keep the temporary clone of a repository URL")
    review.add_argument("--ai", default="auto",
                        choices=("auto", "local", "enterprise", "ollama",
                                 "anthropic", "openai", "none"),
                        help="auto uses a local model only; cloud AI must be named")
    review.add_argument("--model", default="", help="model name for the chosen AI")
    review.add_argument("--model-tier", default="",
                        choices=("", "lite", "standard", "pro", "enterprise"),
                        help="local model tier (default: recommended for this machine)")
    review.add_argument("--ai-endpoint", default="",
                        help="company AI server for the Enterprise tier, "
                             "e.g. http://ai-server:11434")
    review.add_argument("--findings", type=Path, help="SARIF or SonarQube issues JSON")
    review.add_argument("--test-image", default=DEFAULT_IMAGE, help="local Docker image")
    review.add_argument("--test-cmd", default=DEFAULT_COMMAND, help="run inside the sandbox")

    commands.add_parser("demo", parents=[web], help="offline demo, no keys needed")

    scan = commands.add_parser("scan", parents=[perf],
                               help="print findings without opening anything")
    scan.add_argument("path", nargs="?", type=Path, default=Path("."))
    scan.add_argument("--findings", type=Path)
    scan.add_argument("--json", action="store_true")
    scan.add_argument("--fail", action="store_true", help="exit 1 when there are findings")
    scan.add_argument("--baseline", nargs="?", const="", type=Path, metavar="PATH",
                      help="only report findings not in the baseline "
                           "(default: .codeguardian-baseline.json in the project)")
    scan.add_argument("--write-baseline", nargs="?", const="", type=Path, metavar="PATH",
                      help="record current findings as the baseline and exit")
    scan.add_argument("--sarif", nargs="?", const=Path("codeguardian.sarif"), type=Path,
                      metavar="PATH", help="also write a SARIF report for GitHub Security")
    scan.add_argument("--report", nargs="?", const=Path("codeguardian-report.html"),
                      type=Path, metavar="PATH", help="also write an HTML report")

    audit_cmd = commands.add_parser("audit", help="decision log (hash-chained)")
    audit_cmd.add_argument("action", choices=("verify",))
    audit_cmd.add_argument("path", nargs="?", type=Path, default=Path("."))
    tiers = commands.add_parser("models", help="local AI tiers for this machine")
    tiers.add_argument("action", nargs="?", default="list", choices=("list", "activate"))
    tiers.add_argument("--model-tier", default="",
                       choices=("", "lite", "standard", "pro"),
                       help="tier to activate (default: recommended)")
    upd = commands.add_parser("update", help="download a verified update")
    upd.add_argument("--check", action="store_true", help="only check, do not install")
    upd.add_argument("--yes", action="store_true", help="install without asking")
    upd.add_argument("--prerelease", action="store_true", help="include prereleases")
    upd.add_argument("--require-signature", action="store_true",
                     help="refuse the update without a verified signature")
    return parser


def create_demo(folder: Path) -> Path:
    """Copy the sample shop into folder. Samples are stored inert as *.sample."""
    target = folder / "sample-shop"
    source = resources.files("codeguardian").joinpath("demo", "shop")
    with resources.as_file(source) as shop:
        shutil.copytree(shop, target)
    for sample in target.rglob("*.sample"):
        sample.rename(sample.with_suffix(""))
    return target


def demo_assistant() -> Assistant:
    with resources.as_file(resources.files("codeguardian").joinpath("demo", "answers.json")) as f:
        return Assistant("demo", samples=f)


def _serve(project: Project, args: argparse.Namespace) -> None:
    try:
        server = Server(project, args.port)
    except OSError as exc:
        raise GuardianError(
            f"Could not listen on port {args.port} ({exc.strerror or exc}). "
            "Try another --port, or omit it for a free one.") from exc
    url = server.url
    state = project.state()
    print(f"CodeGuardian is ready: {url}")
    print(f"{len(state['findings'])} finding(s) in {state['files']} file(s). "
          "Nothing changes until you accept a fix in the browser.")
    if state["skipped"]:
        print(f"Skipped {len(state['skipped'])} unreadable file(s); "
              "they are listed in the browser.")
    print(f"AI: {project.assistant.label}")
    if project.assistant.external:
        print("Code around each finding you open will be sent to that service.")
    print("Press Ctrl+C to stop.", flush=True)
    if not args.no_browser:
        webbrowser.open(url)
    # SIGTERM (service managers, `kill`, container stop) must shut down as
    # cleanly as Ctrl+C: otherwise atexit never runs and the llama-server
    # child is orphaned holding its model in memory.
    previous_term = None
    if threading.current_thread() is threading.main_thread():
        def _terminate(_signum: int, _frame: Any) -> None:
            # shutdown() must run outside serve_forever's own thread.
            threading.Thread(target=server.shutdown, daemon=True).start()
        try:
            previous_term = signal.signal(signal.SIGTERM, _terminate)
        except (ValueError, OSError):  # not available everywhere
            previous_term = None
    try:
        # Plain HTTP is intended: the server only listens on 127.0.0.1.
        server.serve_forever(poll_interval=0.25)  # NOSONAR
    except KeyboardInterrupt:
        print("\nStopped.")
    finally:
        if previous_term is not None:
            signal.signal(signal.SIGTERM, previous_term)
        server.server_close()
        project.assistant.close()


def _scan(args: argparse.Namespace) -> int:
    if args.baseline is not None and args.write_baseline is not None:
        raise GuardianError("--baseline and --write-baseline cannot be used together")
    project = Project(args.path, Assistant("none"), args.findings,
                      use_cache=not args.no_cache, jobs=args.jobs)
    state = project.state()
    findings = state["findings"]
    if args.sarif is not None:
        reports.write_sarif(findings, args.sarif, root=args.path)
        print(f"SARIF report: {args.sarif}", file=sys.stderr)
    if args.report is not None:
        report_html.write_state_html_report(
            args.report, state,
            audit_entries=report_html.load_audit_entries(args.path),
            audit_verification=audit.verify(args.path))
        print(f"HTML report: {args.report}", file=sys.stderr)
    if args.write_baseline is not None:
        target = baseline.default_baseline_path(args.path) \
            if str(args.write_baseline) == "." else args.write_baseline
        written = baseline.write_baseline(findings, target)
        print(f"Baseline written: {target} ({len(written)} finding(s) recorded)")
        return 0
    summary = None
    if args.baseline is not None:
        source = baseline.default_baseline_path(args.path) \
            if str(args.baseline) == "." else args.baseline
        comparison = baseline.load_baseline(source).compare(findings)
        findings, summary = comparison.new, comparison.summary
    if args.json:
        payload = {"summary": summary, "findings": findings} if summary else findings
        print(json.dumps(payload, indent=2))
    else:
        for f in findings:
            where = f"{f['path']}:{f['line']}"
            print(f"{f['severity'].upper():6}  {where}  {f['title']}  [{f['rule']}]")
        if summary:
            print(f"{summary['new']} new, {summary['known']} known, "
                  f"{summary['resolved']} resolved finding(s)")
        else:
            print(f"{len(findings)} finding(s) in {state['files']} file(s)")
        for skipped in state["skipped"]:
            print(f"skipped: {skipped['reason']}", file=sys.stderr)
        if findings:
            print("Run `codeguardian " + str(args.path) + "` to review and apply fixes.")
    return 1 if args.fail and findings else 0


def _update(args: argparse.Namespace) -> int:
    check = update.check_for_update(
        channel="prerelease" if args.prerelease else "stable")
    print(check.message)
    if not check.update_available or args.check or check.release is None:
        return 0 if check.status != "unavailable" else 1
    if not args.yes:
        try:
            answer = input("Install? [y/N] ")
        except EOFError:
            print("No answer (stdin closed); nothing installed. "
                  "Use `codeguardian update --yes` to install unattended.")
            return 0
        if answer.strip().lower() != "y":
            return 0
    download = update.download_update(
        check.release, require_signature=True if args.require_signature else None)
    if download.signature_status != "verified":
        print(f"Warning: signature {download.signature_status}; checksum verified.",
              file=sys.stderr)
    result = update.apply_update(download)
    print(result.message)
    return 0 if result.applied else 1


def _models(args: argparse.Namespace) -> int:
    hardware = models.detect_hardware()
    recommended = models.recommend(hardware)
    if args.action == "activate":
        tier = models.TIERS[args.model_tier] if args.model_tier else recommended
        print(f"Activating local AI ({tier.label}): {tier.model}")
        print("One-time download of the model and its runtime; nothing to "
              "install by hand. Code never leaves this machine.")
        last = [-1]

        def progress(done: int, total: int) -> None:
            percent = done * 100 // total if total else 100
            if percent != last[0]:
                last[0] = percent
                print(f"\rDownloading… {percent}% "
                      f"({done / models.GB:.1f} / {total / models.GB:.1f} GB)",
                      end="", flush=True)

        assistant = activate(tier, progress)
        print(f"\nReady: {assistant.label}")
        return 0
    print(f"This machine: {hardware.summary}")
    print(f"Recommended tier: {recommended.label}")
    try:
        asset = runtime.select_asset()
        state = "installed" if runtime.installed(asset) else \
            f"{asset.size_label} one-time download"
        print(f"Runtime: llama.cpp {runtime.BUILD} ({state}); no Ollama needed\n")
    except GuardianError as exc:
        print(f"Runtime: {exc}\n")
    for tier in models.TIERS.values():
        mark = " <- recommended" if tier is recommended else ""
        state = "downloaded" if models.downloaded(tier) else tier.size_label
        print(f"{tier.label:11} {tier.model:45} {state}{mark}")
    print("\nActivate with: codeguardian models activate")
    print("Enterprise:    codeguardian . --ai-endpoint http://ai-server:11434")
    return 0


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] not in (*COMMANDS, "-h", "--help", "--version") \
            and not Path(argv[0]).exists() and "://" not in argv[0] \
            and not argv[0].startswith("github.com/"):
        close = difflib.get_close_matches(argv[0], COMMANDS, n=1, cutoff=0.6)
        if close:
            print(f"codeguardian: unknown command '{argv[0]}'. "
                  f"Did you mean '{close[0]}'?", file=sys.stderr)
            return 2
    if not argv or argv[0] not in (*COMMANDS, "-h", "--help", "--version"):
        argv.insert(0, "review")
    explicit_path = len(argv) > 1 and not argv[1].startswith("-")
    args = build_parser().parse_args(argv)
    args.explicit_path = explicit_path
    try:
        update.cleanup_previous()
        if args.command == "scan":
            return _scan(args)
        if args.command == "update":
            return _update(args)
        if args.command == "models":
            return _models(args)
        if args.command == "audit":
            ok, count, problem = audit.verify(args.path)
            if ok:
                print(f"Audit chain intact: {count} decision(s) recorded.")
                return 0
            print(f"Audit chain broken: {problem}", file=sys.stderr)
            return 1
        sandbox = Sandbox(getattr(args, "test_image", DEFAULT_IMAGE),
                          getattr(args, "test_cmd", DEFAULT_COMMAND))
        if args.command == "demo":
            with tempfile.TemporaryDirectory(prefix="codeguardian-demo-") as folder:
                root = create_demo(Path(folder))
                print("Demo project (a throwaway copy): " + str(root))
                _serve(Project(root, demo_assistant(), use_cache=False,
                               sandbox=sandbox if sandbox.available() else None), args)
            return 0
        notice = update.startup_update_notice()
        if notice:
            print(notice, file=sys.stderr)
        spec = try_parse_repo_url(args.path) if args.path != "." else None
        if spec is not None:
            print(f"Cloning {spec.display} (shallow, temporary copy)…")
            with clone_repo(spec, keep=args.keep_clone) as cloned:
                has_tests = (cloned.path / "tests").is_dir() \
                    or args.test_cmd != DEFAULT_COMMAND
                # A throwaway clone: caching it would only orphan entries.
                _serve(Project(cloned.path,
                               connect(args.ai, args.model, args.model_tier,
                                       args.ai_endpoint),
                               args.findings,
                               sandbox if has_tests and sandbox.available() else None,
                               use_cache=False, jobs=args.jobs),
                       args)
            return 0
        root = Path(args.path)
        if not args.explicit_path and sys.stdin.isatty():
            chosen = pick_folder()
            if chosen is None:
                print("Cancelled.")
                return 0
            root = chosen
        has_tests = (root / "tests").is_dir() or args.test_cmd != DEFAULT_COMMAND
        _serve(Project(root,
                       connect(args.ai, args.model, args.model_tier, args.ai_endpoint),
                       args.findings,
                       sandbox if has_tests and sandbox.available() else None,
                       use_cache=not args.no_cache, jobs=args.jobs), args)
        return 0
    except BrokenPipeError:
        # `codeguardian scan . | head`: the reader left; exit quietly
        # instead of dumping a traceback on shutdown flush.
        try:
            devnull = os.open(os.devnull, os.O_WRONLY)
            os.dup2(devnull, sys.stdout.fileno())
        except OSError:
            pass
        return 0
    except KeyboardInterrupt:
        print("\nInterrupted.", file=sys.stderr)
        return 130
    except (GuardianError, OSError, OverflowError) as exc:
        print("codeguardian: " + str(exc), file=sys.stderr)
        return 2
