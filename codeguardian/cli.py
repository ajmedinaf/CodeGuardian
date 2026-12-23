"""Command line entry point."""

from __future__ import annotations

import argparse
import json
import shutil
import sys
import tempfile
import webbrowser
from importlib import resources
from pathlib import Path

from . import __version__
from .ai import Assistant, connect
from .errors import GuardianError
from .project import Project
from .sandbox import DEFAULT_COMMAND, DEFAULT_IMAGE, Sandbox
from .server import Server

COMMANDS = ("review", "demo", "scan")
EPILOG = """examples:
  codeguardian demo                     try it on a sample project, offline
  codeguardian .                        review the current folder in your browser
  codeguardian . --ai anthropic         use Claude for proposals (ANTHROPIC_API_KEY)
  codeguardian . --findings out.sarif   review findings from another analyser
  codeguardian scan . --fail            list findings; exit 1 if any (for CI)
"""


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="codeguardian", epilog=EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter,
        description="Find problems, review proposed fixes, apply only the ones you accept.")
    parser.add_argument("--version", action="version", version=__version__)
    commands = parser.add_subparsers(dest="command", metavar="{review,demo,scan}")
    web = argparse.ArgumentParser(add_help=False)
    web.add_argument("--port", type=int, default=0, help="default: a free port")
    web.add_argument("--no-browser", action="store_true", help="only print the address")

    review = commands.add_parser("review", parents=[web], help="review a folder (default)")
    review.add_argument("path", nargs="?", type=Path, default=Path("."))
    review.add_argument("--ai", default="auto",
                        choices=("auto", "ollama", "anthropic", "openai", "none"),
                        help="auto uses a local Ollama only; cloud AI must be named")
    review.add_argument("--model", default="", help="model name for the chosen AI")
    review.add_argument("--findings", type=Path, help="SARIF or SonarQube issues JSON")
    review.add_argument("--test-image", default=DEFAULT_IMAGE, help="local Docker image")
    review.add_argument("--test-cmd", default=DEFAULT_COMMAND, help="run inside the sandbox")

    commands.add_parser("demo", parents=[web], help="offline demo, no keys needed")

    scan = commands.add_parser("scan", help="print findings without opening anything")
    scan.add_argument("path", nargs="?", type=Path, default=Path("."))
    scan.add_argument("--findings", type=Path)
    scan.add_argument("--json", action="store_true")
    scan.add_argument("--fail", action="store_true", help="exit 1 when there are findings")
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
    server = Server(project, args.port)
    url = server.origin + "/"
    print(f"CodeGuardian is ready: {url}\nAI: {project.assistant.label}")
    if project.assistant.external:
        print("Code around each finding you open will be sent to that service.")
    print("Press Ctrl+C to stop.", flush=True)
    if not args.no_browser:
        webbrowser.open(url)
    try:
        # Plain HTTP is intended: the server only listens on 127.0.0.1.
        server.serve_forever(poll_interval=0.25)  # NOSONAR
    except KeyboardInterrupt:
        print("\nStopped.")
    finally:
        server.server_close()


def _scan(args: argparse.Namespace) -> int:
    state = Project(args.path, Assistant("none"), args.findings).state()
    findings = state["findings"]
    if args.json:
        print(json.dumps(findings, indent=2))
    else:
        for f in findings:
            where = f"{f['path']}:{f['line']}"
            print(f"{f['severity'].upper():6}  {where}  {f['title']}  [{f['rule']}]")
        print(f"{len(findings)} finding(s) in {state['files']} file(s)")
    return 1 if args.fail and findings else 0


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0] not in (*COMMANDS, "-h", "--help", "--version"):
        argv.insert(0, "review")
    args = build_parser().parse_args(argv)
    try:
        if args.command == "scan":
            return _scan(args)
        sandbox = Sandbox(getattr(args, "test_image", DEFAULT_IMAGE),
                          getattr(args, "test_cmd", DEFAULT_COMMAND))
        if args.command == "demo":
            with tempfile.TemporaryDirectory(prefix="codeguardian-demo-") as folder:
                root = create_demo(Path(folder))
                print("Demo project (a throwaway copy): " + str(root))
                _serve(Project(root, demo_assistant(),
                               sandbox=sandbox if sandbox.available() else None), args)
            return 0
        has_tests = (args.path / "tests").is_dir() or args.test_cmd != DEFAULT_COMMAND
        _serve(Project(args.path, connect(args.ai, args.model), args.findings,
                       sandbox if has_tests and sandbox.available() else None), args)
        return 0
    except (GuardianError, OSError, OverflowError) as exc:
        print("codeguardian: " + str(exc), file=sys.stderr)
        return 2
