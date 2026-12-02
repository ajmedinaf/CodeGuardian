"""Single-command, loopback-only CodeGuardian application.

No external server, database, authentication provider or frontend build step.
The application is intended for the local developer on a trusted workstation,
not to be exposed on a LAN, a public interface, or behind a reverse proxy.
"""

from __future__ import annotations

import argparse
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib import resources
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
from urllib.parse import parse_qs, urlsplit
import webbrowser

from .run_session import DEFAULT_MODEL, MAX_INPUT_BYTES, RunSession
from .local_scan import find_opengrep
from .local_model import suggest_model
from .service import GuardianError


ASSETS = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/assets/styles.css": ("styles.css", "text/css; charset=utf-8"),
    "/assets/app.js": ("app.js", "text/javascript; charset=utf-8"),
}
SECURITY_HEADERS = {
    "Cache-Control": "no-store",
    "Content-Security-Policy": (
        "default-src 'none'; script-src 'self'; style-src 'self'; "
        "connect-src 'self'; img-src 'self' data:; "
        "base-uri 'none'; object-src 'none'; form-action 'self'; frame-ancestors 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Resource-Policy": "same-origin",
}


class LocalServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(
        self, address: tuple[str, int], session: RunSession | None = None,
        repository: Path | None = None,
    ):
        super().__init__(address, LocalHandler)
        self.session = session or RunSession()
        self.secret = secrets.token_urlsafe(36)
        self.defaults = _initial_settings(repository)

    @property
    def origin(self) -> str:
        return "http://127.0.0.1:" + str(self.server_address[1])


class LocalHandler(BaseHTTPRequestHandler):
    server: LocalServer
    protocol_version = "HTTP/1.0"

    def log_message(self, format: str, *args: object) -> None:
        # Never log URLs, source snippets or credentials to the terminal.
        pass

    def _respond(self, status: int, body: bytes, content_type: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        for name, value in SECURITY_HEADERS.items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def _json(self, status: int, payload: object) -> None:
        encoded = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self._respond(status, encoded, "application/json; charset=utf-8")

    def _host_ok(self) -> bool:
        return self.headers.get("Host") == self.server.origin.removeprefix("http://")

    def _authorized(self) -> bool:
        supplied = self.headers.get("X-CodeGuardian-Session") or ""
        return secrets.compare_digest(supplied, self.server.secret)

    def _parse_path(self) -> tuple[str, dict[str, list[str]]]:
        parsed = urlsplit(self.path)
        return parsed.path, parse_qs(parsed.query)

    def do_GET(self) -> None:  # noqa: N802
        if not self._host_ok():
            self._json(HTTPStatus.BAD_REQUEST, {"error": "Invalid local host"})
            return
        path, query = self._parse_path()
        if path in ASSETS and not query:
            filename, content_type = ASSETS[path]
            try:
                content = resources.files("codeguardian").joinpath("ui", filename).read_bytes()
            except (OSError, FileNotFoundError):
                self._json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "App assets are missing"})
                return
            if filename == "index.html":
                content = content.replace(b"__CG_SESSION_TOKEN__", self.server.secret.encode("ascii"))
            self._respond(HTTPStatus.OK, content, content_type)
            return
        if not self._authorized():
            self._json(HTTPStatus.FORBIDDEN, {"error": "Local session authorization required"})
            return
        if path == "/api/status" and not query:
            self._json(HTTPStatus.OK, self.server.session.snapshot())
            return
        if path == "/api/config" and not query:
            # Installed local tools may change while the browser is open.
            self._json(HTTPStatus.OK, {
                **self.server.defaults,
                "scanner_installed": find_opengrep() is not None,
                "model_choice": suggest_model(),
            })
            return
        if path == "/api/report" and set(query) == {"kind"} and len(query["kind"]) == 1:
            try:
                data = self.server.session.report(query["kind"][0])
            except GuardianError as exc:
                self._json(HTTPStatus.NOT_FOUND, {"error": str(exc)})
                return
            self._json(HTTPStatus.OK, data)
            return
        self._json(HTTPStatus.NOT_FOUND, {"error": "Unknown application resource"})

    def do_POST(self) -> None:  # noqa: N802
        if not self._host_ok():
            self._json(HTTPStatus.BAD_REQUEST, {"error": "Invalid local host"})
            return
        path, query = self._parse_path()
        if path != "/api/run" or query:
            self._json(HTTPStatus.NOT_FOUND, {"error": "Unknown application action"})
            return
        if self.headers.get("Origin") != self.server.origin or not self._authorized():
            self._json(HTTPStatus.FORBIDDEN, {"error": "Invalid local session or origin"})
            return
        if self.headers.get_content_type() != "application/json":
            self._json(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, {"error": "Send application/json"})
            return
        try:
            content_length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            content_length = 0
        if not 0 < content_length <= MAX_INPUT_BYTES:
            self._json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"error": "Request is empty or too large"})
            return
        try:
            payload = json.loads(self.rfile.read(content_length).decode("utf-8"))
        except (UnicodeError, ValueError):
            self._json(HTTPStatus.BAD_REQUEST, {"error": "Invalid JSON body"})
            return
        try:
            rid = self.server.session.start(payload)
        except GuardianError as exc:
            status = (HTTPStatus.CONFLICT if "already running" in str(exc) else
                      HTTPStatus.UNPROCESSABLE_ENTITY)
            self._json(status, {"error": str(exc)})
            return
        self._json(HTTPStatus.ACCEPTED, {"id": rid, "state": "running"})

    def do_OPTIONS(self) -> None:  # noqa: N802
        self._json(HTTPStatus.METHOD_NOT_ALLOWED, {"error": "Cross-origin requests are disabled"})


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="codeguardian-app",
        description="Start CodeGuardian's private, local review and verification workspace",
    )
    parser.add_argument("--port", type=int, default=0, help="Local port; 0 picks a free one")
    parser.add_argument("--repository", type=Path, help="Preselect a Git repository")
    parser.add_argument("--no-browser", action="store_true", help="Print the local URL without opening a browser")
    return parser


def _initial_settings(repository: Path | None) -> dict:
    """Prefill local tooling and Git root without executing project code."""
    defaults = {
        "repository": "", "project": "",
        "scanner": "opengrep", "scanner_installed": find_opengrep() is not None,
        "sonar_url": os.getenv("SONARQUBE_HOST_URL") or "http://127.0.0.1:9000",
        "model": os.getenv("CODEGUARDIAN_MODEL") or DEFAULT_MODEL,
        "model_choice": suggest_model(),
    }
    folder = repository if repository is not None else Path.cwd()
    try:
        resolved = folder.expanduser().resolve(strict=True)
        result = subprocess.run(
            ["git", "-C", str(resolved), "rev-parse", "--show-toplevel"],
            capture_output=True, text=True, timeout=5,
        )
        if result.returncode or not result.stdout.strip():
            return defaults
        root = Path(result.stdout.strip()).resolve(strict=True)
        defaults["repository"] = str(root)
        config = root / "sonar-project.properties"
        if config.is_file() and not config.is_symlink() and config.stat().st_size <= 32 * 1024:
            for line in config.read_text(encoding="utf-8").splitlines():
                match = re.fullmatch(r"\s*sonar\.projectKey\s*=\s*([\w.:-]{1,255})\s*", line)
                if match:
                    defaults["project"] = match.group(1)
                    break
    except (OSError, UnicodeError, subprocess.SubprocessError):
        pass
    return defaults


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if not 0 <= args.port <= 65535:
        print("Port must be in the range 0–65535", file=sys.stderr)
        return 2
    try:
        server = LocalServer(("127.0.0.1", args.port), repository=args.repository)
    except OSError:
        print("Could not start CodeGuardian: selected port is unavailable", file=sys.stderr)
        return 3
    print("CodeGuardian is ready at " + server.origin + "/", flush=True)
    print("This application is local to your computer. Press Ctrl+C to stop.", flush=True)
    if not args.no_browser:
        webbrowser.open(server.origin + "/")
    try:
        server.serve_forever(poll_interval=0.25)  # NOSONAR: loopback-only (127.0.0.1) local UI
    except KeyboardInterrupt:
        print("\nCodeGuardian stopped.", flush=True)
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
