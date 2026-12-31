"""Loopback-only web app. Every write requires the per-launch token and origin.

The token is never served by this server: it only exists in the launch URL
printed in the user's terminal (and passed to the browser), so another local
user or process that can reach the loopback port cannot fetch the page and
learn it. The page moves it into sessionStorage and strips it from the URL.
"""

from __future__ import annotations

import json
import secrets
import threading
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib import resources
from typing import Any

from . import audit
from .errors import GuardianError
from .project import Project
from .report_html import load_audit_entries, render_state_html_report

ASSETS = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/style.css": ("style.css", "text/css; charset=utf-8"),
}
HEADERS = {
    "Cache-Control": "no-store",
    "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; "
                               "connect-src 'self'; img-src data:; base-uri 'none'; "
                               "frame-ancestors 'none'; form-action 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Resource-Policy": "same-origin",
}


MAX_CONNECTIONS = 32  # handler threads; beyond this, refuse instead of piling up


class Server(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 64

    def __init__(self, project: Project, port: int = 0):
        self._slots = threading.BoundedSemaphore(MAX_CONNECTIONS)
        super().__init__(("127.0.0.1", port), Handler)
        self.project = project
        self.token = secrets.token_urlsafe(32)

    def process_request(self, request: Any, client_address: Any) -> None:
        # ThreadingHTTPServer spawns a thread per connection without limit;
        # a local process opening thousands of slow connections would exhaust
        # threads/memory. Refuse excess connections immediately.
        if not self._slots.acquire(blocking=False):
            request.close()
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._slots.release()
            raise

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()

    @property
    def origin(self) -> str:
        # Plain HTTP on the loopback interface; nothing leaves the machine.
        return f"http://127.0.0.1:{self.server_address[1]}"  # NOSONAR

    @property
    def url(self) -> str:
        """Launch URL carrying the token; only for the user's terminal/browser."""
        return f"{self.origin}/?token={self.token}"


class Handler(BaseHTTPRequestHandler):
    server: Server
    # Do not advertise the Python version in error pages or Server headers.
    server_version = "CodeGuardian"
    sys_version = ""
    # Bound how long a connection may drip-feed a request (slow-loris);
    # ThreadingHTTPServer would otherwise keep the thread forever.
    timeout = 30

    def log_message(self, format: str, *args: Any) -> None:
        pass  # request lines can reveal file names; stay quiet

    def _send(self, status: int, body: bytes, content_type: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        for name, value in HEADERS.items():
            self.send_header(name, value)
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass  # the browser went away; nothing actionable

    def _json(self, status: int, payload: object) -> None:
        self._send(status, json.dumps(payload).encode(), "application/json")

    def _local(self) -> bool:
        # Blocks DNS rebinding: only the exact loopback host name is served.
        return self.headers.get("Host") == self.server.origin.removeprefix("http://")

    def _authorized(self) -> bool:
        supplied = self.headers.get("X-Session") or ""
        return secrets.compare_digest(supplied.encode(), self.server.token.encode())

    def _method_not_allowed(self) -> None:
        self._json(405, {"error": "Method not allowed"})

    do_PUT = do_DELETE = do_PATCH = do_OPTIONS = _method_not_allowed  # noqa: N815
    do_HEAD = do_TRACE = do_CONNECT = _method_not_allowed  # noqa: N815

    def do_GET(self) -> None:  # noqa: N802
        if not self._local():
            return self._json(400, {"error": "Invalid host"})
        path = self.path.split("?", 1)[0]
        if path in ASSETS:
            name, content_type = ASSETS[path]
            body = resources.files("codeguardian").joinpath("ui", name).read_bytes()
            return self._send(200, body, content_type)
        if not self._authorized():
            return self._json(403, {"error": "Open the address printed in the terminal"})
        try:
            if path == "/api/state":
                return self._json(200, self.server.project.state())
            if path == "/api/report.html":
                project = self.server.project
                body = render_state_html_report(
                    project.state(),
                    audit_entries=load_audit_entries(project.root),
                    audit_verification=audit.verify(project.root)).encode()
                return self._send(200, body, "text/html; charset=utf-8")
        except Exception:  # never drop the connection without an answer
            return self._json(500, {"error": "CodeGuardian hit an internal error"})
        self._json(404, {"error": "Not found"})

    def do_POST(self) -> None:  # noqa: N802
        if (not self._local() or self.headers.get("Origin") != self.server.origin
                or not self._authorized()):
            return self._json(403, {"error": "Open the address printed in the terminal"})
        if self.headers.get("Transfer-Encoding"):
            return self._json(400, {"error": "Invalid request"})
        try:
            length = int(self.headers.get("Content-Length", "0"))
            kind = self.headers.get_content_type()
            if not 0 <= length <= 256 * 1024 or kind != "application/json":
                raise ValueError
            body = json.loads(self.rfile.read(length) or b"{}")
            if not isinstance(body, dict) or not isinstance(body.get("ids", []), list):
                raise ValueError
            fid, shown = str(body.get("id", "")), str(body.get("digest", ""))
            many = [str(item) for item in body.get("ids", [])][:5000]
            engine = "ai" if body.get("engine") == "ai" else "auto"
        except (ValueError, AttributeError, TypeError):
            return self._json(400, {"error": "Invalid request"})
        project = self.server.project
        actions: dict[str, Callable[[], Any]] = {
            "/api/propose": lambda: project.propose(fid, engine),
            "/api/test": lambda: project.run_tests(fid, shown),
            "/api/accept": lambda: project.accept(fid, shown),
            "/api/reject": lambda: project.reject(*(many or [fid])),
            "/api/undo": lambda: project.undo(fid),
            "/api/scan": project.scan,
            "/api/ai/activate": lambda: project.activate_ai(str(body.get("tier", ""))),
        }
        if self.path not in actions:
            return self._json(404, {"error": "Not found"})
        try:
            result = actions[self.path]()
        except GuardianError as exc:
            return self._json(409, {"error": str(exc)})
        except OSError:
            return self._json(500, {"error": "Could not read or write the project files"})
        except Exception:  # a bug must answer 500, not hang up on the browser
            return self._json(500, {"error": "CodeGuardian hit an internal error"})
        self._json(200, result if result is not None else project.state())
