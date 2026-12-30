"""Embedded llama.cpp runtime: asset choice, install, process lifecycle."""

import hashlib
import io
import json
import tarfile
import zipfile
from http.server import BaseHTTPRequestHandler
from pathlib import Path

import pytest

from codeguardian import models, runtime
from codeguardian.errors import GuardianError


@pytest.mark.parametrize("system,machine,gpu,expected", [
    ("Linux", "x86_64", False, "ubuntu-x64"),
    ("Linux", "x86_64", True, "ubuntu-vulkan-x64"),
    ("Linux", "aarch64", False, "ubuntu-arm64"),
    ("Linux", "arm64", False, "ubuntu-arm64"),
    ("Darwin", "arm64", False, "macos-arm64"),
    ("Windows", "AMD64", False, "win-cpu-x64"),
    ("Windows", "AMD64", True, "win-vulkan-x64"),
    ("Windows", "ARM64", False, "win-cpu-arm64"),
    ("Windows", "arm64", False, "win-cpu-arm64"),
])
def test_select_asset(system, machine, gpu, expected):
    asset = runtime.select_asset(system, machine, gpu=gpu)
    assert expected in asset.filename
    assert asset.size > 10_000_000 and len(asset.sha256) == 64
    assert asset.url.startswith("https://github.com/ggml-org/llama.cpp/releases/")


@pytest.mark.parametrize("system,machine", [("Darwin", "x86_64"), ("FreeBSD", "x86_64")])
def test_select_asset_unsupported_is_clear(system, machine):
    with pytest.raises(GuardianError, match="No prebuilt local AI runtime"):
        runtime.select_asset(system, machine)


def _tarball(files: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as bundle:
        for name, data in files.items():
            info = tarfile.TarInfo(f"llama-{runtime.BUILD}/{name}")
            info.size = len(data)
            bundle.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def _fake_asset(monkeypatch, tmp_path, payload: bytes, filename: str) -> runtime.Asset:
    asset = runtime.Asset(filename, len(payload), hashlib.sha256(payload).hexdigest())
    monkeypatch.setenv("CODEGUARDIAN_MODELS_DIR", str(tmp_path / "models"))
    monkeypatch.setattr(runtime, "select_asset", lambda gpu=False: asset)

    class Response(io.BytesIO):
        status = 200

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    monkeypatch.setattr(models.urllib.request, "urlopen",
                        lambda req, timeout=0: Response(payload))
    return asset


def test_ensure_runtime_downloads_extracts_and_caches(monkeypatch, tmp_path):
    payload = _tarball({"llama-server": b"#!/bin/sh\n", "libggml.so": b"lib"})
    asset = _fake_asset(monkeypatch, tmp_path, payload, "llama-fake.tar.gz")
    exe = runtime.ensure_runtime()
    assert exe.name.startswith("llama-server") and exe.is_file()
    assert (exe.parent / "libggml.so").is_file()
    assert runtime.installed(asset) == exe
    assert runtime.download_size() == 0
    # Second call: cached, no download (urlopen would still work, marker wins).
    assert runtime.ensure_runtime() == exe


def test_ensure_runtime_zip(monkeypatch, tmp_path):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as bundle:
        bundle.writestr(runtime._exe_name(), b"MZ")
        bundle.writestr("ggml.dll", b"dll")
    _fake_asset(monkeypatch, tmp_path, buffer.getvalue(), "llama-fake.zip")
    exe = runtime.ensure_runtime()
    assert exe.is_file() and (exe.parent / "ggml.dll").is_file()


def test_ensure_runtime_rejects_bad_integrity(monkeypatch, tmp_path):
    payload = _tarball({"llama-server": b"x"})
    asset = _fake_asset(monkeypatch, tmp_path, payload, "llama-fake.tar.gz")
    monkeypatch.setattr(runtime, "select_asset",
                        lambda gpu=False: runtime.Asset(
                            asset.filename, asset.size, "0" * 64))
    with pytest.raises(GuardianError, match="integrity"):
        runtime.ensure_runtime()


def test_extract_rejects_path_traversal(tmp_path):
    archive = tmp_path / "evil.tar.gz"
    archive.write_bytes(_tarball({"../evil": b"x", "llama-server": b"y"}))
    with pytest.raises(GuardianError, match="unsafe path"):
        runtime._extract(archive, tmp_path / "out")
    assert not (tmp_path / "evil").exists()


class _FakeLlama(BaseHTTPRequestHandler):
    """Minimal llama-server stand-in: /health and chat completions."""

    def log_message(self, *args):
        pass

    def do_GET(self):  # noqa: N802
        body = b'{"status":"ok"}'
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):  # noqa: N802
        assert self.headers.get("Authorization", "").startswith("Bearer ")
        length = int(self.headers["Content-Length"])
        request = json.loads(self.rfile.read(length))
        assert request["response_format"]["type"] == "json_schema"
        answer = {"choices": [{"finish_reason": "stop", "message": {
            "content": json.dumps({"original": "a", "replacement": "b",
                                   "imports": [], "explanation": "ok"})}}]}
        body = json.dumps(answer).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def _fake_server_script(tmp_path: Path) -> Path:
    """Executable that serves the fake API on the --port it is given."""
    script = tmp_path / "llama-server"
    script.write_text(
        f"#!{__import__('sys').executable}\n"
        "import sys\n"
        f"sys.path[:0] = [{str(Path(__file__).parent)!r}, "
        f"{str(Path(__file__).parent.parent)!r}]\n"
        "from test_runtime import _FakeLlama\n"
        "from http.server import HTTPServer\n"
        "port = int(sys.argv[sys.argv.index('--port') + 1])\n"
        "HTTPServer(('127.0.0.1', port), _FakeLlama).serve_forever()\n")
    script.chmod(0o755)
    return script


def test_llama_server_lifecycle_and_chat(tmp_path):
    server = runtime.LlamaServer(_fake_server_script(tmp_path),
                                 tmp_path / "model.gguf", startup_timeout=30)
    text = server.chat("system", "prompt", {"type": "object"})
    assert json.loads(text)["replacement"] == "b"
    assert server.running and server.port > 0
    process = server._process
    server.stop()
    assert not server.running and process.poll() is not None  # no orphan
    server.stop()  # idempotent


def test_llama_server_start_failure_is_actionable(tmp_path):
    script = tmp_path / "llama-server"
    script.write_text("#!/bin/sh\necho 'error: bad model' >&2\nexit 1\n")
    script.chmod(0o755)
    server = runtime.LlamaServer(script, tmp_path / "model.gguf",
                                 startup_timeout=30)
    with pytest.raises(GuardianError, match="bad model"):
        server.start()
    assert not server.running


def test_activate_uses_embedded_runtime(monkeypatch, tmp_path):
    """activate(): runtime + model download, server started, no Ollama."""
    from codeguardian import ai

    monkeypatch.setenv("CODEGUARDIAN_MODELS_DIR", str(tmp_path))
    tier = models.Tier("lite", "Lite", "Fake", "codeguardian-fake",
                       "https://example.invalid/m.gguf", 4,
                       hashlib.sha256(b"gguf").hexdigest(), 8, 0)
    started = {}

    class FakeServer:
        def __init__(self, exe, model_path, gpu=False):
            started["exe"], started["model"] = exe, model_path

        def start(self):
            started["started"] = True

        def stop(self):
            started["stopped"] = True

    monkeypatch.setattr(runtime, "ensure_runtime",
                        lambda progress=None, gpu=False: Path("/fake/llama-server"))
    monkeypatch.setattr(runtime, "download_size", lambda gpu=False: 0)
    monkeypatch.setattr(runtime, "LlamaServer", FakeServer)
    monkeypatch.setattr(models, "download",
                        lambda t, progress=None: models.model_path(t))
    assistant = ai.activate(tier)
    assert assistant.provider == "local" and started["started"]
    assistant.close()
    assert started["stopped"]


def test_connect_prefers_embedded_when_cached(monkeypatch, tmp_path):
    from codeguardian import ai

    monkeypatch.setenv("CODEGUARDIAN_MODELS_DIR", str(tmp_path))
    tier = models.TIERS["lite"]
    path = models.model_path(tier)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("wb") as handle:  # sparse file of the right size
        handle.truncate(tier.size)
    monkeypatch.setattr(runtime, "download_size", lambda gpu=False: 0)
    monkeypatch.setattr(runtime, "ensure_runtime",
                        lambda progress=None, gpu=False: Path("/fake/llama-server"))
    assistant = ai.connect("auto", tier_name="lite")
    assert assistant.provider == "local" and assistant.server is not None
    assert not assistant.server.running  # lazy: starts on first proposal
