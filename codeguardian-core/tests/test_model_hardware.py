"""Hardware selection and download safety without local Ollama or network calls."""

from __future__ import annotations

import json
import shutil
from types import SimpleNamespace

import pytest

from codeguardian import local_model as lm
from codeguardian.service import GuardianError


@pytest.mark.parametrize(
    ("ram", "expected"),
    [(0, "1.5b"), (8, "1.5b"), (16, "7b"), (32, "14b"), (64, "14b")],
)
def test_selects_model_for_installed_ram(monkeypatch, ram, expected):
    monkeypatch.setattr(lm, "memory_gb", lambda: ram)
    monkeypatch.setattr(lm, "gpu_gb", lambda: 0)
    monkeypatch.setattr(lm, "installed_models", lambda: set())
    selected = lm.suggest_model()
    assert selected["model"] == f"qwen2.5-coder:{expected}"
    assert selected["installed"] is False
    assert selected["ollama_available"] is True


def test_32gb_does_not_prefer_undersized_installed_model(monkeypatch):
    monkeypatch.setattr(lm, "memory_gb", lambda: 32)
    monkeypatch.setattr(lm, "gpu_gb", lambda: 0)
    monkeypatch.setattr(lm, "installed_models", lambda: {"qwen2.5-coder:1.5b"})
    assert lm.suggest_model()["model"] == "qwen2.5-coder:14b"


def test_reuses_suitably_sized_installed_model(monkeypatch):
    monkeypatch.setattr(lm, "memory_gb", lambda: 32)
    monkeypatch.setattr(lm, "gpu_gb", lambda: 0)
    monkeypatch.setattr(lm, "installed_models", lambda: {"qwen2.5-coder:7b"})
    selected = lm.suggest_model()
    assert selected["model"] == "qwen2.5-coder:7b"
    assert selected["installed"] is True
    assert "Reusing" in selected["reason"]


def test_dedicated_vram_can_promote_tier(monkeypatch):
    monkeypatch.setattr(lm, "memory_gb", lambda: 12)
    monkeypatch.setattr(lm, "gpu_gb", lambda: 16)
    monkeypatch.setattr(lm, "installed_models", lambda: set())
    assert lm.suggest_model()["model"] == "qwen2.5-coder:14b"


def test_gpu_info_from_rocm_json(monkeypatch):
    monkeypatch.setattr(lm.shutil, "which",
                        lambda name: "/bin/rocm-smi" if name == "rocm-smi" else None)
    monkeypatch.setattr(lm.subprocess, "run", lambda *args, **kwargs: SimpleNamespace(
        stdout=json.dumps({
            "card0": {"VRAM Total Memory (B)": str(16 * 1024 ** 3)},
            "card1": {"VRAM Total Memory (B)": str(8 * 1024 ** 3)},
        })
    ))
    assert lm.gpu_gb() == 16


def test_bad_rocm_info_does_not_inflate_capacity(monkeypatch):
    monkeypatch.setattr(lm.shutil, "which",
                        lambda name: "/bin/rocm-smi" if name == "rocm-smi" else None)
    monkeypatch.setattr(lm.subprocess, "run", lambda *args, **kwargs: SimpleNamespace(
        stdout='{"card0":{"VRAM Total Memory (B)":"unavailable"}}'
    ))
    assert lm.gpu_gb() == 0


def test_missing_ollama_explains_install_and_start(monkeypatch):
    monkeypatch.setattr(lm, "installed_models", lambda: None)
    with pytest.raises(GuardianError, match=r"ollama.com/download.*ollama serve"):
        lm.ensure_model("qwen2.5-coder:7b")


def test_missing_model_needs_opt_in_and_no_disk_access(monkeypatch):
    monkeypatch.setattr(lm, "installed_models", lambda: set())
    monkeypatch.setattr(lm.shutil, "disk_usage",
                        lambda *_: pytest.fail("Disk should not be queried before consent"))
    with pytest.raises(GuardianError, match="Authorize the download"):
        lm.ensure_model("qwen2.5-coder:7b")


def test_installed_model_reused_without_consent(monkeypatch):
    monkeypatch.setattr(lm, "installed_models", lambda: {"qwen2.5-coder:7b"})
    monkeypatch.setattr(lm.shutil, "disk_usage",
                        lambda *_: pytest.fail("Already installed: no disk check"))
    lm.ensure_model("qwen2.5-coder:7b")


def test_consent_does_not_bypass_ram_check(monkeypatch):
    monkeypatch.setattr(lm, "installed_models", lambda: set())
    monkeypatch.setattr(lm, "memory_gb", lambda: 8)
    monkeypatch.setattr(lm, "gpu_gb", lambda: 0)
    with pytest.raises(GuardianError, match="24 GiB RAM"):
        lm.ensure_model("qwen2.5-coder:14b", allow_download=True)


def test_disk_shortage_is_explained_and_checks_models_volume(monkeypatch, tmp_path):
    models = tmp_path / "models"
    models.mkdir()
    monkeypatch.setenv("OLLAMA_MODELS", str(models))
    monkeypatch.setattr(lm, "installed_models", lambda: set())
    monkeypatch.setattr(lm, "memory_gb", lambda: 32)
    monkeypatch.setattr(lm, "gpu_gb", lambda: 0)
    checked = []

    def disk_usage(path):
        checked.append(path)
        return shutil._ntuple_diskusage(total=10 ** 9, used=0, free=10 ** 9)

    monkeypatch.setattr(lm.shutil, "disk_usage", disk_usage)
    with pytest.raises(GuardianError, match="Not enough disk space"):
        lm.ensure_model("qwen2.5-coder:14b", allow_download=True)
    assert checked == [models]


def test_approved_download_requires_ollama_install_confirmation(monkeypatch, tmp_path):
    model = "qwen2.5-coder:7b"
    monkeypatch.setattr(lm, "installed_models",
                        iter((set(), {model})).__next__)
    monkeypatch.setattr(lm, "memory_gb", lambda: 16)
    monkeypatch.setattr(lm, "gpu_gb", lambda: 0)
    monkeypatch.setenv("OLLAMA_MODELS", str(tmp_path))
    monkeypatch.setattr(lm.shutil, "disk_usage", lambda *_: SimpleNamespace(free=30 * 1024 ** 3))
    calls = []

    class Response:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def raise_for_status(self):
            pass

        def iter_lines(self):
            yield '{"status":"success"}'

    class Client:
        def __init__(self, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def stream(self, method, url, json):
            calls.append((method, url, json))
            return Response()

    monkeypatch.setattr(lm.httpx, "Client", Client)
    lm.ensure_model(model, allow_download=True)
    assert calls == [("POST", lm.OLLAMA + "/api/pull",
                      {"model": model, "stream": True})]
