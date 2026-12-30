"""Local model tiers: detection, recommendation, catalog and download errors."""

import hashlib
import io
import urllib.error

import pytest

from codeguardian import models
from codeguardian.ai import Assistant, connect
from codeguardian.errors import GuardianError


def hw(ram, vram=None, system="Linux"):
    return models.Hardware(ram_gb=ram, vram_gb=vram, system=system)


@pytest.mark.parametrize("hardware,expected", [
    (hw(8), "lite"),
    (hw(15.9), "lite"),
    (hw(16), "standard"),
    (hw(32), "standard"),                 # RAM alone does not unlock Pro on Linux
    (hw(16, vram=24), "pro"),
    (hw(32, system="Darwin"), "pro"),      # unified memory
    (hw(16, system="Darwin"), "standard"),
    (hw(0), "lite"),                       # detection failed: safest tier
])
def test_recommend(hardware, expected):
    assert models.recommend(hardware).name == expected


def test_catalog_is_complete_and_verified():
    for name in ("lite", "standard", "pro"):
        tier = models.TIERS[name]
        assert tier.url.startswith("https://huggingface.co/")
        assert tier.size > 1_000_000_000
        assert len(tier.sha256) == 64
    assert models.TIERS["enterprise"].size == 0


def test_fits():
    assert models.fits(models.TIERS["lite"], hw(8))
    assert not models.fits(models.TIERS["standard"], hw(8))
    assert not models.fits(models.TIERS["pro"], hw(32))
    assert models.fits(models.TIERS["pro"], hw(32, vram=24))
    assert models.fits(models.TIERS["enterprise"], hw(4))


def test_cache_dir_override(monkeypatch, tmp_path):
    monkeypatch.setenv("CODEGUARDIAN_MODELS_DIR", str(tmp_path))
    assert models.cache_dir() == tmp_path


class FakeResponse(io.BytesIO):
    status = 200

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


def fake_tier(payload: bytes) -> models.Tier:
    return models.Tier("lite", "Lite", "Fake", "codeguardian-fake",
                       "https://example.invalid/model.gguf", len(payload),
                       hashlib.sha256(payload).hexdigest(), 8, 0)


def test_download_verifies_and_caches(monkeypatch, tmp_path):
    monkeypatch.setenv("CODEGUARDIAN_MODELS_DIR", str(tmp_path))
    payload = b"x" * 100_000
    calls = []
    monkeypatch.setattr(models.urllib.request, "urlopen",
                        lambda req, timeout=0: calls.append(req) or FakeResponse(payload))
    seen = []
    path = models.download(fake_tier(payload), lambda d, t: seen.append((d, t)))
    assert path.read_bytes() == payload
    assert seen[-1] == (len(payload), len(payload))
    models.download(fake_tier(payload))  # cached: no second request
    assert len(calls) == 1


def test_download_resumes_partial(monkeypatch, tmp_path):
    monkeypatch.setenv("CODEGUARDIAN_MODELS_DIR", str(tmp_path))
    payload = b"y" * 50_000
    tier = fake_tier(payload)
    partial = models.model_path(tier).with_suffix(".part")
    partial.parent.mkdir(parents=True, exist_ok=True)
    partial.write_bytes(payload[:20_000])

    class Partial(FakeResponse):
        status = 206

    def opener(request, timeout=0):
        assert request.headers["Range"] == "bytes=20000-"
        return Partial(payload[20_000:])

    monkeypatch.setattr(models.urllib.request, "urlopen", opener)
    assert models.download(tier).read_bytes() == payload


def test_download_rejects_bad_integrity(monkeypatch, tmp_path):
    monkeypatch.setenv("CODEGUARDIAN_MODELS_DIR", str(tmp_path))
    tier = fake_tier(b"expected")
    monkeypatch.setattr(models.urllib.request, "urlopen",
                        lambda req, timeout=0: FakeResponse(b"tamperd!"))
    with pytest.raises(GuardianError, match="integrity"):
        models.download(tier)
    assert not models.model_path(tier).exists()


def test_download_network_error_is_clear(monkeypatch, tmp_path):
    monkeypatch.setenv("CODEGUARDIAN_MODELS_DIR", str(tmp_path))

    def opener(request, timeout=0):
        raise urllib.error.URLError("offline")

    monkeypatch.setattr(models.urllib.request, "urlopen", opener)
    with pytest.raises(GuardianError, match="resumes"):
        models.download(fake_tier(b"data"))


def test_enterprise_needs_endpoint(monkeypatch):
    monkeypatch.delenv("CODEGUARDIAN_AI_ENDPOINT", raising=False)
    with pytest.raises(GuardianError, match="ai-endpoint"):
        connect("enterprise")
    assistant = connect("enterprise", endpoint="http://192.168.1.50:11434")
    assert assistant.provider == "enterprise"
    assert not assistant.external  # LAN server: code stays inside the company


def test_none_assistant_offers_activation():
    assistant = Assistant("none", tier=models.TIERS["standard"])
    with pytest.raises(GuardianError, match="one click"):
        assistant.propose("a.py", b"eval(x)\n",
                          {"rule": "py/eval", "line": 1, "message": "eval"})
    state = assistant.tier_state()
    assert state["tier"] == "standard" and state["download"] == "4.7 GB"
    assert state["ready"] is False
