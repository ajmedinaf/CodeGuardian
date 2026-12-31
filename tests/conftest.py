from pathlib import Path

import pytest

from codeguardian.ai import Assistant
from codeguardian.cli import create_demo, demo_assistant
from codeguardian.project import Project


@pytest.fixture(autouse=True)
def isolated_scan_cache(tmp_path_factory, monkeypatch):
    """Keep the incremental scan cache out of the developer's real cache.

    Projects default to caching findings per user; without this, every
    test project would leave an entry in ~/.cache/codeguardian/scan.
    The directory is a sibling of tmp_path, never inside it: some tests
    scan tmp_path itself, and a cache inside the project would be scanned.
    Tests for the cache itself pass cache_dir or set the env explicitly.
    """
    monkeypatch.setenv("CODEGUARDIAN_CACHE_DIR",
                       str(tmp_path_factory.mktemp("scan-cache")))


@pytest.fixture
def make_project(tmp_path: Path):
    def make(files: dict[str, str], assistant: Assistant | None = None, **options) -> Project:
        root = tmp_path / "project"
        for name, content in files.items():
            (root / name).parent.mkdir(parents=True, exist_ok=True)
            (root / name).write_bytes(content.encode())
        return Project(root, assistant or Assistant("none"), **options)

    return make


@pytest.fixture
def demo(tmp_path: Path) -> Project:
    return Project(create_demo(tmp_path), demo_assistant())


def open_findings(project: Project, rule: str = "") -> list[dict]:
    return [f for f in project.state()["findings"]
            if f["status"] == "open" and f["rule"].startswith(rule)]
