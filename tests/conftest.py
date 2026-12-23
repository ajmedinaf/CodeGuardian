from pathlib import Path

import pytest

from codeguardian.ai import Assistant
from codeguardian.cli import create_demo, demo_assistant
from codeguardian.project import Project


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
