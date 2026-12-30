import subprocess
import sys

import pytest
from conftest import open_findings

from codeguardian.errors import GuardianError


def read(project, name):
    return (project.root / name).read_text()


def test_demo_has_a_passing_proposal_for_every_finding(demo):
    findings = open_findings(demo)
    assert len(findings) == 10
    before = {p.name: p.read_bytes() for p in demo.root.glob("*.py")}
    for finding in findings:
        proposal = demo.propose(finding["id"])
        assert proposal["diff"] and proposal["explanation"]
        assert all(c["ok"] for c in proposal["checks"]), proposal
    # Proposing never writes.
    assert before == {p.name: p.read_bytes() for p in demo.root.glob("*.py")}


def test_demo_can_be_fully_accepted_and_still_passes_its_tests(demo):
    while findings := open_findings(demo):
        proposal = demo.propose(findings[0]["id"])
        demo.accept(findings[0]["id"], proposal["digest"])
    subprocess.run([sys.executable, "-B", "-m", "unittest", "discover", "-s", "tests"],
                   cwd=demo.root, check=True, capture_output=True)


def test_accept_requires_the_proposal_that_was_shown(make_project):
    project = make_project({"a.py": "x = eval(s)\n"})
    fid = open_findings(project)[0]["id"]
    with pytest.raises(GuardianError, match="since you saw it"):
        project.accept(fid, "anything")
    project.propose(fid)
    with pytest.raises(GuardianError, match="since you saw it"):
        project.accept(fid, "0" * 24)
    assert read(project, "a.py") == "x = eval(s)\n"


def test_external_edit_blocks_accept_and_stale_rule_fixes(make_project):
    project = make_project({"a.py": "x = eval(s)\n"})
    fid = open_findings(project)[0]["id"]
    shown = project.propose(fid)["digest"]
    (project.root / "a.py").write_text("# edited\nx = eval(s)\n")
    with pytest.raises(GuardianError, match="changed on disk"):
        project.accept(fid, shown)
    assert read(project, "a.py") == "# edited\nx = eval(s)\n"

    (project.root / "a.py").write_text("# edited again\n\nx = eval(s)\n")
    with pytest.raises(GuardianError, match="changed on disk"):
        project.propose(open_findings(project)[0]["id"])


def test_reject_then_undo(make_project):
    project = make_project({"a.py": "x = eval(s)\n"})
    fid = open_findings(project)[0]["id"]
    project.reject(fid)
    project.scan()
    assert not open_findings(project)
    project.undo(fid)
    assert [f["id"] for f in open_findings(project)] == [fid]


def test_undo_restores_bytes_in_reverse_order(make_project):
    original = "a = eval(s)\r\nb = hashlib.md5(s)\r\n"
    project = make_project({"a.py": original})
    ids = []
    for rule in ("py/eval", "py/weak-hash"):
        ids.append(open_findings(project, rule)[0]["id"])
        project.accept(ids[-1], project.propose(ids[-1])["digest"])
    with pytest.raises(GuardianError, match="most recent"):
        project.undo(ids[0])
    project.undo(ids[1])
    project.undo(ids[0])
    assert (project.root / "a.py").read_bytes() == original.encode()
    assert len(open_findings(project)) == 2


def test_identical_lines_keep_separate_decisions(make_project):
    project = make_project({"a.py": "x = eval(s)\ny = 1\nx = eval(s)\nx = eval(s)\n"})
    first, second, third = sorted(open_findings(project), key=lambda f: f["line"])
    project.reject(second["id"])
    project.accept(first["id"], project.propose(first["id"])["digest"])
    remaining = open_findings(project)
    assert [f["id"] for f in remaining] == [third["id"]]
    assert remaining[0]["line"] == 5  # moved down by the added import


def test_symlinks_are_neither_scanned_nor_written(make_project, tmp_path):
    outside = tmp_path / "outside.py"
    outside.write_text("eval(s)\n")
    project = make_project({"a.py": "x = 1\n"})
    (project.root / "link.py").symlink_to(outside)
    project.scan()
    # The escaping link itself is reported; its target is never scanned.
    assert [f["rule"] for f in open_findings(project)] == ["agent/symlink-escape"]


def test_gitignored_files_are_not_scanned(make_project):
    project = make_project({"a.py": "x = 1\n", "out/b.py": "eval(s)\n", ".gitignore": "out/\n"})
    subprocess.run(["git", "init", "-q", str(project.root)], check=True)
    project.scan()
    assert not open_findings(project)


def test_secrets_are_redacted_in_listings(make_project):
    value = "-".join(["example", "not", "real"])
    project = make_project({"a.py": f'password = "{value}"\n'})
    assert value not in str(project.state())


def test_old_mac_line_endings_are_skipped_not_mispatched(make_project):
    project = make_project({"a.py": "x = 1\ry = eval(s)\r"})
    assert not open_findings(project)
