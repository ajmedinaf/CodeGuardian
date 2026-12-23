"""Behaviour that matters on large projects: noise, speed and bulk dismissal."""

from codeguardian import project as project_module
from codeguardian.ai import Assistant
from codeguardian.project import Project, area_of
from codeguardian.rules import analyze


def rules_in(source: str) -> list[str]:
    return [hit.rule for hit in analyze("x.py", source.encode())]


def test_names_of_routes_and_session_keys_are_not_secrets():
    assert rules_in('INTERNAL_RESET_SESSION_TOKEN = "_password_reset_token"\n') == []
    assert rules_in('reset_url_token = "set-password"\n') == []
    made_up = "Aa1" * 4  # built here so no secret-shaped literal sits in the repository
    assert rules_in(f'API_KEY = "{made_up}"\n') == ["py/secret"]


def test_quoted_identifiers_are_not_reported_as_injection():
    assert rules_in('c.execute("DESCRIBE %s" % ops.quote_name(t))\n') == []
    assert rules_in('c.execute(f"DROP TABLE {ops.quote_name(t)}")\n') == []
    assert rules_in('c.execute("SELECT %s FROM %s" % (col, ops.quote_name(t)))\n') == [
        "py/sql-injection"]
    assert rules_in('c.execute("SELECT " + name + " FROM t")\n') == ["py/sql-injection"]


def test_tests_docs_and_shipped_code_are_told_apart():
    assert area_of("pkg/core/db.py") == "source"
    for path in ("tests/a.py", "docs/_ext/x.py", "pkg/test_db.py", "pkg/db_test.go"):
        assert area_of(path) == "tests"


def test_a_decision_reanalyses_only_the_changed_file(tmp_path, monkeypatch):
    for name in "abc":
        (tmp_path / f"{name}.py").write_text("y = eval(x)\n")
    project = Project(tmp_path, Assistant("none"))
    analysed = []
    real = project_module.analyze
    monkeypatch.setattr(project_module, "analyze",
                        lambda path, data: analysed.append(path) or real(path, data))
    first = project.state()["findings"][0]
    project.accept(first["id"], project.propose(first["id"])["digest"])
    assert analysed == ["a.py"]


def test_several_findings_can_be_dismissed_together_without_writing(tmp_path):
    (tmp_path / "a.py").write_text("eval(x)\neval(y)\n")
    project = Project(tmp_path, Assistant("none"))
    project.reject(*[finding["id"] for finding in project.state()["findings"]])
    assert [finding["status"] for finding in project.state()["findings"]] == ["rejected"] * 2
    assert (tmp_path / "a.py").read_text() == "eval(x)\neval(y)\n"


def offered(source: str) -> bool:
    return analyze("x.py", source.encode())[0].fixer() is not None


def test_no_fix_is_offered_when_it_would_obviously_break_the_code():
    assert offered("value = eval(text)\n")
    assert not offered("eval(command)(**options)\n")
    assert not offered("eval(text).run()\n")
    assert not offered("eval(text)\n")
    assert offered("def key(v):\n    return hashlib.sha1(v).hexdigest()\n")
    assert not offered("class MD5Hasher:\n    def encode(self, v):\n"
                       "        return hashlib.md5(v).hexdigest()\n")
