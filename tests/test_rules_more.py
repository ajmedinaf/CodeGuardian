import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "benchmarks"))

from cases_more import CASES_MORE  # noqa: E402

from codeguardian.rules import RULES  # noqa: E402
from codeguardian.rules_more import RULES_MORE, analyze_more  # noqa: E402


def rules(path: str, code: str) -> list[str]:
    return [hit.rule for hit in analyze_more(path, code.encode())]


def test_corpus_cases_match_labels():
    for path, expected, code in CASES_MORE:
        assert rules(path, code) == expected, (path, code)


def test_every_rule_has_a_vulnerable_case_and_metadata():
    vulnerable = {rule for _path, expected, _code in CASES_MORE for rule in expected}
    assert vulnerable == set(RULES_MORE)
    innocent = [case for case in CASES_MORE if not case[1]]
    assert len(innocent) >= len(RULES_MORE)
    for severity, title, why in RULES_MORE.values():
        assert severity in {"high", "medium", "low"}
        assert title and why


def test_pack_is_registered_in_the_global_registry():
    assert set(RULES_MORE) <= set(RULES)


def test_comments_and_strings_do_not_fire():
    assert rules("A.cs", "// Process.Start(Request.Query[\"x\"]);\n") == []
    assert rules("A.cs", "var s = \"TypeNameHandling = TypeNameHandling.All\";\n") == []
    assert rules("A.java", "/* Cipher.getInstance(\"DES\") */\n") == []
    assert rules("A.java", "String s = \"stmt.executeQuery(\\\"x\\\" + y)\";\n") == []
    assert rules("A.cs", "var s = @\"C:\\temp\\file.txt\";\nProcess.Start(\"calc\");\n") == []


def test_taint_propagates_through_assignments():
    assert rules("A.cs",
                 "var next = Request.Query[\"next\"];\n"
                 "var target = next;\nreturn Redirect(target);\n") == ["cs/open-redirect"]
    assert rules("A.java",
                 "String name = request.getParameter(\"name\");\n"
                 "String sql = \"SELECT * FROM t WHERE n = '\" + name + \"'\";\n"
                 "stmt.executeQuery(sql);\n") == ["java/sql-injection"]
    assert rules("views.py",
                 "def go(request):\n    nxt = request.GET['next']\n"
                 "    target = nxt\n    return redirect(target)\n") == ["py/open-redirect"]


def test_sanitizers_clear_taint():
    assert rules("A.cs", "@Html.Raw(HttpUtility.HtmlEncode(Request.Query[\"x\"]))\n") == []
    assert rules("A.java",
                 "String id = String.valueOf(Integer.parseInt(request.getParameter(\"id\")));\n"
                 "stmt.executeQuery(\"SELECT * FROM t WHERE id = \" + id);\n") == []
    assert rules("views.py",
                 "def go(request):\n"
                 "    return redirect(url_for('home', next=request.args['next']))\n") == []


def test_html_raw_confidence_depends_on_taint():
    unknown = analyze_more("A.cs", b"@Html.Raw(Model.Bio)\n")[0]
    assert (unknown.confidence, unknown.severity) == ("medium", "medium")
    tainted = analyze_more("A.cs", b"@Html.Raw(Request.Query[\"x\"])\n")[0]
    assert (tainted.confidence, tainted.severity) == ("high", None)


def test_java_xxe_hardening_anywhere_suppresses():
    code = ("SAXParserFactory f = SAXParserFactory.newInstance();\n"
            "f.setFeature(\"http://xml.org/sax/features/external-general-entities\", false);\n")
    assert rules("A.java", code) == []
    # FEATURE_SECURE_PROCESSING alone does not disable DOCTYPE: still fires.
    code = ("DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();\n"
            "f.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);\n")
    assert rules("A.java", code) == ["java/xxe"]


def test_typosquatting_is_interrogative_and_distance_one_only():
    hit = analyze_more("requirements.txt", b"reqests==2.31.0\n")[0]
    assert hit.rule == "supply/typosquatting"
    assert hit.severity is None and RULES_MORE[hit.rule][0] == "medium"
    assert hit.confidence == "medium"
    fix = hit.fixer()
    assert fix.spans == [] and "Did you mean 'requests'?" in fix.explanation
    # Distance 2, exact names, scoped packages and legit neighbours stay quiet.
    assert rules("requirements.txt", "reqeustss==1.0\n") == []
    assert rules("package.json", '{"dependencies": {"@types/node": "^20.0.0"}}') == []
    assert rules("package.json", '{"dependencies": {"preact": "^10.0.0"}}') == []
    assert rules("requirements.txt", "requests[security]==2.31.0\n") == []
    assert rules("requirements.txt", "-r base.txt\n# reqests\n") == []


def test_gitlab_quoting_and_image_forms():
    assert rules(".gitlab-ci.yml",
                 "build:\n  script: echo $CI_COMMIT_TITLE\n") == ["gitlab/script-injection"]
    assert rules(".gitlab-ci.yml",
                 "build:\n  script:\n    - echo '$CI_COMMIT_MESSAGE'\n") == []
    assert rules(".gitlab-ci.yml",
                 "build:\n  script:\n    - echo \"$HOME\" $CI_COMMIT_MESSAGE\n") == \
        ["gitlab/script-injection"]
    assert rules(".gitlab-ci.yml",
                 "build:\n  image: {name: alpine, entrypoint: [\"\"]}\n"
                 "  script: echo hi\n") == ["gitlab/unpinned-image"]
    assert rules(".gitlab-ci.yml",
                 "build:\n  image: $CI_REGISTRY_IMAGE:latest\n"
                 "  script: echo hi\n") == []
    # A job/artifact name is not an image.
    assert rules(".gitlab-ci.yml",
                 "build:\n  artifacts:\n    name: report\n"
                 "  script: echo hi\n") == []


def test_django_cookie_fix_applies_to_exact_bytes():
    code = "# configuración\nSESSION_COOKIE_SECURE = False\n"
    hit = analyze_more("settings.py", code.encode())[0]
    fix = hit.fixer()
    data = code.encode()
    for start, end, new in sorted(fix.spans, reverse=True):
        data = data[:start] + new.encode() + data[end:]
    assert data.decode() == "# configuración\nSESSION_COOKIE_SECURE = True\n"
    # Split settings package layout counts too.
    assert rules("config/settings/base.py", "CSRF_COOKIE_SECURE = False\n") == \
        ["py/cookie-secure-off"]


def test_unknown_files_and_broken_python_are_quiet():
    assert rules("notes.txt", "Process.Start(Request.Query[\"x\"])\n") == []
    assert rules("broken.py", "def go(:\n") == []
    assert rules("package.json", "{not json") == []
