import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "benchmarks"))

from cases_web import CASES_WEB  # noqa: E402

from codeguardian.rules_web import RULES_WEB, analyze_web  # noqa: E402


def rules(path: str, code: str) -> list[str]:
    return [hit.rule for hit in analyze_web(path, code.encode())]


def apply_fix(path: str, code: str, rule: str) -> str:
    data = code.encode()
    hit = next(h for h in analyze_web(path, data) if h.rule == rule)
    assert hit.fixer is not None
    fix = hit.fixer()
    assert fix is not None and fix.explanation
    for start, end, new in sorted(fix.spans, reverse=True):
        data = data[:start] + new.encode() + data[end:]
    return data.decode()


def test_corpus_cases_match_labels():
    for path, expected, code in CASES_WEB:
        assert rules(path, code) == expected, (path, code)


def test_every_rule_has_a_vulnerable_case_and_metadata():
    vulnerable = {rule for _path, expected, _code in CASES_WEB for rule in expected}
    assert vulnerable == set(RULES_WEB)
    innocent = [case for case in CASES_WEB if not case[1]]
    assert len(innocent) >= len(RULES_WEB)
    for severity, title, why in RULES_WEB.values():
        assert severity in {"high", "medium", "low"}
        assert title and why


def test_comments_and_strings_do_not_fire():
    assert rules("a.js", "// el.innerHTML = req.query.x;\n") == []
    assert rules("a.js", "const s = 'rejectUnauthorized: false';\n") == []
    assert rules("a.go", "// cfg := &tls.Config{InsecureSkipVerify: true}\n") == []
    assert rules("a.rb", "# ctx.verify_mode = VERIFY_NONE\n") == []
    assert rules("a.c", "/* strcpy(a, b); printf(user); */\n") == []
    assert rules("a.php", "<?php // echo $_GET['x'];\n") == []


def test_taint_propagates_and_clears():
    assert rules("a.js", "const { next } = req.query;\nres.redirect(next);\n") == \
        ["js/open-redirect"]
    assert rules("a.js", "let x = req.query.q;\nx = 'safe';\nel.innerHTML = x;\n") == []
    assert rules("a.js", "el.innerHTML = `<b>${req.query.name}</b>`;\n") == ["js/dom-xss"]
    assert rules("a.php", "<?php echo \"Hola $_GET[name]\";\n") == ["php/xss"]
    assert rules("a.rb", "<%= raw(\"#{params[:bio]}\") %>\n") == ["rb/xss"]


def test_confidence_and_severity_overrides():
    hit = analyze_web("a.go", b"data := template.HTML(userInput)\n")[0]
    assert (hit.confidence, hit.severity) == ("medium", "medium")
    hit = analyze_web("a.js", b"addEventListener('message', (e) => use(e.data));\n")[0]
    assert hit.rule == "js/postmessage-origin" and hit.confidence == "medium"
    hits = analyze_web("a.c", b"gets(buf);\nstrcpy(buf, src);\n")
    assert [(h.rule, h.severity) for h in hits] == \
        [("c/unsafe-string", None), ("c/unsafe-string", "medium")]


def test_mechanical_fixes():
    assert apply_fix("a.c", "printf(user);\n", "c/format-string") == 'printf("%s", user);\n'
    assert "rejectUnauthorized: true" in apply_fix(
        "a.js", "new Agent({ rejectUnauthorized: false });\n", "js/tls-off")
    assert "InsecureSkipVerify: false" in apply_fix(
        "a.go", "cfg := &tls.Config{InsecureSkipVerify: true}\n", "go/tls-off")
    assert "VERIFY_PEER" in apply_fix(
        "a.rb", "ctx.verify_mode = OpenSSL::SSL::VERIFY_NONE\n", "rb/tls-off")
    assert "CURLOPT_SSL_VERIFYPEER, 1L" in apply_fix(
        "a.c", "curl_easy_setopt(c, CURLOPT_SSL_VERIFYPEER, 0L);\n", "c/tls-off")
    assert "CURLOPT_SSL_VERIFYPEER, true" in apply_fix(
        "a.php", "<?php curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false);\n", "php/tls-off")
    fixed = apply_fix("a.php", "<?php $d->loadXML($x, LIBXML_NOENT | LIBXML_NONET);\n",
                      "php/xxe")
    assert "LIBXML_NOENT" not in fixed and "LIBXML_NONET" in fixed
    assert "===" in apply_fix(
        "a.php", "<?php if ($hash == $_GET['t']) {}\n", "php/loose-compare")
    assert "extractall(dest, filter='data')" in apply_fix(
        "a.py", "import tarfile\ntarfile.open(p).extractall(dest)\n", "py/zip-slip")
    assert "secure: true" in apply_fix(
        "a.js", "res.cookie('s', id, { secure: false });\n", "js/insecure-cookie")


def test_fix_offsets_are_bytes_not_chars():
    fixed = apply_fix("a.c", "// café\nprintf(user);\n", "c/format-string")
    assert fixed == '// café\nprintf("%s", user);\n'


def test_dispatch_and_robustness():
    assert analyze_web("a.rs", b"unsafe { }") == []
    assert analyze_web("Makefile", b"all:") == []
    assert analyze_web("a.js", b"") == []
    assert rules("App.JS", "el.innerHTML = req.query.x;\n") == ["js/dom-xss"]
    assert isinstance(analyze_web("a.js", bytes(range(256)) * 4), list)
    hits = analyze_web("a.js", b"res.redirect(req.query.n);\nel.innerHTML = req.query.x;\n")
    assert [h.line for h in hits] == [1, 2]
