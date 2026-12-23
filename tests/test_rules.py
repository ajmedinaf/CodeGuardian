import pytest

from codeguardian.patches import apply_fix
from codeguardian.rules import analyze


def fixed(code: str, rule: str, path: str = "a.py") -> str | None:
    data = code.encode()
    hit = next(h for h in analyze(path, data) if h.rule == rule)
    fix = hit.fixer() if hit.fixer else None
    return apply_fix(path, data, fix).decode() if fix else None


@pytest.mark.parametrize("rule, before, after", [
    ("py/eval", "x = eval(s)\n", "import ast\nx = ast.literal_eval(s)\n"),
    ("py/os-system", "import os\nos.system('ls -l')\n",
     "import os\nimport subprocess\nsubprocess.run(['ls', '-l'], check=False)\n"),
    ("py/shell-true", "subprocess.run('ls -l', shell=True)\n",
     "subprocess.run(['ls', '-l'], shell=False)\n"),
    ("py/yaml-load", "import yaml\nd = yaml.load(f, Loader=yaml.Loader)\n",
     "import yaml\nd = yaml.safe_load(f)\n"),
    ("py/tls-off", "requests.get(u, verify=False)\n", "requests.get(u)\n"),
    ("py/weak-hash", "h = hashlib.md5(b)\n", "h = hashlib.sha256(b)\n"),
    ("py/debug-on", "app.run(debug=True)\n", "app.run(debug=False)\n"),
    ("py/secret", 'API_TOKEN = "example-not-real"\n',
     'import os\nAPI_TOKEN = os.environ["API_TOKEN"]\n'),
    ("py/bare-except", "try:\n    f()\nexcept:\n    pass\n",
     "try:\n    f()\nexcept Exception:\n    pass\n"),
    ("py/mutable-default", 'def f(a, b=[]):\n    """Doc."""\n    return b\n',
     'def f(a, b=None):\n    """Doc."""\n    if b is None:\n        b = []\n    return b\n'),
])
def test_rule_fix(rule, before, after):
    assert fixed(before, rule) == after


@pytest.mark.parametrize("code, rule", [
    ("os.system(command)\n", "py/os-system"),
    ("os.system('cat a | grep b')\n", "py/os-system"),
    ("code = os.system('ls')\n", "py/os-system"),
    ("subprocess.run(cmd, shell=True)\n", "py/shell-true"),
    ("eval(a, {})\n", "py/eval"),
    ("cursor.execute(f'select {x}')\n", "py/sql-injection"),
    ("pickle.loads(b)\n", "py/pickle"),
])
def test_no_mechanical_fix_when_behaviour_could_change(code, rule):
    assert fixed(code, rule) is None


@pytest.mark.parametrize("code", [
    "import ast\nast.literal_eval(s)\n",
    "cursor.execute('select * from t where a = ?', (a,))\n",
    "yaml.load(f, Loader=yaml.SafeLoader)\n",
    "hashlib.md5(b, usedforsecurity=False)\n",
    'TOKEN_URL = "https://example.com/token"\npassword = ""\n',
    "subprocess.run(['ls'])\n",
    "def broken(:\n",
])
def test_safe_code_is_not_flagged(code):
    assert analyze("a.py", code.encode()) == []


def test_java_rules_skip_comments():
    code = ('// MessageDigest.getInstance("MD5")\n/*\n Runtime.getRuntime().exec(x)\n*/\n'
            'var d = MessageDigest.getInstance("MD5");\n')
    assert [(h.rule, h.line) for h in analyze("A.java", code.encode())] == [("java/weak-hash", 5)]
    assert 'getInstance("SHA-256")' in fixed(code, "java/weak-hash", "A.java")


def test_leaked_provider_key_in_any_language():
    code = "const k = 'ghp_" + "a" * 36 + "';\n"
    assert [h.rule for h in analyze("a.js", code.encode())] == ["any/leaked-key"]


def test_fix_keeps_crlf_and_non_ascii():
    assert fixed("# señal ñ\r\nx = eval(s)\r\n", "py/eval") == (
        "# señal ñ\r\nimport ast\r\nx = ast.literal_eval(s)\r\n")


def test_import_goes_after_docstring_and_future():
    code = '"""Doc."""\nfrom __future__ import annotations\n\nx = eval(s)\n'
    assert fixed(code, "py/eval").startswith(
        '"""Doc."""\nfrom __future__ import annotations\nimport ast\n')


def test_byte_order_mark_is_preserved():
    assert fixed("\ufeffx = eval(s)\n", "py/eval") == (
        "\ufeffimport ast\nx = ast.literal_eval(s)\n")
