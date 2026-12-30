"""Labelled corpus for measuring rule precision and recall.

Each case is (expected rules, code). An empty tuple means the code is
innocent and must produce no findings at all. Run benchmarks/run.py for
the numbers; tests/test_benchmark.py asserts they stay put.
"""

CASES: list[tuple[tuple[str, ...], str]] = [
    # eval: tainted, unknown, shadowed, literal, aliased builtin stays builtin
    (("py/eval",), "x = eval(input())\n"),
    (("py/eval",), "def f(text):\n    return eval(text)\n"),
    ((), "def eval(text):\n    return text.upper()\nx = eval('a')\n"),
    ((), "def f(eval):\n    return eval('a')\n"),
    ((), "x = eval('1 + 1')\n"),
    ((), "import ast\nx = ast.literal_eval(s)\n"),
    # shell: tainted, literal, shadowed os, renamed import
    (("py/os-system",), "import os\nos.system('ls ' + input())\n"),
    (("py/os-system",), "import os as operating\noperating.system(cmd)\n"),
    ((), "os = Fake()\nos.system('ls')\n"),
    (("py/shell-true",), "import subprocess as sp\nsp.run(cmd, shell=True)\n"),
    ((), "subprocess.run(['ls', name])\n"),
    # pickle / deserialize: tainted, unknown, clean, renamed import
    (("py/pickle",), "import pickle\nx = pickle.loads(request.data)\n"),
    (("py/pickle",), "def f(blob):\n    return pickle.loads(blob)\n"),
    ((), "import pickle\nx = pickle.loads(b'\\x80\\x04.')\n"),
    (("py/pickle",), "from pickle import loads\nx = loads(blob)\n"),
    (("py/unsafe-deserialize",), "import marshal\nx = marshal.loads(blob)\n"),
    (("py/unsafe-deserialize",), "import dill\nx = dill.loads(request.data)\n"),
    ((), "import json\nx = json.loads(blob)\n"),
    # SQL: tainted, unknown, parameterized, quoted, constant, cast
    (("py/sql-injection",), "cur.execute(f'SELECT * FROM t WHERE id={request.args[\"id\"]}')\n"),
    (("py/sql-injection",), "def f(cur, name):\n    cur.execute('SELECT ' + name)\n"),
    ((), "cur.execute('SELECT * FROM t WHERE id=?', (user_id,))\n"),
    ((), "cur.execute('SELECT * FROM %s' % quote_name(table))\n"),
    ((), "cur.execute('SELECT %s' % ('a',))\n"),
    ((), "cur.execute(f'SELECT * FROM t LIMIT {int(limit)}')\n"),
    (("py/sql-injection",), "q = 'SELECT ' + input()\ncur.execute(q)\n"),
    # yaml
    (("py/yaml-load",), "import yaml\nd = yaml.load(text)\n"),
    ((), "import yaml\nd = yaml.load(text, Loader=yaml.SafeLoader)\n"),
    ((), "import yaml\nd = yaml.safe_load(text)\n"),
    # TLS / debug: known clients and Flask apps only
    (("py/tls-off",), "import requests\nrequests.get(url, verify=False)\n"),
    (("py/tls-off",), "import requests\ns = requests.Session()\ns.get(url, verify=False)\n"),
    ((), "widget.get(url, verify=False)\n"),
    (("py/debug-on",), "from flask import Flask\napp = Flask(__name__)\napp.run(debug=True)\n"),
    ((), "server.run(debug=True)\n"),
    ((), "app.run(debug=False)\n"),
    # secrets / hashes
    (("py/secret",), 'API_TOKEN = "example-not-real"\n'),
    ((), 'TOKEN_URL = "https://example.com/token"\n'),
    (("py/weak-hash",), "import hashlib\nh = hashlib.md5(data)\n"),
    ((), "import hashlib\nh = hashlib.md5(data, usedforsecurity=False)\n"),
    ((), "import hashlib\nh = hashlib.sha256(data)\n"),
    # JWT / XXE
    (("py/jwt-verify-off",),
     "import jwt\nclaims = jwt.decode(token, options={'verify_signature': False})\n"),
    (("py/jwt-verify-off",), "import jwt\nclaims = jwt.decode(token, verify=False)\n"),
    ((), "import jwt\nclaims = jwt.decode(token, key, algorithms=['HS256'])\n"),
    (("py/xxe",), "from lxml import etree\ndoc = etree.parse(path)\n"),
    (("py/xxe",), "from lxml import etree\np = etree.XMLParser(resolve_entities=True)\n"),
    ((), "from lxml import etree\np = etree.XMLParser(resolve_entities=False)\n"
         "doc = etree.parse(path, parser=p)\n"),
    ((), "import xml.etree.ElementTree as ET\ndoc = ET.parse(path)\n"),
    # SSRF / path traversal: taint required
    (("py/ssrf",), "import requests\nrequests.get(request.args['url'])\n"),
    (("py/ssrf",), "import urllib.request\nurllib.request.urlopen(input())\n"),
    ((), "import requests\nrequests.get('https://example.com/health')\n"),
    ((), "def f(url):\n    return requests.get(url)\n"),
    (("py/path-traversal",), "data = open(request.args['name']).read()\n"),
    (("py/path-traversal",), "name = input()\nopen('/srv/' + name)\n"),
    ((), "data = open('config.toml').read()\n"),
    ((), "def f(path):\n    return open(path).read()\n"),
    # weak random / CORS / tempfile / chmod
    (("py/weak-random",), "import random\ntoken = random.choice(letters)\n"),
    (("py/weak-random",), "import random\npassword = str(random.randint(0, 999999))\n"),
    ((), "import random\ncolour = random.choice(colours)\n"),
    ((), "import secrets\ntoken = secrets.choice(letters)\n"),
    (("py/cors-open",),
     "app.add_middleware(CORSMiddleware, allow_origins=['*'], allow_credentials=True)\n"),
    ((), "app.add_middleware(CORSMiddleware, allow_origins=['*'], allow_credentials=False)\n"),
    ((), "app.add_middleware(CORSMiddleware, allow_origins=['https://example.com'], "
         "allow_credentials=True)\n"),
    (("py/insecure-tempfile",), "import tempfile\npath = tempfile.mktemp()\n"),
    ((), "import tempfile\nfd, path = tempfile.mkstemp()\n"),
    (("py/chmod-wide",), "import os\nos.chmod(path, 0o777)\n"),
    ((), "import os\nos.chmod(path, 0o700)\n"),
    # style rules
    (("py/bare-except",), "try:\n    f()\nexcept:\n    pass\n"),
    ((), "try:\n    f()\nexcept Exception:\n    pass\n"),
    (("py/mutable-default",), "def f(items=[]):\n    return items\n"),
    ((), "def f(items=None):\n    return items or []\n"),
]
