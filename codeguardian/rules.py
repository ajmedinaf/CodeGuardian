"""Built-in deterministic rules, with a mechanical fix where one is safe to propose.

Python is analysed through its syntax tree. Java and leaked provider keys use
line patterns. For everything else, import SARIF from the tool you already use.
"""

from __future__ import annotations

import ast
import codecs
import re
import shlex
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from typing import Protocol

from .files import KNOWN_KEY

# rule id -> (severity, title, why it matters)
RULES: dict[str, tuple[str, str, str]] = {
    "py/eval": ("high", "eval() runs any code it is given",
                "If the text comes from a user, they can run commands on your machine."),
    "py/os-system": ("high", "Command run through the shell",
                     "Shell characters in the input can run extra commands."),
    "py/shell-true": ("high", "subprocess with shell=True",
                      "Shell characters in the input can run extra commands."),
    "py/yaml-load": ("high", "Unsafe YAML loading",
                     "A crafted YAML file can execute code while being read."),
    "py/pickle": ("high", "pickle.loads on data",
                  "Unpickling untrusted bytes executes arbitrary code."),
    "py/sql-injection": ("high", "SQL query built from strings",
                         "A crafted value can read or destroy your database."),
    "py/tls-off": ("high", "Certificate checking disabled",
                   "Anyone on the network can impersonate the server."),
    "py/secret": ("high", "Password or key written in the code",
                  "Everyone with access to the repository can read it."),
    "py/weak-hash": ("medium", "Weak hash (MD5 / SHA-1)",
                     "Collisions are practical; do not rely on it for security."),
    "py/debug-on": ("medium", "Debug mode left on",
                    "The debugger page lets visitors run code."),
    "py/bare-except": ("low", "Bare except",
                       "It also swallows Ctrl+C and hides real failures."),
    "py/mutable-default": ("low", "Shared mutable default argument",
                           "The same list or dict is reused between calls."),
    "py/unsafe-deserialize": ("high", "Unsafe deserialization",
                              "Loading untrusted bytes this way executes arbitrary code."),
    "py/jwt-verify-off": ("high", "JWT signature not verified",
                          "Anyone can forge a token the app will accept."),
    "py/xxe": ("high", "XML parser resolves external entities",
               "A crafted XML file can read local files or reach internal services."),
    "py/ssrf": ("high", "Request to a user-controlled URL",
                "A crafted URL can make the server call internal services."),
    "py/path-traversal": ("high", "File path built from user input",
                          "A crafted path can read or overwrite files outside the folder."),
    "py/weak-random": ("medium", "Predictable randomness for a secret",
                       "random is predictable; tokens and passwords need secrets."),
    "py/cors-open": ("medium", "CORS allows any origin with credentials",
                     "Any website can call the API with the visitor's credentials."),
    "py/insecure-tempfile": ("medium", "Predictable temporary file name",
                             "mktemp names can be guessed and pre-created by an attacker."),
    "py/chmod-wide": ("medium", "File made writable by everyone",
                      "Any local user can modify the file."),
    "java/weak-hash": ("medium", "Weak hash (MD5 / SHA-1)",
                       "Collisions are practical; do not rely on it for security."),
    "java/exec": ("high", "Process started from Java",
                  "Unvalidated input can run unintended commands."),
    "any/leaked-key": ("high", "API key or private key in the code",
                       "Revoke it: anyone who can read the repository can use it."),
}


@dataclass
class Fix:
    """Byte-offset replacements on the original file, plus imports it needs."""

    spans: list[tuple[int, int, str]]
    explanation: str
    imports: list[str] = field(default_factory=list)


@dataclass
class Hit:
    rule: str
    line: int
    fixer: Callable[[], Fix | None] | None = None
    # How sure the rule is: "high" (tainted or certain), "medium" (unknown
    # origin) or "low" (no external source found; probably intentional).
    confidence: str = "high"
    severity: str | None = None  # overrides the rule's default severity


def unique_hits(hits: list[Hit], *, prefer_high: bool = False) -> list[Hit]:
    """One hit per rule per line, ordered by line; first hit wins.

    With prefer_high, a later high-confidence hit replaces an earlier
    lower-confidence one for the same rule and line.
    """
    seen: dict[tuple[str, int], Hit] = {}
    for hit in hits:
        key = (hit.rule, hit.line)
        if key not in seen or (prefer_high and seen[key].confidence != "high"
                               and hit.confidence == "high"):
            seen[key] = hit
    return sorted(seen.values(), key=lambda hit: (hit.line, hit.rule))


@dataclass
class _Scope:
    """Names visible at one point: imports, shadowing and taint state."""

    aliases: dict[str, str] = field(default_factory=dict)  # local -> canonical dotted
    shadowed: set[str] = field(default_factory=set)  # rebound locally, not the builtin/module
    tainted: set[str] = field(default_factory=set)  # derived from a remote source
    local: set[str] = field(default_factory=set)  # argv/environ/argparse: local user
    clean: set[str] = field(default_factory=set)  # assigned a visibly safe value
    flask_apps: set[str] = field(default_factory=set)
    sessions: set[str] = field(default_factory=set)
    imported: set[str] = field(default_factory=set)  # top-level modules imported in file

    def child(self) -> _Scope:
        return _Scope(dict(self.aliases), set(self.shadowed), set(self.tainted),
                      set(self.local), set(self.clean), set(self.flask_apps),
                      set(self.sessions), set(self.imported))


def _resolve(scope: _Scope, name: str) -> str:
    """Canonical dotted name, or "" when the root is a local shadow."""
    if not name:
        return ""
    root, _, rest = name.partition(".")
    if root in scope.aliases:
        return scope.aliases[root] + ("." + rest if rest else "")
    if root in scope.shadowed and root in _KNOWN_ROOTS:
        return ""
    return name


_KNOWN_ROOTS = {"eval", "exec", "open", "os", "sys", "subprocess", "yaml", "pickle",
                "hashlib", "requests", "httpx", "jwt", "lxml", "marshal", "dill",
                "shelve", "tempfile", "random", "flask", "io", "urllib", "input"}


_SOURCES = {"input"}
_LOCAL_SOURCES = {"os.getenv", "os.environ.get", "environ.get"}
_ORDER_TAINT = {"clean": 0, "unknown": 1, "local": 2, "tainted": 3}


def _worst(states: set[str]) -> str:
    return max(states, key=lambda state: _ORDER_TAINT[state], default="clean")
_SANITIZERS = {"int", "float", "bool", "len", "shlex.quote", "ast.literal_eval",
               "secrets.token_hex", "secrets.token_urlsafe", "secrets.choice"}


def _taint(scope: _Scope, node: ast.AST | None) -> str:
    """'tainted', 'unknown' or 'clean' for one expression, intra-file only."""
    if node is None or isinstance(node, ast.Constant):
        return "clean"
    if isinstance(node, ast.Name):
        if node.id in scope.tainted:
            return "tainted"
        if node.id in scope.local:
            return "local"
        return "clean" if node.id in scope.clean else "unknown"
    if isinstance(node, ast.Attribute):
        dotted = dotted_name(node)
        if dotted.split(".")[0] in {"request"}:
            return "tainted"
        if dotted in {"sys.argv", "os.environ"}:
            return "local"
        return _taint(scope, node.value)
    if isinstance(node, ast.Subscript):
        if dotted_name(node.value) in {"sys.argv", "os.environ", "environ"}:
            return "local"
        states = {_taint(scope, node.value), _taint(scope, node.slice)}
        return _worst(states)
    if isinstance(node, ast.Call):
        name = _resolve(scope, dotted_name(node.func))
        method = node.func.attr if isinstance(node.func, ast.Attribute) else ""
        root = dotted_name(node.func).split(".")[0]
        if name in _SOURCES or root == "request" or method in {"recv", "recvfrom"}:
            return "tainted"
        if name in _LOCAL_SOURCES or method in {"parse_args", "parse_known_args"}:
            return "local"
        if name in _SANITIZERS or method in _QUOTERS:
            return "clean"
        parts = [node.func.value] if isinstance(node.func, ast.Attribute) else []
        states = {_taint(scope, part) for part in parts + list(node.args)
                  + [k.value for k in node.keywords]}
        return _worst(states)
    states = {_taint(scope, child) for child in ast.iter_child_nodes(node)
              if isinstance(child, ast.expr)}
    return _worst(states)


def _confidence(state: str) -> tuple[str, str | None]:
    """(confidence, severity override) for a sink fed by `state` data."""
    if state == "tainted":
        return "high", None
    if state in {"local", "unknown"}:
        return "medium", "medium"
    return "low", "low"



class _Located(Protocol):
    """An AST node with source positions (expr, stmt, arg, keyword...)."""

    lineno: int
    col_offset: int
    end_lineno: int | None
    end_col_offset: int | None


class _Source:
    def __init__(self, data: bytes):
        self.data = data
        # ast column offsets on the first line do not count a byte-order mark.
        first = len(codecs.BOM_UTF8) if data.startswith(codecs.BOM_UTF8) else 0
        self.starts = [first] + [m.end() for m in re.finditer(b"\n", data)]
        self.used_as_object: set[int] = set()  # calls whose result is called or dotted
        self.implements_weak_hash: set[int] = set()  # calls inside e.g. class MD5Hasher

    def offset(self, line: int, column: int) -> int:
        return self.starts[line - 1] + column

    def span(self, node: _Located) -> tuple[int, int]:
        return (self.offset(node.lineno, node.col_offset),
                self.offset(node.end_lineno or node.lineno,
                            node.end_col_offset or node.col_offset))

    def text(self, node: _Located) -> str:
        start, end = self.span(node)
        return self.data[start:end].decode("utf-8")

    def replace(self, node: _Located, new: str) -> tuple[int, int, str]:
        return (*self.span(node), new)


def dotted_name(node: ast.AST) -> str:
    """Dotted name of an attribute chain (a.b.c), or "" if not name-rooted."""
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    return ""


def _keyword(call: ast.Call, name: str) -> ast.keyword | None:
    return next((k for k in call.keywords if k.arg == name), None)


def _is_constant(node: ast.AST | None, value: object) -> bool:
    return isinstance(node, ast.Constant) and node.value is value


_SHELL_SYNTAX = re.compile(r"[|&;<>$`*?~(){}\[\]#\n\\]")


def _plain_command(node: ast.AST) -> list[str] | None:
    """Words of a literal command that behaves the same without a shell."""
    if not (isinstance(node, ast.Constant) and isinstance(node.value, str)):
        return None
    if _SHELL_SYNTAX.search(node.value):
        return None
    try:
        words = shlex.split(node.value)
    except ValueError:
        return None
    return words if words and "=" not in words[0] else None


def _eval(src: _Source, call: ast.Call, name: str,
          statements: set[int], scope: _Scope) -> Iterator[Hit]:
    if name != "eval" or not call.args:
        return
    state = _taint(scope, call.args[0])
    if state == "clean":
        return  # eval of a literal/internal value cannot be reached by input

    def fix() -> Fix | None:
        # A literal cannot be run, called or dotted, so those uses need a rewrite by hand.
        if (len(call.args) != 1 or call.keywords or id(call) in statements
                or id(call) in src.used_as_object):
            return None
        return Fix([src.replace(call.func, "ast.literal_eval")],
                   "ast.literal_eval only reads plain values (numbers, strings, lists, "
                   "dicts). It cannot call functions. Expressions such as 2*3 will now "
                   "be rejected.", ["import ast"])
    confidence, severity = _confidence(state)
    yield Hit("py/eval", call.lineno, fix, confidence, severity)


def _os_system(src: _Source, call: ast.Call, name: str,
          statements: set[int], scope: _Scope) -> Iterator[Hit]:
    if name != "os.system":
        return

    def fix() -> Fix | None:
        words = _plain_command(call.args[0]) if len(call.args) == 1 else None
        # Only when the return value is unused: run() returns a different type.
        if words is None or id(call) not in statements:
            return None
        return Fix([src.replace(call, f"subprocess.run({words!r}, check=False)")],
                   "Runs the program directly with a list of arguments, so no shell "
                   "interprets the text.", ["import subprocess"])
    state = _taint(scope, call.args[0]) if call.args else "unknown"
    confidence, severity = _confidence(state)
    yield Hit("py/os-system", call.lineno, fix, confidence, severity)


def _shell_true(src: _Source, call: ast.Call, name: str,
          statements: set[int], scope: _Scope) -> Iterator[Hit]:
    shell = _keyword(call, "shell")
    if not (name.startswith("subprocess.") and shell and _is_constant(shell.value, True)):
        return

    def fix() -> Fix | None:
        if call.args and isinstance(call.args[0], (ast.List, ast.Tuple)):
            # Already an argument list: only the shell flag is wrong.
            return Fix([src.replace(shell.value, "False")],
                       "The arguments are already a list, so the shell is turned off.")
        words = _plain_command(call.args[0]) if call.args else None
        if words is None:
            return None
        return Fix([src.replace(call.args[0], repr(words)), src.replace(shell.value, "False")],
                   "Passes the arguments as a list and turns the shell off.")
    state = _taint(scope, call.args[0]) if call.args else "unknown"
    confidence, severity = _confidence(state)
    yield Hit("py/shell-true", call.lineno, fix, confidence, severity)


def _yaml_load(src: _Source, call: ast.Call, name: str,
          statements: set[int], scope: _Scope) -> Iterator[Hit]:
    if name != "yaml.load":
        return
    args = call.args
    loader = _keyword(call, "Loader")
    chosen = loader.value if loader else next(iter(args[1:]), None)
    if chosen is not None and "Safe" in dotted_name(chosen):
        return

    def fix() -> Fix | None:
        if len(args) != 1 or any(k.arg != "Loader" for k in call.keywords):
            return None
        return Fix([src.replace(call, f"yaml.safe_load({src.text(args[0])})")],
                   "safe_load builds only plain data, never Python objects.")
    confidence, severity = _confidence(_taint(scope, args[0]) if args else "unknown")
    yield Hit("py/yaml-load", call.lineno, fix, confidence, severity)


def _pickle(src: _Source, call: ast.Call, name: str,
          statements: set[int], scope: _Scope) -> Iterator[Hit]:
    if name in {"pickle.loads", "pickle.load"} and call.args:
        state = _taint(scope, call.args[0])
        if state == "clean":
            return
        confidence, severity = _confidence(state)
        yield Hit("py/pickle", call.lineno, None, confidence, severity)


_WEAK_NAME = re.compile(r"(?i)md5|sha_?1(?!\d)")


def _weak_hash(src: _Source, call: ast.Call, name: str,
          statements: set[int], scope: _Scope) -> Iterator[Hit]:
    opt_out = _keyword(call, "usedforsecurity")
    if name not in {"hashlib.md5", "hashlib.sha1"}:
        return
    if opt_out and _is_constant(opt_out.value, False):
        return

    def fix() -> Fix | None:
        if id(call) in src.implements_weak_hash:
            return None  # the code is named after the algorithm: swapping it breaks it
        return Fix([src.replace(call.func, "hashlib.sha256")],
                   "SHA-256 is collision resistant. Digests change, so migrate any "
                   "stored values. For passwords prefer hashlib.scrypt.")
    yield Hit("py/weak-hash", call.lineno, fix)


# Calls that quote an SQL identifier or value, as database layers provide them.
_QUOTERS = {"quote_name", "quote_value", "quote_table", "quote_identifier", "Identifier"}


def _interpolated(query: ast.expr) -> list[ast.expr]:
    """The values put into an f-string, concatenation, %-format or str.format."""
    if isinstance(query, ast.JoinedStr):
        return [v.value for v in query.values if isinstance(v, ast.FormattedValue)]
    if isinstance(query, ast.BinOp) and isinstance(query.op, ast.Mod):
        if isinstance(query.right, ast.Constant):
            return []
        if isinstance(query.right, ast.Tuple):
            return [elt for elt in query.right.elts if not isinstance(elt, ast.Constant)]
        return [query.right]
    if isinstance(query, ast.BinOp) and isinstance(query.op, ast.Add):
        return _joined(query.left) + _joined(query.right)
    if (isinstance(query, ast.Call) and isinstance(query.func, ast.Attribute)
            and query.func.attr == "format"):
        return list(query.args) + [keyword.value for keyword in query.keywords]
    return []


def _joined(part: ast.expr) -> list[ast.expr]:
    """The values contributed by one operand of a string concatenation."""
    if isinstance(part, ast.Constant):
        return []
    if isinstance(part, (ast.JoinedStr, ast.BinOp)) or (
            isinstance(part, ast.Call) and isinstance(part.func, ast.Attribute)
            and part.func.attr == "format"):
        return _interpolated(part)
    return [part]




def _sql(src: _Source, call: ast.Call, name: str,
          statements: set[int], scope: _Scope) -> Iterator[Hit]:
    method = call.func.attr if isinstance(call.func, ast.Attribute) else ""
    if method not in {"execute", "executemany"} or not call.args:
        return
    if not _interpolated(call.args[0]):
        # Query assembled earlier: only flag when it carries external data.
        if _taint(scope, call.args[0]) == "tainted":
            yield Hit("py/sql-injection", call.lineno)
        return
    values = [value for value in _interpolated(call.args[0])
              if not (isinstance(value, ast.Call)
                      and dotted_name(value.func).rsplit(".", 1)[-1] in _QUOTERS)]
    if not values:
        return
    states = {_taint(scope, value) for value in values}
    if states == {"clean"}:
        return  # only literals/internal constants end up in the query
    state = _worst(states)
    confidence, severity = _confidence(state)
    yield Hit("py/sql-injection", call.lineno, None, confidence, severity)


def _tls_off(src: _Source, call: ast.Call, name: str,
          statements: set[int], scope: _Scope) -> Iterator[Hit]:
    verify = _keyword(call, "verify")
    root = dotted_name(call.func).split(".")[0]
    client = (name.split(".")[0] in {"requests", "httpx"} or root in scope.sessions
              or (root in {"session", "client"}
                  and bool(scope.imported & {"requests", "httpx"})))
    if not (client and verify and _is_constant(verify.value, False)):
        return

    def fix() -> Fix | None:
        start, end = src.span(verify)
        head = src.data[:start].rstrip()
        if head.endswith(b","):
            span = (len(head) - 1, end)
        elif head.endswith(b"("):
            # First argument: drop the keyword and the comma after it, if any.
            tail = src.data[end:]
            stripped = tail.lstrip()
            if stripped.startswith(b","):
                after = stripped[1:]
                span = (start, len(src.data) - len(after.lstrip()))
            else:
                span = (start, end)
        else:
            return None
        return Fix([(*span, "")],
                   "Certificate checking is on by default, so the option is removed.")
    yield Hit("py/tls-off", verify.value.lineno, fix)


def _debug_on(src: _Source, call: ast.Call, name: str,
          statements: set[int], scope: _Scope) -> Iterator[Hit]:
    debug = _keyword(call, "debug")
    root = dotted_name(call.func).split(".")[0]
    flask = root in scope.flask_apps or root.endswith(("app", "application"))
    if not (name.endswith(".run") and flask and debug and _is_constant(debug.value, True)):
        return

    def fix() -> Fix | None:
        return Fix([src.replace(debug.value, "False")], "Turns the interactive debugger off.")
    yield Hit("py/debug-on", debug.value.lineno, fix)



def _deserialize(src: _Source, call: ast.Call, name: str,
          statements: set[int], scope: _Scope) -> Iterator[Hit]:
    if name in {"marshal.load", "marshal.loads", "dill.load", "dill.loads",
                "shelve.open"} and call.args:
        state = _taint(scope, call.args[0])
        if state == "clean":
            return
        confidence, severity = _confidence(state)
        yield Hit("py/unsafe-deserialize", call.lineno, None, confidence, severity)


def _jwt(src: _Source, call: ast.Call, name: str,
          statements: set[int], scope: _Scope) -> Iterator[Hit]:
    if name != "jwt.decode":
        return
    verify = _keyword(call, "verify")
    if verify and _is_constant(verify.value, False):
        def fix() -> Fix | None:
            return Fix([src.replace(verify.value, "True")],
                       "Verifies the signature, so forged tokens are rejected.")
        yield Hit("py/jwt-verify-off", call.lineno, fix)
        return
    options = _keyword(call, "options")
    if options and isinstance(options.value, ast.Dict):
        for key, value in zip(options.value.keys, options.value.values, strict=True):
            if (isinstance(key, ast.Constant) and key.value == "verify_signature"
                    and _is_constant(value, False)):
                def fix_value(value: ast.expr = value) -> Fix | None:
                    return Fix([src.replace(value, "True")],
                               "Verifies the signature, so forged tokens are rejected.")
                yield Hit("py/jwt-verify-off", call.lineno, fix_value)


def _xxe(src: _Source, call: ast.Call, name: str,
          statements: set[int], scope: _Scope) -> Iterator[Hit]:
    if name == "lxml.etree.XMLParser":
        resolve = _keyword(call, "resolve_entities")
        if resolve and _is_constant(resolve.value, True):
            def fix() -> Fix | None:
                return Fix([src.replace(resolve.value, "False")],
                           "External entities are no longer resolved.")
            yield Hit("py/xxe", call.lineno, fix)
        return
    if name in {"lxml.etree.parse", "lxml.etree.fromstring", "lxml.etree.XML"}:
        if _keyword(call, "parser") is not None:
            return  # a parser was chosen explicitly; assume it is configured

        def fix() -> Fix | None:
            if call.keywords:
                return None
            return Fix([src.replace(
                call, src.text(call)[:-1]
                + ", parser=lxml.etree.XMLParser(resolve_entities=False, no_network=True))")],
                "Parses with external entities and network access disabled.")
        yield Hit("py/xxe", call.lineno, fix)


_HTTP_METHODS = {"get", "post", "put", "patch", "delete", "head", "request"}


def _ssrf(src: _Source, call: ast.Call, name: str,
          statements: set[int], scope: _Scope) -> Iterator[Hit]:
    parts = name.split(".")
    http = (len(parts) == 2 and parts[0] in {"requests", "httpx"}
            and parts[1] in _HTTP_METHODS) or name in {
                "urllib.request.urlopen", "urlopen"}
    if not http:
        return
    url = _keyword(call, "url")
    target = url.value if url else next(iter(call.args), None)
    if target is not None and _taint(scope, target) in {"tainted", "local"}:
        confidence, severity = _confidence(_taint(scope, target))
        yield Hit("py/ssrf", call.lineno, None, confidence, severity)


def _path_traversal(src: _Source, call: ast.Call, name: str,
          statements: set[int], scope: _Scope) -> Iterator[Hit]:
    if name in {"open", "io.open", "os.open"} and call.args:
        state = _taint(scope, call.args[0])
        if state in {"tainted", "local"}:
            confidence, severity = _confidence(state)
            yield Hit("py/path-traversal", call.lineno, None, confidence, severity)


def _cors(src: _Source, call: ast.Call, name: str,
          statements: set[int], scope: _Scope) -> Iterator[Hit]:
    origins = _keyword(call, "allow_origins")
    credentials = _keyword(call, "allow_credentials")
    if not (origins and credentials and _is_constant(credentials.value, True)):
        return
    if not (isinstance(origins.value, (ast.List, ast.Tuple)) and any(
            isinstance(elt, ast.Constant) and elt.value == "*"
            for elt in origins.value.elts)):
        return

    def fix() -> Fix | None:
        return Fix([src.replace(credentials.value, "False")],
                   "Credentials are no longer sent to any origin. Better: list the "
                   "exact origins you trust and keep credentials on.")
    yield Hit("py/cors-open", call.lineno, fix)


def _tempfile(src: _Source, call: ast.Call, name: str,
          statements: set[int], scope: _Scope) -> Iterator[Hit]:
    if name == "tempfile.mktemp":
        yield Hit("py/insecure-tempfile", call.lineno)


def _chmod(src: _Source, call: ast.Call, name: str,
          statements: set[int], scope: _Scope) -> Iterator[Hit]:
    if name != "os.chmod" or len(call.args) < 2:
        return
    mode = call.args[1]
    if not (isinstance(mode, ast.Constant) and isinstance(mode.value, int)):
        return
    if mode.value & 0o006 == 0o006:  # world-readable and world-writable
        safer = "0o700" if mode.value & 0o100 else "0o600"

        def fix() -> Fix | None:
            return Fix([src.replace(mode, safer)],
                       f"Only the owner can access it now ({safer}).")
        yield Hit("py/chmod-wide", call.lineno, fix)


_SECRET_CONTEXT = re.compile(r"(?i)(token|password|passwd|secret|session|otp|api_?key)")


def _weak_random(src: _Source, call: ast.Call, name: str,
          statements: set[int], scope: _Scope,
          target: str = "") -> Iterator[Hit]:
    if not name.startswith("random.") or not _SECRET_CONTEXT.search(target):
        return

    def fix() -> Fix | None:
        if name != "random.choice":
            return None
        return Fix([src.replace(call.func, "secrets.choice")],
                   "secrets uses the operating system's random source, which "
                   "cannot be predicted.", ["import secrets"])
    yield Hit("py/weak-random", call.lineno, fix)


_CALL_RULES = (_eval, _os_system, _shell_true, _yaml_load, _pickle, _weak_hash, _sql,
               _tls_off, _debug_on, _deserialize, _jwt, _xxe, _ssrf, _path_traversal,
               _cors, _tempfile, _chmod)


_SECRET_NAME = re.compile(r"(?i)(password|passwd|secret|token|api_?key|private_?key)")
_NOT_SECRET_NAME = re.compile(r"(?i)(url|path|file|name|field|header|env|regex|pattern|prompt"
                              r"|prefix|suffix)$")
# "set-password" or "_password_reset_token" names a route or a key; it is not a secret.
_SLUG = re.compile(r"_?[a-z]+(?:[_-][a-z]+)+")


def _secret_hits(src: _Source, node: ast.Assign | ast.AnnAssign) -> Iterator[Hit]:
    target: ast.expr
    value: ast.expr | None
    if isinstance(node, ast.AnnAssign):
        target, value = node.target, node.value
    else:
        if len(node.targets) != 1:
            return
        target, value = node.targets[0], node.value
    if not isinstance(target, ast.Name) or value is None:
        return
    if not (isinstance(value, ast.Constant) and isinstance(value.value, str)):
        return
    text = value.value
    if (not _SECRET_NAME.search(target.id) or _NOT_SECRET_NAME.search(target.id)
            or len(text) < 6 or " " in text or text.startswith(("<", "${", "{"))
            or (_SLUG.fullmatch(text) and _SECRET_NAME.search(text))):
        return

    def fix_secret() -> Fix | None:
        variable = target.id.upper()
        return Fix([src.replace(value, f'os.environ["{variable}"]')],
                   f"Reads the value from the {variable} environment variable instead. "
                   "Set that variable where the app runs, and change the old secret: it "
                   "remains in Git history.", ["import os"])
    yield Hit("py/secret", node.lineno, fix_secret)


def _default_hits(src: _Source,
                  function: ast.FunctionDef | ast.AsyncFunctionDef) -> Iterator[Hit]:
    arguments = function.args
    positional = arguments.posonlyargs + arguments.args
    pairs = list(zip(positional[len(positional) - len(arguments.defaults):],
                     arguments.defaults, strict=True))
    pairs += [(a, d) for a, d in zip(arguments.kwonlyargs, arguments.kw_defaults, strict=True) if d]
    for argument, default in pairs:
        if not isinstance(default, (ast.List, ast.Dict, ast.Set)):
            continue

        def fix_default(argument: ast.arg = argument,
                        default: ast.expr = default) -> Fix | None:
            body = function.body
            first = body[0]
            docstring = (isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant)
                         and isinstance(first.value.value, str))
            if docstring and len(body) > 1:
                first = body[1]
            line_start = src.starts[first.lineno - 1]
            indent = src.data[line_start:line_start + first.col_offset]
            indent_start = line_start
            if docstring and len(body) == 1:
                # Keep the docstring a docstring: the guard goes after it.
                indent_start = src.starts[first.end_lineno] \
                    if first.end_lineno is not None and first.end_lineno < len(src.starts) \
                    else len(src.data)
            if indent.strip() or getattr(first, "decorator_list", None):
                return None
            pad = indent.decode("utf-8")
            eol = "\r\n" if b"\r\n" in src.data else "\n"
            guard = (f"{pad}if {argument.arg} is None:{eol}"
                     f"{pad}    {argument.arg} = {src.text(default)}{eol}")
            return Fix([src.replace(default, "None"), (indent_start, indent_start, guard)],
                       "Creates a fresh value on every call instead of sharing one.")
        yield Hit("py/mutable-default", default.lineno, fix_default)


def _mark_uses(src: _Source, tree: ast.Module) -> set[int]:
    """Note the calls where a mechanical fix would break the surrounding code.

    Also returns the statement-level calls, collected in the same walk:
    this used to be a second full ast.walk per Python file.
    """
    statements: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Expr):
            statements.add(id(node.value))
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Call):
            src.used_as_object.add(id(node.func))
        elif isinstance(node, ast.Attribute) and isinstance(node.value, ast.Call):
            src.used_as_object.add(id(node.value))
        elif (isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef))
                and _WEAK_NAME.search(node.name)):
            src.implements_weak_hash.update(
                id(inner) for inner in ast.walk(node) if isinstance(inner, ast.Call))
    return statements


def _bind(scope: _Scope, target: ast.AST, state: str) -> None:
    if isinstance(target, ast.Name):
        scope.shadowed.add(target.id)
        scope.aliases.pop(target.id, None)
        scope.tainted.discard(target.id)
        scope.local.discard(target.id)
        scope.clean.discard(target.id)
        if state == "tainted":
            scope.tainted.add(target.id)
        elif state == "local":
            scope.local.add(target.id)
        elif state == "clean":
            scope.clean.add(target.id)
    elif isinstance(target, (ast.Tuple, ast.List)):
        for element in target.elts:
            _bind(scope, element, state)
    elif isinstance(target, ast.Starred):
        _bind(scope, target.value, state)


def _visit(src: _Source, node: ast.AST, scope: _Scope,
           statements: set[int]) -> Iterator[Hit]:
    """Walk in execution order so imports, shadowing and taint stay current."""
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        for decorator in node.decorator_list:
            yield from _visit(src, decorator, scope, statements)
        for default in node.args.defaults + [d for d in node.args.kw_defaults if d]:
            yield from _visit(src, default, scope, statements)
        yield from _default_hits(src, node)
        _bind(scope, ast.Name(id=node.name), "clean")
        inner = scope.child()
        arguments = node.args
        for argument in (arguments.posonlyargs + arguments.args + arguments.kwonlyargs
                         + [a for a in (arguments.vararg, arguments.kwarg) if a]):
            _bind(inner, ast.Name(id=argument.arg), "unknown")
        for statement in node.body:
            yield from _visit(src, statement, inner, statements)
        return
    if isinstance(node, ast.ClassDef):
        for part in node.decorator_list + node.bases:
            yield from _visit(src, part, scope, statements)
        _bind(scope, ast.Name(id=node.name), "clean")
        inner = scope.child()
        for statement in node.body:
            yield from _visit(src, statement, inner, statements)
        return
    if isinstance(node, ast.Import):
        for alias in node.names:
            local = alias.asname or alias.name.split(".")[0]
            scope.aliases[local] = alias.name if alias.asname else local
            scope.shadowed.discard(local)
            scope.imported.add(alias.name.split(".")[0])
        return
    if isinstance(node, ast.ImportFrom):
        if node.module:
            scope.imported.add(node.module.split(".")[0])
            for alias in node.names:
                if alias.name != "*":
                    local = alias.asname or alias.name
                    scope.aliases[local] = f"{node.module}.{alias.name}"
                    scope.shadowed.discard(local)
        return
    if isinstance(node, (ast.Assign, ast.AnnAssign)):
        value = node.value
        if value is not None:
            yield from _visit(src, value, scope, statements)
            yield from _secret_hits(src, node)
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            state = _taint(scope, value)
            resolved = (_resolve(scope, dotted_name(value.func))
                        if isinstance(value, ast.Call) else "")
            for target in targets:
                if isinstance(target, ast.Name):
                    for nested in ast.walk(value):
                        if isinstance(nested, ast.Call):
                            yield from _weak_random(
                                src, nested,
                                _resolve(scope, dotted_name(nested.func)),
                                statements, scope, target.id)
                    if resolved in {"flask.Flask", "Flask"}:
                        scope.flask_apps.add(target.id)
                    if resolved in {"requests.Session", "httpx.Client",
                                    "httpx.AsyncClient"}:
                        scope.sessions.add(target.id)
                _bind(scope, target, state)
        return
    if isinstance(node, ast.AugAssign):
        yield from _visit(src, node.value, scope, statements)
        state = _taint(scope, node.value)
        if isinstance(node.target, ast.Name) and state in {"tainted", "local"}:
            getattr(scope, state).add(node.target.id)
            scope.clean.discard(node.target.id)
        return
    if isinstance(node, (ast.For, ast.AsyncFor)):
        yield from _visit(src, node.iter, scope, statements)
        _bind(scope, node.target, _taint(scope, node.iter))
        for statement in node.body + node.orelse:
            yield from _visit(src, statement, scope, statements)
        return
    if isinstance(node, (ast.With, ast.AsyncWith)):
        for item in node.items:
            yield from _visit(src, item.context_expr, scope, statements)
            if item.optional_vars is not None:
                _bind(scope, item.optional_vars, _taint(scope, item.context_expr))
        for statement in node.body:
            yield from _visit(src, statement, scope, statements)
        return
    if isinstance(node, ast.ExceptHandler):
        if node.type is None:
            def fix_except(node: ast.ExceptHandler = node) -> Fix | None:
                start = src.offset(node.lineno, node.col_offset)
                return Fix([(start, start + len("except"), "except Exception")],
                           "Catches errors but lets Ctrl+C and shutdown through.")
            yield Hit("py/bare-except", node.lineno, fix_except)
        if node.name:
            _bind(scope, ast.Name(id=node.name), "unknown")
        for statement in node.body:
            yield from _visit(src, statement, scope, statements)
        return
    if isinstance(node, ast.Call):
        name = _resolve(scope, dotted_name(node.func))
        if name:
            for rule in _CALL_RULES:
                yield from rule(src, node, name, statements, scope)
        for child in ast.iter_child_nodes(node):
            yield from _visit(src, child, scope, statements)
        return
    for child in ast.iter_child_nodes(node):
        yield from _visit(src, child, scope, statements)


def _python_hits(data: bytes) -> Iterator[Hit]:
    try:
        tree = ast.parse(data)
    except (SyntaxError, ValueError, RecursionError):
        return
    src = _Source(data)
    try:
        statement_calls = _mark_uses(src, tree)
        yield from _visit(src, tree, _Scope(), statement_calls)
    except RecursionError:
        return  # pathologically nested file: line rules still reported

_JAVA_HASH = re.compile(rb'MessageDigest\.getInstance\(\s*"(MD5|SHA-?1)"')
_JAVA_EXEC = re.compile(rb"Runtime\.getRuntime\(\)\.exec\(")


def _blank_java_comments(data: bytes) -> bytes:
    """Same bytes with // and /* */ comments blanked, offsets preserved.

    String and char literals are left alone, so a comment marker inside one
    does not blank the rest of the line.
    """
    out = bytearray(data)
    index, state = 0, ""
    while index < len(data):
        pair = data[index:index + 2]
        if state in {'"', "'"}:
            if data[index:index + 1] == b"\\" and state == '"':
                index += 2
                continue
            if data[index] == ord(state):
                state = ""
            index += 1
        elif state == "line":
            if data[index] == 0x0A:
                state = ""
            else:
                out[index] = 0x20
            index += 1
        elif state == "block":
            if pair == b"*/":
                out[index:index + 2] = b"  "
                index += 2
                state = ""
            else:
                if data[index] != 0x0A:
                    out[index] = 0x20
                index += 1
        elif pair in {b"//", b"/*"}:
            out[index:index + 2] = b"  "
            state = "line" if pair == b"//" else "block"
            index += 2
        else:
            if data[index] in {0x22, 0x27}:
                state = chr(data[index])
            index += 1
    return bytes(out)


def _line_hits(data: bytes, suffix: str) -> Iterator[Hit]:
    offset = 0
    visible_lines = (_blank_java_comments(data) if suffix == ".java" else data).split(b"\n")
    for number, line in enumerate(data.split(b"\n"), 1):
        if KNOWN_KEY.search(line.decode("utf-8", "replace")):
            yield Hit("any/leaked-key", number)
        if suffix == ".java":
            visible = visible_lines[number - 1]
            match = _JAVA_HASH.search(visible)
            if match:
                def fix_hash(match: re.Match[bytes] = match, base: int = offset) -> Fix | None:
                    return Fix([(base + match.start(1), base + match.end(1), "SHA-256")],
                               "SHA-256 is collision resistant. Digests change, so migrate "
                               "any stored values.")
                yield Hit("java/weak-hash", number, fix_hash)
            if _JAVA_EXEC.search(visible):
                yield Hit("java/exec", number)
        offset += len(line) + 1


def analyze(path: str, data: bytes) -> list[Hit]:
    """All built-in findings in one file, ordered by line."""
    suffix = "." + path.rsplit(".", 1)[-1].lower()
    hits = list(_line_hits(data, suffix))
    if suffix == ".py":
        hits += _python_hits(data)
    return sorted(hits, key=lambda hit: (hit.line, hit.rule))


def _register_extra_rules() -> None:
    """Merge the web/infra/agent rule packs into RULES and analyze().

    Imported here, at the end, because those modules import Hit/Fix from
    this one. analyze() is wrapped so every caller (project scan, patch
    re-scan, benchmarks) sees the full rule set.
    """
    from .rules_agent import RULES_AGENT, analyze_agent
    from .rules_infra import RULES_INFRA, analyze_infra
    from .rules_more import RULES_MORE, analyze_more
    from .rules_web import RULES_WEB, analyze_web

    for pack in (RULES_WEB, RULES_INFRA, RULES_AGENT, RULES_MORE):
        overlap = set(pack) & set(RULES)
        if overlap:  # pragma: no cover - guard against id collisions
            raise RuntimeError(f"duplicate rule ids: {sorted(overlap)}")
        RULES.update(pack)

    base_analyze = analyze

    def analyze_all(path: str, data: bytes) -> list[Hit]:
        hits: list[Hit] = []
        for pack in (base_analyze, analyze_web, analyze_infra,
                     analyze_agent, analyze_more):
            try:
                hits += pack(path, data)
            except RecursionError:
                continue  # one pack choking on nesting must not lose the rest
        # Explicit suppression: `codeguardian:ignore=<rule-id>` on the same
        # line, for fixtures and reviewed exceptions. No blanket ignores.
        # The byte check first: almost no file carries a suppression, and
        # decoding + splitting every file just to look for one is waste.
        if b"codeguardian:ignore=" in data:
            lines = data.decode("utf-8", "replace").split("\n")
            hits = [h for h in hits if not (
                1 <= h.line <= len(lines)
                and f"codeguardian:ignore={h.rule}" in lines[h.line - 1])]
        # One finding per rule and line; keep the first (base rules win,
        # they carry the most specific fix).
        # A literal secret that is also a known key format is one finding.
        secret_lines = {h.line for h in hits if h.rule == "infra/secret-literal"}
        # java/command-injection is the specific form of java/exec.
        command_lines = {h.line for h in hits if h.rule == "java/command-injection"}
        hits = [h for h in hits
                if not (h.rule == "java/exec" and h.line in command_lines)]
        hits = [h for h in hits
                if not (h.rule == "any/leaked-key" and h.line in secret_lines)]
        seen: set[tuple[str, int]] = set()
        unique = []
        for hit in sorted(hits, key=lambda h: (h.line, h.rule)):
            if (hit.rule, hit.line) not in seen:
                seen.add((hit.rule, hit.line))
                unique.append(hit)
        return unique

    globals()["analyze"] = analyze_all


_register_extra_rules()
