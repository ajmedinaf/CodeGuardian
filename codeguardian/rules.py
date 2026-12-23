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

    def span(self, node: ast.AST) -> tuple[int, int]:
        return (self.offset(node.lineno, node.col_offset),
                self.offset(node.end_lineno, node.end_col_offset))

    def text(self, node: ast.AST) -> str:
        start, end = self.span(node)
        return self.data[start:end].decode("utf-8")

    def replace(self, node: ast.AST, new: str) -> tuple[int, int, str]:
        return (*self.span(node), new)


def _dotted(node: ast.AST) -> str:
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


def _eval(src: _Source, call: ast.Call, name: str, statements: set[int]) -> Iterator[Hit]:
    if name != "eval":
        return

    def fix():
        # A literal cannot be run, called or dotted, so those uses need a rewrite by hand.
        if (len(call.args) != 1 or call.keywords or id(call) in statements
                or id(call) in src.used_as_object):
            return None
        return Fix([src.replace(call.func, "ast.literal_eval")],
                   "ast.literal_eval only reads plain values (numbers, strings, lists, "
                   "dicts). It cannot call functions. Expressions such as 2*3 will now "
                   "be rejected.", ["import ast"])
    yield Hit("py/eval", call.lineno, fix)


def _os_system(src: _Source, call: ast.Call, name: str, statements: set[int]) -> Iterator[Hit]:
    if name != "os.system":
        return

    def fix():
        words = _plain_command(call.args[0]) if len(call.args) == 1 else None
        # Only when the return value is unused: run() returns a different type.
        if words is None or id(call) not in statements:
            return None
        return Fix([src.replace(call, f"subprocess.run({words!r}, check=False)")],
                   "Runs the program directly with a list of arguments, so no shell "
                   "interprets the text.", ["import subprocess"])
    yield Hit("py/os-system", call.lineno, fix)


def _shell_true(src: _Source, call: ast.Call, name: str, statements: set[int]) -> Iterator[Hit]:
    shell = _keyword(call, "shell")
    if not (name.startswith("subprocess.") and shell and _is_constant(shell.value, True)):
        return

    def fix():
        words = _plain_command(call.args[0]) if call.args else None
        if words is None:
            return None
        return Fix([src.replace(call.args[0], repr(words)), src.replace(shell.value, "False")],
                   "Passes the arguments as a list and turns the shell off.")
    yield Hit("py/shell-true", call.lineno, fix)


def _yaml_load(src: _Source, call: ast.Call, name: str, statements: set[int]) -> Iterator[Hit]:
    if name != "yaml.load":
        return
    args = call.args
    loader = _keyword(call, "Loader")
    chosen = loader.value if loader else next(iter(args[1:]), None)
    if chosen is not None and "Safe" in _dotted(chosen):
        return

    def fix():
        if len(args) != 1 or any(k.arg != "Loader" for k in call.keywords):
            return None
        return Fix([src.replace(call, f"yaml.safe_load({src.text(args[0])})")],
                   "safe_load builds only plain data, never Python objects.")
    yield Hit("py/yaml-load", call.lineno, fix)


def _pickle(src: _Source, call: ast.Call, name: str, statements: set[int]) -> Iterator[Hit]:
    if name in {"pickle.loads", "pickle.load"}:
        yield Hit("py/pickle", call.lineno)


_WEAK_NAME = re.compile(r"(?i)md5|sha_?1(?!\d)")


def _weak_hash(src: _Source, call: ast.Call, name: str, statements: set[int]) -> Iterator[Hit]:
    opt_out = _keyword(call, "usedforsecurity")
    if name not in {"hashlib.md5", "hashlib.sha1"}:
        return
    if opt_out and _is_constant(opt_out.value, False):
        return

    def fix():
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
        return query.right.elts if isinstance(query.right, ast.Tuple) else [query.right]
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


def _built_from_values(query: ast.expr) -> bool:
    """True when something that is not visibly quoted ends up inside the query."""
    return any(
        not (isinstance(value, ast.Call)
             and _dotted(value.func).rsplit(".", 1)[-1] in _QUOTERS)
        for value in _interpolated(query))


def _sql(src: _Source, call: ast.Call, name: str, statements: set[int]) -> Iterator[Hit]:
    method = call.func.attr if isinstance(call.func, ast.Attribute) else ""
    if method in {"execute", "executemany"} and call.args and _built_from_values(call.args[0]):
        yield Hit("py/sql-injection", call.lineno)


def _tls_off(src: _Source, call: ast.Call, name: str, statements: set[int]) -> Iterator[Hit]:
    verify = _keyword(call, "verify")
    client = name.split(".")[0] in {"requests", "httpx", "session", "client"}
    if not (client and verify and _is_constant(verify.value, False)):
        return

    def fix():
        start, end = src.span(verify)
        head = src.data[:start].rstrip()
        if not head.endswith(b","):
            return None
        return Fix([(len(head) - 1, end, "")],
                   "Certificate checking is on by default, so the option is removed.")
    yield Hit("py/tls-off", verify.value.lineno, fix)


def _debug_on(src: _Source, call: ast.Call, name: str, statements: set[int]) -> Iterator[Hit]:
    debug = _keyword(call, "debug")
    if not (name.endswith(".run") and debug and _is_constant(debug.value, True)):
        return

    def fix():
        return Fix([src.replace(debug.value, "False")], "Turns the interactive debugger off.")
    yield Hit("py/debug-on", debug.value.lineno, fix)


_CALL_RULES = (_eval, _os_system, _shell_true, _yaml_load, _pickle, _weak_hash, _sql,
               _tls_off, _debug_on)


_SECRET_NAME = re.compile(r"(?i)(password|passwd|secret|token|api_?key|private_?key)")
_NOT_SECRET_NAME = re.compile(r"(?i)(url|path|file|name|field|header|env|regex|pattern|prompt"
                              r"|prefix|suffix)$")
# "set-password" or "_password_reset_token" names a route or a key; it is not a secret.
_SLUG = re.compile(r"_?[a-z]+(?:[_-][a-z]+)+")


def _secret_hits(src: _Source, node: ast.Assign) -> Iterator[Hit]:
    target, value = node.targets[0], node.value
    if len(node.targets) != 1 or not isinstance(target, ast.Name):
        return
    if not (isinstance(value, ast.Constant) and isinstance(value.value, str)):
        return
    text = value.value
    if (not _SECRET_NAME.search(target.id) or _NOT_SECRET_NAME.search(target.id)
            or len(text) < 6 or " " in text or text.startswith(("<", "${", "{"))
            or (_SLUG.fullmatch(text) and _SECRET_NAME.search(text))):
        return

    def fix_secret():
        variable = target.id.upper()
        return Fix([src.replace(value, f'os.environ["{variable}"]')],
                   f"Reads the value from the {variable} environment variable instead. "
                   "Set that variable where the app runs, and change the old secret: it "
                   "remains in Git history.", ["import os"])
    yield Hit("py/secret", node.lineno, fix_secret)


def _default_hits(src: _Source, function: ast.FunctionDef) -> Iterator[Hit]:
    arguments = function.args
    positional = arguments.posonlyargs + arguments.args
    pairs = list(zip(positional[len(positional) - len(arguments.defaults):],
                     arguments.defaults, strict=True))
    pairs += [(a, d) for a, d in zip(arguments.kwonlyargs, arguments.kw_defaults, strict=True) if d]
    for argument, default in pairs:
        if not isinstance(default, (ast.List, ast.Dict, ast.Set)):
            continue

        def fix_default(argument=argument, default=default):
            body = function.body
            first = body[0]
            if (isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant)
                    and isinstance(first.value.value, str) and len(body) > 1):
                first = body[1]
            indent_start = src.starts[first.lineno - 1]
            indent = src.data[indent_start:indent_start + first.col_offset]
            if indent.strip() or getattr(first, "decorator_list", None):
                return None
            pad = indent.decode("utf-8")
            eol = "\r\n" if b"\r\n" in src.data else "\n"
            guard = (f"{pad}if {argument.arg} is None:{eol}"
                     f"{pad}    {argument.arg} = {src.text(default)}{eol}")
            return Fix([src.replace(default, "None"), (indent_start, indent_start, guard)],
                       "Creates a fresh value on every call instead of sharing one.")
        yield Hit("py/mutable-default", default.lineno, fix_default)


def _mark_uses(src: _Source, tree: ast.Module) -> None:
    """Note the calls where a mechanical fix would break the surrounding code."""
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Call):
            src.used_as_object.add(id(node.func))
        elif isinstance(node, ast.Attribute) and isinstance(node.value, ast.Call):
            src.used_as_object.add(id(node.value))
        elif (isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef))
                and _WEAK_NAME.search(node.name)):
            src.implements_weak_hash.update(
                id(inner) for inner in ast.walk(node) if isinstance(inner, ast.Call))


def _python_hits(data: bytes) -> Iterator[Hit]:
    try:
        tree = ast.parse(data)
    except (SyntaxError, ValueError, RecursionError):
        return
    src = _Source(data)
    statement_calls = {id(n.value) for n in ast.walk(tree) if isinstance(n, ast.Expr)}
    _mark_uses(src, tree)
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            name = _dotted(node.func)
            for rule in _CALL_RULES:
                yield from rule(src, node, name, statement_calls)
        elif isinstance(node, ast.Assign):
            yield from _secret_hits(src, node)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            yield from _default_hits(src, node)
        elif isinstance(node, ast.ExceptHandler) and node.type is None:
            def fix_except(node=node):
                start = src.offset(node.lineno, node.col_offset)
                return Fix([(start, start + len("except"), "except Exception")],
                           "Catches errors but lets Ctrl+C and shutdown through.")
            yield Hit("py/bare-except", node.lineno, fix_except)


_JAVA_HASH = re.compile(rb'MessageDigest\.getInstance\(\s*"(MD5|SHA-?1)"')
_JAVA_EXEC = re.compile(rb"Runtime\.getRuntime\(\)\.exec\(")


def _line_hits(data: bytes, suffix: str) -> Iterator[Hit]:
    offset, in_comment = 0, False
    for number, line in enumerate(data.split(b"\n"), 1):
        stripped = line.strip()
        if KNOWN_KEY.search(line.decode("utf-8")):
            yield Hit("any/leaked-key", number)
        if suffix == ".java" and not in_comment and not stripped.startswith((b"//", b"*")):
            match = _JAVA_HASH.search(line)
            if match:
                def fix_hash(match=match, base=offset):
                    return Fix([(base + match.start(1), base + match.end(1), "SHA-256")],
                               "SHA-256 is collision resistant. Digests change, so migrate "
                               "any stored values.")
                yield Hit("java/weak-hash", number, fix_hash)
            if _JAVA_EXEC.search(line):
                yield Hit("java/exec", number)
        if suffix == ".java":
            if b"/*" in line and b"*/" not in line.split(b"/*", 1)[1]:
                in_comment = True
            elif b"*/" in line:
                in_comment = False
        offset += len(line) + 1


def analyze(path: str, data: bytes) -> list[Hit]:
    """All built-in findings in one file, ordered by line."""
    suffix = "." + path.rsplit(".", 1)[-1].lower()
    hits = list(_line_hits(data, suffix))
    if suffix == ".py":
        hits += _python_hits(data)
    return sorted(hits, key=lambda hit: (hit.line, hit.rule))
