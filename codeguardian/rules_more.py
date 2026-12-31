"""Second wave of rules: C#, more Java/Python, typosquatting, GitLab CI.

Companion to rules.py / rules_web.py / rules_infra.py; ids here never reuse
theirs (checked: ``java/weak-hash``, ``java/exec``, ``py/debug-on`` and
``py/path-traversal`` for ``open()`` already exist, so they are not repeated;
GitLab CI is not dispatched by rules_infra at all, hence the ``gitlab/*``
ids). Same precision-first approach as rules_web: comments and string
contents are masked (interpolations stay visible), a small intra-file taint
pass tracks request-shaped sources through plain variables, and most sinks
fire only on tainted or visibly built-from-parts values. Python uses its AST.

``analyze_more(path, data)`` is the entry point; integration into
``rules.analyze`` (and merging RULES_MORE into RULES) happens elsewhere.
"""

from __future__ import annotations

import ast
import json
import re
from collections.abc import Callable

from .rules import Fix, Hit, dotted_name, unique_hits
from .textscan import ScannedFile, blank

# rule id -> (severity, title, why it matters); same shape as rules.RULES.
RULES_MORE: dict[str, tuple[str, str, str]] = {
    # --- C# ---
    "cs/unsafe-deserialize": ("high", "Unsafe deserialization (BinaryFormatter / XmlSerializer)",
                              "A crafted payload can instantiate arbitrary types and run code."),
    "cs/xxe": ("high", "XML parser resolves DTDs (DtdProcessing.Parse)",
               "A crafted XML file can read local files or reach internal services."),
    "cs/sql-injection": ("high", "SQL command built from strings",
                         "A crafted value can read or destroy your database."),
    "cs/command-injection": ("high", "Process started with user input",
                             "Shell or argument injection can run unintended commands."),
    "cs/weak-crypto": ("medium", "Broken hash or cipher (MD5 / SHA-1 / DES / RC2)",
                       "These are practically breakable; use SHA-256 and AES-GCM."),
    "cs/weak-random": ("medium", "System.Random used for a secret",
                       "Random is predictable; tokens need RandomNumberGenerator."),
    "cs/tls-off": ("high", "Certificate validation always succeeds",
                   "Anyone on the network can impersonate the server."),
    "cs/type-name-handling": ("high", "Newtonsoft TypeNameHandling All/Auto",
                              "The payload chooses the type to instantiate: classic RCE gadget."),
    "cs/html-raw": ("high", "Html.Raw bypasses Razor encoding",
                    "Markup in the value is written to the page unescaped."),
    "cs/open-redirect": ("medium", "Redirect to a user-controlled URL",
                         "Attackers can bounce victims from your trusted domain to a "
                         "phishing site."),
    # --- Java (beyond java/weak-hash and java/exec in rules.py) ---
    "java/unsafe-deserialize": ("high", "readObject() on an ObjectInputStream",
                                "A crafted stream can instantiate classes and run gadget code."),
    "java/xxe": ("high", "XML factory without DOCTYPE hardening",
                 "A crafted XML file can read local files or reach internal services."),
    "java/command-injection": ("high", "Process started with built-up command text",
                               "Unvalidated input can run unintended commands."),
    "java/weak-cipher": ("medium", "Broken cipher (DES / ECB mode / RC4)",
                         "DES and RC4 are breakable and ECB leaks plaintext patterns; "
                         "use AES-GCM."),
    "java/weak-random": ("medium", "java.util.Random used for a secret",
                         "Random is predictable; tokens need SecureRandom."),
    "java/tls-off": ("high", "Hostname verifier / trust manager accepts everything",
                     "Anyone on the network can impersonate the server."),
    "java/sql-injection": ("high", "SQL statement built from strings",
                           "A crafted value can read or destroy your database."),
    "java/path-traversal": ("high", "File path built from user input",
                            "A crafted ../ path can read files outside the folder."),
    # --- Python (beyond rules.py / rules_web.py) ---
    "py/open-redirect": ("medium", "Redirect to a user-controlled URL",
                         "Attackers can bounce victims from your trusted domain to a "
                         "phishing site."),
    "py/mark-safe": ("high", "User input marked as safe HTML",
                     "mark_safe/Markup/format_html skip escaping, so markup runs as script."),
    "py/send-file-traversal": ("high", "send_file() path built from user input",
                               "A crafted ../ path can read files outside the folder."),
    "py/cookie-secure-off": ("medium", "Session/CSRF cookie Secure flag explicitly off",
                             "The cookie can leak over plain HTTP and be replayed."),
    "py/cors-credentials": ("medium", "CORS allows any origin with credentials (Django)",
                            "Any website can call the API with the visitor's credentials."),
    # --- Supply chain ---
    "supply/typosquatting": ("medium", "Dependency name one edit from a popular package",
                             "Typosquatted packages run attacker code at install time."),
    # --- GitLab CI (rules_infra only dispatches GitHub workflows) ---
    "gitlab/script-injection": ("high", "Untrusted commit/MR text unquoted in a script",
                                "A crafted commit message or MR title can run commands "
                                "in the pipeline."),
    "gitlab/unpinned-image": ("medium", "CI image without a specific tag",
                              "The image contents change under you between pipelines."),
    "gitlab/curl-pipe-shell": ("high", "Remote script piped straight into an interpreter",
                               "Whatever the server returns runs immediately, unverified."),
}


# --------------------------------------------------------------------------
# Masking for C#/Java: blank comments and string contents, offsets preserved.
# `plain` keeps string literals (rules that must read "DES" / "AES/ECB");
# `masked` blanks them but keeps C# interpolation holes visible.
# --------------------------------------------------------------------------

def _interp_holes(text: str, start: int, end: int) -> list[tuple[int, int]]:
    """{expr} spans inside a C# interpolated string body [start, end)."""
    spans, i = [], start
    while i < end:
        if text[i] == "{":
            if text.startswith("{{", i):
                i += 2
                continue
            depth, j = 1, i + 1
            while j < end and depth:
                if text[j] == "{":
                    depth += 1
                elif text[j] == "}":
                    depth -= 1
                j += 1
            spans.append((i, j))
            i = j
        else:
            i += 1
    return spans


def _views(text: str, lang: str) -> tuple[str, str]:
    plain, masked = list(text), list(text)
    n, i = len(text), 0
    while i < n:
        pair = text[i:i + 2]
        if pair == "//":
            end = text.find("\n", i)
            end = n if end < 0 else end
            blank(plain, i, end)
            blank(masked, i, end)
            i = end
            continue
        if pair == "/*":
            end = text.find("*/", i + 2)
            end = n if end < 0 else end + 2
            blank(plain, i, end)
            blank(masked, i, end)
            i = end
            continue
        c = text[i]
        # Java text block.
        if lang == "java" and text.startswith('"""', i):
            end = text.find('"""', i + 3)
            end = n if end < 0 else end + 3
            blank(masked, i + 3, max(i + 3, end - 3))
            i = end
            continue
        # C# verbatim / interpolated prefixes: @"", $"", $@"", @$"".
        prefix = ""
        if lang == "cs":
            m = re.match(r'[$@]{1,2}"', text[i:])
            if m and (i == 0 or not (text[i - 1].isalnum() or text[i - 1] in "_$@")):
                prefix = m.group(0)[:-1]
        if prefix or c in "\"'":
            quote_at = i + len(prefix)
            quote = text[quote_at]
            verbatim = "@" in prefix
            j = quote_at + 1
            while j < n:
                ch = text[j]
                if verbatim:
                    if ch == '"':
                        if text.startswith('""', j):
                            j += 2
                            continue
                        j += 1
                        break
                elif ch == "\\":
                    j += 2
                    continue
                elif ch == quote:
                    j += 1
                    break
                elif ch == "\n":
                    break  # unterminated: leave the rest alone
                j += 1
            keep = _interp_holes(text, quote_at + 1, max(quote_at + 1, j - 1)) \
                if "$" in prefix else []
            blank(masked, quote_at + 1, max(quote_at + 1, j - 1))
            for start, stop in keep:
                masked[start:stop] = text[start:stop]
            i = j
            continue
        i += 1
    return "".join(plain), "".join(masked)


class _File(ScannedFile):
    """Scanned file with this pack's masking (see _views above)."""

    def __init__(self, data: bytes, lang: str):
        super().__init__(data, lang, _views)


# --------------------------------------------------------------------------
# Shared taint over masked text.
# --------------------------------------------------------------------------

_IDENT = re.compile(r"[A-Za-z_]\w*")
_ASSIGN = re.compile(
    r"(?<![\w.])(?:var\s+|final\s+|String\s+|string\s+)?([A-Za-z_]\w*)\s*"
    r"(?<![=!<>+\-*/%&|^])=(?![=>])\s*([^;]+);", re.S)
_SECRET_NAME = re.compile(
    r"token|password|passwd|secret|otp|session|auth|verification|reset|"
    r"(?<![a-z])pin(?![a-z])", re.I)

_SOURCES = {
    "cs": re.compile(
        r"\bRequest\s*\.\s*(?:Query|Form|Headers|Cookies|QueryString|Params|"
        r"Path|Url|RawUrl|Body|InputStream)\b|\bHttpContext\s*\.\s*Request\b|"
        r"\.\s*(?:Query|Form)\s*\["),
    "java": re.compile(
        r"\.\s*(?:getParameter|getParameterValues|getParameterMap|getHeader|"
        r"getHeaders|getQueryString|getCookies|getRequestURI|getPathInfo)\s*\("),
}
_SANITIZERS = {
    "cs": ("HtmlEncode", "Html.Encode", "HtmlEncoder.Encode", "EscapeDataString", "int.Parse",
           "long.Parse", "Guid.Parse", "Convert.ToInt32", "Path.GetFileName"),
    "java": ("encodeForHTML", "escapeHtml", "escapeHtml4", "URLEncoder.encode",
             "Integer.parseInt", "Long.parseLong", "getFileName"),
}
_PARAM_ATTR = {
    "cs": re.compile(r"\[\s*From(?:Query|Form|Route|Header|Body)\b[^\]]*\]\s*"
                     r"(?:[\w<>\[\],? ]+?\s+)?([A-Za-z_]\w*)\s*[,)=]"),
    "java": re.compile(r"@(?:RequestParam|PathVariable|RequestHeader|"
                       r"RequestBody|CookieValue)\b(?:\([^)]*\))?\s+"
                       r"(?:final\s+)?[\w<>\[\],? ]+?\s+([A-Za-z_]\w*)\s*[,)=]"),
}


def _strip_calls(text: str, names: tuple[str, ...]) -> str:
    """Remove sanitizer calls (name + balanced parens) from masked text."""
    for name in names:
        while True:
            m = re.search(r"(?<![\w$])" + re.escape(name) + r"\s*\(", text)
            if not m:
                break
            depth, i = 0, m.end() - 1
            while i < len(text):
                if text[i] == "(":
                    depth += 1
                elif text[i] == ")":
                    depth -= 1
                    if depth == 0:
                        break
                i += 1
            start = m.start()
            if start > 0 and text[start - 1] == ".":
                # Method sanitizer: the receiver is the value being cleaned
                # (Paths.get(input).getFileName()), so drop it too.
                j, depth = start - 1, 0
                while j > 0:
                    c = text[j - 1]
                    if c in ")]}":
                        depth += 1
                    elif c in "([{":
                        if depth == 0:
                            break
                        depth -= 1
                    elif depth == 0 and not (c.isalnum() or c in "_$."):
                        break
                    j -= 1
                start = j
            text = text[:start] + " 0 " + text[i + 1:]
    return text


class _Taint:
    """Variables derived from request sources, plus string-built variables."""

    def __init__(self, f: _File):
        self.f = f
        self.tainted: set[str] = {m[1] for m in _PARAM_ATTR[f.lang].finditer(f.masked)}
        self.built: set[str] = set()  # assigned a concatenated/interpolated string
        # Variables visibly holding a safe value: numeric-typed, or assigned
        # through a sanitizer / a literal. Concatenating only those is fine.
        self.clean: set[str] = {m[1] for m in re.finditer(
            r"\b(?:int|long|double|float|decimal|bool|boolean|Integer|Long|"
            r"Double|Float|Boolean)\s+([A-Za-z_]\w*)\b", f.masked)}
        assigns = [(m[1], m[2]) for m in _ASSIGN.finditer(f.masked)]
        for name, rhs in assigns:
            if name not in self.tainted and not self.is_tainted(rhs) and (
                    _is_literal(rhs) or self._clean(rhs) != rhs):
                self.clean.add(name)
        for _ in range(4):  # propagate through plain assignments to a fixpoint
            changed = False
            for name, rhs in assigns:
                if name not in self.tainted and self.is_tainted(rhs):
                    self.tainted.add(name)
                    changed = True
                if name not in self.built and self._is_built(rhs) and \
                        not self._only_clean(rhs):
                    self.built.add(name)
                    changed = True
            if not changed:
                break

    def _clean(self, expr: str) -> str:
        return _strip_calls(expr, _SANITIZERS[self.f.lang])

    def is_tainted(self, expr: str) -> bool:
        expr = self._clean(expr)
        if _SOURCES[self.f.lang].search(expr):
            return True
        return any(name in self.tainted for name in _IDENT.findall(expr))

    def _is_built(self, expr: str) -> bool:
        """String concatenation/interpolation involving a non-literal part."""
        expr = self._clean(expr)
        if re.search(r'\$\s*@"|\$"|@\$"', expr) and "{" in expr:
            return True  # interpolated string with a hole (masked keeps holes)
        if re.search(r"\bstring\s*\.\s*(?:Format|Concat)\s*\(", expr) and \
                _IDENT.search(re.sub(r"\bstring\s*\.\s*(?:Format|Concat)\b", "", expr)):
            return True
        # "literal" + variable, or variable + "literal" (strings are blank).
        return bool(re.search(r'["\']\s*\+|\+[^+]*["\']', expr)
                    and _IDENT.search(re.sub(r'["\'][^"\']*["\']', "", expr)))

    def _only_clean(self, expr: str) -> bool:
        """Every variable in the expression is visibly safe (see `clean`)."""
        expr = re.sub(r'["\'][^"\']*["\']', "", self._clean(expr))
        names = [name for name in _IDENT.findall(expr)
                 if name not in {"string", "String", "Format", "Concat", "true",
                                 "false", "null"}]
        return bool(names) and all(name in self.clean for name in names)

    def risky(self, expr: str) -> bool:
        """Tainted, or built from parts (concatenation/interpolation)."""
        if self.is_tainted(expr):
            return True
        if self._only_clean(expr):
            return False
        if self._is_built(expr):
            return True
        return any(name in self.built for name in _IDENT.findall(self._clean(expr)))


def _random_vars(masked: str) -> set[str]:
    """Names holding a System.Random / java.util.Random instance."""
    names = {m[1] for m in re.finditer(
        r"(?<![\w.])([A-Za-z_]\w*)\s*=(?![=>])\s*new\s+Random\s*\(", masked)}
    names |= {m[1] for m in re.finditer(r"\bRandom\s+([A-Za-z_]\w*)\b", masked)}
    return names - {"Random"}


def _uses_random_var(expr: str, rand_vars: set[str], method: str) -> bool:
    return any(re.search(r"\b" + re.escape(name) + r"\s*\.\s*" + method,
                         expr) for name in rand_vars)


def _is_literal(masked_arg: str) -> bool:
    arg = masked_arg.strip()
    if not arg:
        return True
    if re.fullmatch(r"(['\"])(?:(?!\1).)*\1", arg, re.S):
        return True
    return bool(re.fullmatch(r"-?\d[\d_.xXa-fA-F]*[a-zA-Z]*|true|false|null", arg))


# --------------------------------------------------------------------------
# C#
# --------------------------------------------------------------------------

def _analyze_cs(f: _File) -> None:
    taint = _Taint(f)
    masked, plain = f.masked, f.plain

    # Deserialization: BinaryFormatter & friends on anything non-literal;
    # XmlSerializer only when the stream/value is request-derived.
    for m, args, _ in f.calls(r"\.\s*Deserialize"):
        before = masked[max(0, m.start() - 200):m.start()]
        arg = f.arg(args[0]) if args else ""
        if re.search(r"\b(?:BinaryFormatter|LosFormatter|ObjectStateFormatter|"
                     r"NetDataContractSerializer|SoapFormatter)\b", before) or \
                re.search(r"\b\w*(?:binary|los|soap)\w*formatter\w*\s*$", before, re.I):
            if not _is_literal(arg):
                f.add("cs/unsafe-deserialize", m.start())
        elif "XmlSerializer" in before or re.search(r"\b\w*serializer\w*\s*$", before, re.I):
            if taint.is_tainted(arg):
                f.add("cs/unsafe-deserialize", m.start())
    # XXE: DTD processing explicitly on, or an XmlUrlResolver attached.
    for m in re.finditer(r"\bDtdProcessing\s*\.\s*Parse\b", masked):
        f.add("cs/xxe", m.start())
    for m in re.finditer(r"\.\s*XmlResolver\s*=\s*new\s+XmlUrlResolver\s*\(", masked):
        f.add("cs/xxe", m.start())

    # SQL: SqlCommand / CommandText / ExecuteSqlRaw with a built string.
    for m, args, _ in f.calls(r"\bnew\s+(?:SqlCommand|SqlDataAdapter|OleDbCommand|"
                           r"OdbcCommand|MySqlCommand|NpgsqlCommand|SqliteCommand)"):
        if args and taint.risky(f.arg(args[0])):
            f.add("cs/sql-injection", m.start())
    for m in re.finditer(r"\.\s*CommandText\s*=(?![=])\s*([^;]+);", masked, re.S):
        if taint.risky(m[1]):
            f.add("cs/sql-injection", m.start())
    for m, args, _ in f.calls(r"\.\s*(?:ExecuteSqlRaw|FromSqlRaw|ExecuteSqlCommand)"):
        if args and taint.risky(f.arg(args[0])):
            f.add("cs/sql-injection", m.start())

    # Process.Start / ProcessStartInfo with tainted or built values.
    for m, args, _ in f.calls(r"\bProcess\s*\.\s*Start"):
        if any(taint.risky(f.arg(span)) for span in args):
            f.add("cs/command-injection", m.start())
    for m in re.finditer(r"\.\s*(?:Arguments|FileName)\s*=(?![=])\s*([^;]+);",
                         masked, re.S):
        if "ProcessStartInfo" in masked[max(0, m.start() - 300):m.start()] and \
                taint.risky(m[1]):
            f.add("cs/command-injection", m.start())

    # Weak crypto.
    for m in re.finditer(r"\b(?:MD5|SHA1|DES|RC2|TripleDES)"
                         r"(?:CryptoServiceProvider)?\s*\.\s*Create\s*\("
                         r"|\bnew\s+(?:MD5|SHA1|DES|RC2|TripleDES)"
                         r"CryptoServiceProvider\s*\(", masked):
        f.add("cs/weak-crypto", m.start())
    for m in re.finditer(r'\b(?:HashAlgorithm|SymmetricAlgorithm)\s*\.\s*Create'
                         r'\s*\(\s*"(?:MD5|SHA-?1|DES|RC2)"', plain):
        f.add("cs/weak-crypto", m.start())

    # Weak random for a secret-named value.
    rand_vars = _random_vars(masked)
    for m in re.finditer(r"(?<![\w.])([A-Za-z_]\w*)\s*=(?![=>])\s*([^;]+);", masked, re.S):
        if _SECRET_NAME.search(m[1]) and (re.search(
                r"\bnew\s+Random\s*\(|\bRandom\s*\.\s*Shared\b|\brandom\s*\.\s*Next",
                m[2], re.I) or _uses_random_var(m[2], rand_vars, "Next")):
            f.add("cs/weak-random", m.start())
    for m in re.finditer(r"\bnew\s+Random\s*\(\s*\)\s*\.\s*Next\w*\s*\(", masked):
        start, end = f.statement(m.start())
        if _SECRET_NAME.search(f.masked[start:end]):
            f.add("cs/weak-random", m.start())

    # TLS validation that always succeeds.
    for m in re.finditer(r"\b(?:ServerCertificateValidationCallback|"
                         r"RemoteCertificateValidationCallback)\b[^;]*?=>\s*true\b",
                         masked, re.S):
        f.add("cs/tls-off", m.start())
    for m in re.finditer(r"\bDangerousAcceptAnyServerCertificateValidator\b", masked):
        f.add("cs/tls-off", m.start())

    # Newtonsoft type-name handling.
    for m in re.finditer(r"\bTypeNameHandling\s*=(?![=])\s*TypeNameHandling\s*\.\s*"
                         r"(?:All|Auto)\b", masked):
        f.add("cs/type-name-handling", m.start())

    # Html.Raw with a variable (tainted: high confidence; unknown: medium).
    for m, args, _ in f.calls(r"\bHtml\s*\.\s*Raw"):
        if not args:
            continue
        arg = f.arg(args[0])
        if _is_literal(arg) or not _IDENT.search(taint._clean(arg)):
            continue
        if taint.is_tainted(arg):
            f.add("cs/html-raw", m.start())
        else:
            f.add("cs/html-raw", m.start(), "medium", "medium")

    # Open redirect: tainted target only (LocalRedirect is safe by design).
    for m, args, _ in f.calls(r"(?<![\w.])(?:Redirect|RedirectPermanent)\b"
                           r"|\.\s*Redirect\b"):
        if "LocalRedirect" in masked[max(0, m.start() - 16):m.start() + 16]:
            continue
        if args and taint.is_tainted(f.arg(args[0])):
            f.add("cs/open-redirect", m.start())


# --------------------------------------------------------------------------
# Java
# --------------------------------------------------------------------------

_JAVA_XXE_SAFE = re.compile(
    r"disallow-doctype-decl|external-general-entities|external-parameter-entities|"
    r"setXIncludeAware\s*\(\s*false|setExpandEntityReferences\s*\(\s*false"
    )


def _analyze_java(f: _File) -> None:
    taint = _Taint(f)
    masked, plain = f.masked, f.plain

    # Native deserialization: empty-arg readObject() (a method *definition*
    # has a parameter and no receiver dot, so it never matches).
    for m in re.finditer(r"\.\s*readObject\s*\(\s*\)", masked):
        before = masked[max(0, m.start() - 300):m.start()]
        if re.search(r"\b(?:ObjectInputStream|XMLDecoder)\b", before) or \
                re.search(r"\b\w*(?:ois|input|decoder|stream)\w*\s*$", before, re.I):
            f.add("java/unsafe-deserialize", m.start())
    # XXE: factory created and no hardening feature anywhere in the file.
    if not _JAVA_XXE_SAFE.search(plain):
        for m in re.finditer(r"\b(?:DocumentBuilderFactory|SAXParserFactory|"
                             r"XMLReaderFactory)\s*\.\s*newInstance\s*\(", masked):
            f.add("java/xxe", m.start())

    # Command injection: ProcessBuilder / Runtime.exec with built or tainted
    # text. (Plain Runtime.exec("ls") is java/exec in rules.py, not repeated.)
    for m, args, _ in f.calls(r"\bnew\s+ProcessBuilder"):
        if any(taint.risky(f.arg(span)) for span in args):
            f.add("java/command-injection", m.start())
    for m, args, _ in f.calls(r"\.\s*exec"):
        if args and taint.risky(f.arg(args[0])):
            f.add("java/command-injection", m.start())

    # Weak cipher from the transformation string.
    for m in re.finditer(r'\bCipher\s*\.\s*getInstance\s*\(\s*"'
                         r'(?:DES|DESede|RC4|ARCFOUR)(?:/[^"]*)?"'
                         r'|\bCipher\s*\.\s*getInstance\s*\(\s*"[^"/]+/ECB(?:/[^"]*)?"',
                         plain):
        f.add("java/weak-cipher", m.start())

    # Weak random for a secret-named value.
    rand_vars = _random_vars(masked)
    for m in re.finditer(r"(?<![\w.])([A-Za-z_]\w*)\s*=(?![=>])\s*([^;]+);", masked, re.S):
        if _SECRET_NAME.search(m[1]) and (re.search(
                r"\bnew\s+Random\s*\(|\bMath\s*\.\s*random\s*\(|"
                r"\brandom\s*\.\s*next\w*\s*\(", m[2], re.I)
                or _uses_random_var(m[2], rand_vars, "next")):
            f.add("java/weak-random", m.start())

    # TLS: permissive hostname verifier / empty trust manager.
    for m in re.finditer(r"\bALLOW_ALL_HOSTNAME_VERIFIER\b|\bNoopHostnameVerifier\b",
                         masked):
        f.add("java/tls-off", m.start())
    for m in re.finditer(r"\.\s*setHostnameVerifier\s*\([^;]*?->\s*true\b", masked, re.S):
        f.add("java/tls-off", m.start())
    for m in re.finditer(r"\bboolean\s+verify\s*\([^)]*\)\s*(?:throws[^{]*)?"
                         r"\{\s*return\s+true\s*;\s*\}", masked, re.S):
        if "HostnameVerifier" in masked[max(0, m.start() - 500):m.start()] or \
                "SSLSession" in m[0]:
            f.add("java/tls-off", m.start())
    for m in re.finditer(r"\bvoid\s+check(?:Server|Client)Trusted\s*\([^)]*\)\s*"
                         r"(?:throws[^{]*)?\{\s*\}", masked, re.S):
        f.add("java/tls-off", m.start())
        break  # checkServer+checkClientTrusted are one finding, not two

    # SQL: execute*/prepareStatement with a built or tainted string.
    for m, args, _ in f.calls(r"\.\s*(?:executeQuery|executeUpdate|executeLargeUpdate|"
                           r"execute|prepareStatement|prepareCall)"):
        if args and taint.risky(f.arg(args[0])):
            f.add("java/sql-injection", m.start())

    # Path traversal: Files read sinks fed by request input.
    for m, args, _ in f.calls(r"\bFiles\s*\.\s*(?:readAllBytes|readString|readAllLines|"
                           r"newInputStream|newBufferedReader|copy)"):
        if args and taint.is_tainted(f.arg(args[0])):
            f.add("java/path-traversal", m.start())


# --------------------------------------------------------------------------
# Python (AST): open redirect, mark-safe, send_file, Django settings.
# --------------------------------------------------------------------------

_PY_SANITIZERS = {"escape", "conditional_escape", "quote", "quote_plus",
                  "url_has_allowed_host_and_scheme", "is_safe_url",
                  "secure_filename", "basename", "url_for", "reverse",
                  "reverse_lazy", "int", "float"}
_PY_REDIRECT = {"redirect", "HttpResponseRedirect", "HttpResponsePermanentRedirect",
                "RedirectResponse"}
_PY_MARK = {"mark_safe", "Markup"}


def _py_tainted(node: ast.AST | None, tainted: set[str]) -> bool:
    if node is None or isinstance(node, ast.Constant):
        return False
    if isinstance(node, ast.Name):
        return node.id in tainted
    if isinstance(node, ast.Attribute):
        if dotted_name(node).split(".")[0] == "request" or node.attr == "name" and \
                isinstance(node.value, ast.Call):
            return dotted_name(node).split(".")[0] == "request"
        return _py_tainted(node.value, tainted)
    if isinstance(node, ast.Call):
        name = dotted_name(node.func)
        if name.split(".")[-1] in _PY_SANITIZERS:
            return False
        if name.split(".")[0] == "request" or name == "input":
            return True
        parts = [node.func.value] if isinstance(node.func, ast.Attribute) else []
        return any(_py_tainted(part, tainted)
                   for part in parts + list(node.args)
                   + [kw.value for kw in node.keywords])
    return any(_py_tainted(child, tainted) for child in ast.iter_child_nodes(node)
               if isinstance(child, ast.expr))


def _analyze_py(path: str, data: bytes) -> list[Hit]:
    try:
        tree = ast.parse(data.decode("utf-8", "replace"))
    except SyntaxError:
        return []
    # One walk collects everything the three passes below need, in walk
    # order; this used to walk the whole tree three times per Python file.
    assigns: list[tuple[list[str], ast.expr]] = []
    validated: list[str] = []
    calls: list[ast.Call] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            names = [t.id for t in node.targets if isinstance(t, ast.Name)]
            if names:
                assigns.append((names, node.value))
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) \
                and node.value is not None:
            assigns.append(([node.target.id], node.value))
        elif isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Name):
            assigns.append(([node.target.id], node.value))
        if isinstance(node, ast.Call):
            calls.append(node)
            if dotted_name(node.func).split(".")[-1] in {
                    "url_has_allowed_host_and_scheme", "is_safe_url"}:
                validated += [arg.id for arg in node.args
                              if isinstance(arg, ast.Name)]
    # Intra-file taint through plain assignments, to a fixpoint.
    tainted: set[str] = set()
    for _ in range(6):
        changed = False
        for names, value in assigns:
            if _py_tainted(value, tainted):
                for name in names:
                    if name not in tainted:
                        tainted.add(name)
                        changed = True
        if not changed:
            break

    # A variable passed to a safe-redirect validator is treated as checked
    # (intra-file heuristic: the guard itself is not flow-analysed).
    for name in validated:
        tainted.discard(name)

    hits: list[Hit] = []
    for node in calls:
        name = dotted_name(node.func)
        short = name.split(".")[-1]
        first = node.args[0] if node.args else None
        if short in _PY_REDIRECT:
            target = first or next((kw.value for kw in node.keywords
                                    if kw.arg in {"to", "url"}), None)
            if target is not None and _py_tainted(target, tainted):
                hits.append(Hit("py/open-redirect", node.lineno))
        elif short in _PY_MARK:
            if first is not None and _py_tainted(first, tainted):
                hits.append(Hit("py/mark-safe", node.lineno))
        elif short == "format_html":
            # Arguments after the format string are escaped by format_html;
            # only a format string built from input is dangerous.
            if first is not None and _py_tainted(first, tainted):
                hits.append(Hit("py/mark-safe", node.lineno))
        elif short == "send_file":
            if first is not None and _py_tainted(first, tainted):
                hits.append(Hit("py/send-file-traversal", node.lineno))

    # Django settings only: explicit insecure values (DEBUG=True is already
    # py/debug-on in rules.py; a literal SECRET_KEY is already py/secret).
    parts = path.replace("\\", "/").lower().split("/")
    if parts[-1] == "settings.py" or (len(parts) > 1 and parts[-2] == "settings"):
        lines = data.split(b"\n")
        starts, offset = [], 0
        for line in lines:
            starts.append(offset)
            offset += len(line) + 1

        def byte_at(lineno: int, col: int) -> int:
            return starts[lineno - 1] + col

        cors_all: ast.Assign | None = None
        cors_credentials = False
        for node in tree.body:
            if not isinstance(node, ast.Assign) or len(node.targets) != 1 or \
                    not isinstance(node.targets[0], ast.Name):
                continue
            setting, value = node.targets[0].id, node.value
            if setting in {"SESSION_COOKIE_SECURE", "CSRF_COOKIE_SECURE"} and \
                    isinstance(value, ast.Constant) and value.value is False:
                span = (byte_at(value.lineno, value.col_offset),
                        byte_at(value.end_lineno or value.lineno,
                                value.end_col_offset or value.col_offset), "True")
                def fixer(span: tuple[int, int, str] = span, setting: str = setting) -> Fix | None:
                    return Fix([span],
                               f"{setting} is on: the cookie only travels over HTTPS.")
                hits.append(Hit("py/cookie-secure-off", node.lineno, fixer))
            elif setting == "CORS_ALLOW_ALL_ORIGINS" and \
                    isinstance(value, ast.Constant) and value.value is True:
                cors_all = node
            elif setting == "CORS_ALLOW_CREDENTIALS" and \
                    isinstance(value, ast.Constant) and value.value is True:
                cors_credentials = True
        if cors_all is not None and cors_credentials:
            hits.append(Hit("py/cors-credentials", cors_all.lineno))
    return hits


# --------------------------------------------------------------------------
# Typosquatting: dependency names one edit from a curated popular package.
# Offline and interrogative: the hit asks "did you mean X?" via the Fix
# explanation channel (same trick as rules_agent), severity medium.
# --------------------------------------------------------------------------

_NPM_POPULAR = (
    "react react-dom vue angular express lodash axios moment chalk commander inquirer "
    "yargs dotenv typescript eslint prettier webpack vite jest mocha chai nodemon cors "
    "body-parser mongoose sequelize next svelte jquery rxjs socket.io uuid jsonwebtoken "
    "bcrypt passport helmet debug semver glob rimraf fs-extra cheerio puppeteer "
    "playwright cypress tailwindcss postcss rollup esbuild redux node-fetch request async "
    "bluebird core-js date-fns dayjs validator joi zod ajv winston pino colors minimist"
).split()

_PYPI_POPULAR = (
    "requests django flask numpy pandas scipy scikit-learn matplotlib pillow sqlalchemy "
    "pytest setuptools wheel pip celery redis pymongo psycopg2 boto3 fastapi uvicorn "
    "gunicorn pydantic httpx aiohttp urllib3 certifi click typer rich tqdm pyyaml tomli "
    "packaging attrs cryptography paramiko ansible black flake8 mypy ruff jinja2 "
    "markupsafe werkzeug alembic beautifulsoup4 lxml selenium openai langchain "
    "transformers torch tensorflow keras spacy python-dotenv polars streamlit plotly "
    "pyjwt whitenoise starlette"
).split()

# Real, popular packages that sit one edit from a curated name: never flag.
_LEGIT_NEAR = {"preact", "enquirer", "color", "ramdax", "panda", "attr",
               "boto", "psycopg", "toml", "fabric2"}


def _normalize_pypi(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _one_edit(a: str, b: str) -> bool:
    """Levenshtein distance 1, or one adjacent transposition."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    if len(a) == len(b):
        diff = [i for i, (x, y) in enumerate(zip(a, b, strict=True)) if x != y]
        if len(diff) == 1:
            return True
        return len(diff) == 2 and diff[1] == diff[0] + 1 and \
            a[diff[0]] == b[diff[1]] and a[diff[1]] == b[diff[0]]
    short, long = (a, b) if len(a) < len(b) else (b, a)
    i = 0
    while i < len(short) and short[i] == long[i]:
        i += 1
    return short[i:] == long[i + 1:]


def _typosquat_hit(name: str, line: int, popular: list[str],
                   normalize: Callable[[str], str]) -> Hit | None:
    candidate = normalize(name)
    if len(candidate) < 4 or candidate in _LEGIT_NEAR:
        return None
    normalized = {normalize(pkg): pkg for pkg in popular}
    if candidate in normalized:
        return None
    for known, display in normalized.items():
        if _one_edit(candidate, known):
            explanation = (f"Did you mean '{display}'? '{name}' is one edit "
                           f"away from the popular package '{display}'; if that "
                           f"is not the package you intended, remove it before "
                           f"installing.")
            def fixer(explanation: str = explanation) -> Fix | None:
                return Fix([], explanation)

            return Hit("supply/typosquatting", line, fixer, "medium")
    return None


def _analyze_package_json(text: str) -> list[Hit]:
    try:
        doc = json.loads(text)
    except (ValueError, UnicodeDecodeError):
        return []
    if not isinstance(doc, dict):
        return []
    lines = text.split("\n")
    hits = []
    for section in ("dependencies", "devDependencies", "peerDependencies",
                    "optionalDependencies"):
        deps = doc.get(section)
        if not isinstance(deps, dict):
            continue
        for name in deps:
            if name.startswith("@"):  # scoped: the scope is the trust anchor
                continue
            line = next((i + 1 for i, raw in enumerate(lines)
                         if f'"{name}"' in raw), 1)
            hit = _typosquat_hit(name, line, _NPM_POPULAR, str.lower)
            if hit:
                hits.append(hit)
    return hits


_REQ_NAME = re.compile(r"^([A-Za-z0-9]|[A-Za-z0-9][A-Za-z0-9._-]*[A-Za-z0-9])"
                       r"\s*(?:\[[^\]]*\])?\s*(?:[<>=!~;@]|$)")


def _analyze_requirements(text: str) -> list[Hit]:
    hits = []
    for index, raw in enumerate(text.split("\n")):
        line = raw.split(" #", 1)[0].strip()
        if not line or line.startswith(("#", "-", "git+", "http")):
            continue
        match = _REQ_NAME.match(line)
        if not match:
            continue
        hit = _typosquat_hit(match[1], index + 1, _PYPI_POPULAR, _normalize_pypi)
        if hit:
            hits.append(hit)
    return hits


# --------------------------------------------------------------------------
# GitLab CI.
# --------------------------------------------------------------------------

_GITLAB_UNTRUSTED = ("CI_COMMIT_MESSAGE", "CI_COMMIT_TITLE",
                     "CI_MERGE_REQUEST_TITLE", "CI_MERGE_REQUEST_DESCRIPTION")
_CURL_PIPE = re.compile(
    r"\b(?:curl|wget)\b[^|;&\n]*\|\s*(?:sudo\s+)?"
    r"(?:sh|bash|zsh|dash|python3?|perl|ruby|node)\b"
    r"|\b(?:sh|bash|zsh)\s+<\(\s*(?:curl|wget)\b")


def _unquoted_untrusted(script: str) -> bool:
    """An untrusted CI variable used outside single/double quotes."""
    for var in _GITLAB_UNTRUSTED:
        for m in re.finditer(r"\$(?:\{" + var + r"\}|" + var + r"\b)", script):
            before = script[:m.start()]
            if before.count('"') % 2 == 0 and before.count("'") % 2 == 0:
                return True
    return False


def _gitlab_script_lines(lines: list[str]) -> list[tuple[int, str]]:
    """(0-based line, shell text) for script:/before_script:/after_script:."""
    found: list[tuple[int, str]] = []
    index = 0
    while index < len(lines):
        raw = lines[index]
        match = re.match(r"^(?P<indent>\s*)(?:- )?"
                         r"(?:before_script|after_script|script)\s*:(?:\s+(?P<value>.*))?$",
                         raw)
        if not match:
            index += 1
            continue
        value = (match["value"] or "").strip()
        key_indent = len(match["indent"]) + (2 if raw.lstrip().startswith("- ") else 0)
        if value and value not in {"|", ">", "|-", ">-", "|+", ">+"}:
            if value.startswith("- "):
                value = value[2:]
            found.append((index, value))
            index += 1
            continue
        index += 1
        while index < len(lines):
            line = lines[index]
            if line.strip() and not line.strip().startswith("#"):
                indent = len(line) - len(line.lstrip())
                if indent <= key_indent:
                    break
                text = line.strip()
                if text.startswith("- "):
                    text = text[2:]
                found.append((index, text))
            index += 1
    return found


def _analyze_gitlab(text: str) -> list[Hit]:
    lines = [line.rstrip("\r") for line in text.split("\n")]
    hits: list[Hit] = []
    for index, script in _gitlab_script_lines(lines):
        if _unquoted_untrusted(script):
            hits.append(Hit("gitlab/script-injection", index + 1))
        if _CURL_PIPE.search(script):
            hits.append(Hit("gitlab/curl-pipe-shell", index + 1))
    for index, raw in enumerate(lines):
        if raw.strip().startswith("#"):
            continue
        # Inline map form first: image: {name: alpine, entrypoint: [""]}
        match = re.match(r"^\s*(?:- )?image\s*:\s*\{\s*name\s*:\s*"
                         r"(?P<value>[^,}]+)", raw)
        if not match:
            match = re.match(r"^\s*(?:- )?(?:image|name)\s*:\s*(?P<value>\S.*?)\s*$",
                             raw)
            if not match:
                continue
            if re.match(r"^\s*(?:- )?name\s*:", raw) and \
                    not _in_services(lines, index):
                continue  # a job/artifact `name:` is not an image
        image = match["value"].strip().strip("\"'")
        if not image or image.startswith(("$", "{")) or "@sha256:" in image:
            continue
        last = image.rsplit("/", 1)[-1]
        tag = last.rsplit(":", 1)[1] if ":" in last else ""
        if not tag or tag == "latest":
            hits.append(Hit("gitlab/unpinned-image", index + 1))
    return hits


def _in_services(lines: list[str], index: int) -> bool:
    """True when the `name:` at `index` sits under a `services:` key."""
    indent = len(lines[index]) - len(lines[index].lstrip())
    for above in range(index - 1, -1, -1):
        raw = lines[above]
        if not raw.strip() or raw.strip().startswith("#"):
            continue
        above_indent = len(raw) - len(raw.lstrip())
        if above_indent < indent:
            return bool(re.match(r"^\s*services\s*:", raw))
    return False


# --------------------------------------------------------------------------

def analyze_more(path: str, data: bytes) -> list[Hit]:
    """All second-wave findings in one file, ordered by line."""
    normalized = path.replace("\\", "/").lower()
    name = normalized.rsplit("/", 1)[-1]
    hits: list[Hit] = []
    if name.endswith(".cs"):
        f = _File(data, "cs")
        _analyze_cs(f)
        hits = f.hits
    elif name.endswith(".java"):
        f = _File(data, "java")
        _analyze_java(f)
        hits = f.hits
    elif name.endswith(".py"):
        hits = _analyze_py(path, data)
    elif name == "package.json":
        hits = _analyze_package_json(data.decode("utf-8", "replace"))
    elif re.fullmatch(r"requirements[\w.\-]*\.txt", name) or \
            ("requirements" in normalized.split("/") and name.endswith(".txt")):
        hits = _analyze_requirements(data.decode("utf-8", "replace"))
    elif name in {".gitlab-ci.yml", ".gitlab-ci.yaml"}:
        hits = _analyze_gitlab(data.decode("utf-8", "replace"))
    return unique_hits(hits)
