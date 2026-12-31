"""Application-code rules for JS/TS, Go, PHP, Ruby, C/C++ (plus a few Python).

Companion to rules.py, which covers Python through its syntax tree and Java /
leaked keys through line patterns. These languages have no parser available
here, so the approach is deliberately narrow to keep precision high:

* comments and string contents are masked out (offsets preserved), so a
  pattern inside a comment or a literal never fires, while interpolations
  (``${...}``, ``#{...}``, ``"$var"``, f-string braces) stay visible;
* a minimal intra-file taint pass tracks assignments from request-shaped
  sources (``req.query``, ``r.FormValue``, ``$_GET``, ``params`` ...) through
  plain variables, and known sanitizers clear it;
* most sinks only fire on tainted data. A few fire on any non-literal value
  (``template.HTML(x)``, ``unserialize($x)``) at medium confidence, and a few
  are certain from the pattern alone (``rejectUnauthorized: false``).

``analyze_web(path, data)`` is the entry point; integration into
``rules.analyze`` (and merging RULES_WEB into RULES) happens elsewhere.
"""

from __future__ import annotations

import re

from .rules import Fix, Hit, unique_hits
from .textscan import ScannedFile, blank

# rule id -> (severity, title, why it matters); same shape as rules.RULES.
RULES_WEB: dict[str, tuple[str, str, str]] = {
    # --- JavaScript / TypeScript ---
    "js/dom-xss": ("high", "User input written as HTML",
                   "Markup from a user runs as script in other visitors' browsers."),
    "js/unsafe-html-binding": ("high", "Raw HTML binding with a variable",
                               "The framework's escaping is bypassed; any markup in the "
                               "value runs as script."),
    "js/ssti": ("high", "Template compiled from user input",
                "A crafted template can run code on the server, not just print text."),
    "js/nosql-injection": ("high", "MongoDB filter taken from the request",
                           "Operators such as $gt or $where in the input change what "
                           "the query matches."),
    "js/prototype-pollution": ("high", "Deep merge/set with request data",
                               "A __proto__ key in the input pollutes every object "
                               "in the process."),
    "js/jwt-none": ("high", "JWT 'none' algorithm accepted",
                    "Anyone can forge an unsigned token the app will accept."),
    "js/jwt-decode-no-verify": ("high", "JWT decoded without verifying, used for auth",
                                "jwt.decode does not check the signature, so the claims "
                                "can be forged."),
    "js/tls-off": ("high", "Certificate checking disabled",
                   "Anyone on the network can impersonate the server."),
    "js/weak-random": ("medium", "Math.random used for a secret",
                       "Math.random is predictable; tokens need crypto randomness."),
    "js/ssrf": ("high", "Request to a user-controlled URL",
                "A crafted URL can make the server call internal services."),
    "js/open-redirect": ("medium", "Redirect to a user-controlled URL",
                         "Attackers can bounce victims from your trusted domain to a "
                         "phishing site."),
    "js/postmessage-origin": ("medium", "postMessage handler without origin check",
                              "Any site can send messages this handler will trust."),
    "js/insecure-cookie": ("medium", "Cookie security flag explicitly disabled",
                           "Without httpOnly/secure the session cookie is easier to "
                           "steal or leak."),
    "js/cors-credentials": ("medium", "CORS allows any origin with credentials",
                            "Any website can call the API with the visitor's credentials."),
    # --- Go ---
    "go/tls-off": ("high", "Certificate checking disabled (InsecureSkipVerify)",
                   "Anyone on the network can impersonate the server."),
    "go/template-html": ("high", "template.HTML conversion bypasses escaping",
                         "Markup in the value is written to the page unescaped."),
    "go/text-template-http": ("high", "text/template used for an HTTP response",
                              "text/template does not escape HTML, so values can inject "
                              "markup."),
    "go/ssrf": ("high", "Request to a user-controlled URL",
                "A crafted URL can make the server call internal services."),
    "go/zip-slip": ("high", "Archive entry path written without a containment check",
                    "A crafted ../ entry writes files outside the target folder."),
    "go/jwt-unverified": ("high", "JWT parsed without verification",
                          "ParseUnverified does not check the signature, so the claims "
                          "can be forged."),
    "go/weak-crypto": ("medium", "Broken cipher (DES / RC4)",
                       "DES and RC4 are practically breakable; use AES-GCM or ChaCha20."),
    "go/weak-random": ("medium", "math/rand used for a secret",
                       "math/rand is predictable; tokens need crypto/rand."),
    # --- PHP ---
    "php/xss": ("high", "Request input echoed without escaping",
                "Markup from a user runs as script in other visitors' browsers."),
    "php/unserialize": ("high", "unserialize() on input",
                        "A crafted payload can instantiate classes and run gadget code."),
    "php/ssti": ("high", "Template created from user input",
                 "A crafted template can run code on the server, not just print text."),
    "php/extract-input": ("high", "extract() on request input",
                          "Input keys overwrite local variables, including ones used "
                          "for auth checks."),
    "php/weak-password-hash": ("high", "Password hashed with MD5/SHA-1",
                               "Fast hashes fall to brute force; use password_hash()."),
    "php/loose-compare": ("high", "Loose == comparison on a hash or token",
                          "Type juggling (0 == 'string', magic hashes) can make "
                          "unequal values compare equal."),
    "php/tls-off": ("high", "Certificate checking disabled",
                    "Anyone on the network can impersonate the server."),
    "php/xxe": ("high", "XML external entities enabled (LIBXML_NOENT)",
                "A crafted XML file can read local files or reach internal services."),
    # --- Ruby ---
    "rb/xss": ("high", "Request input marked HTML-safe",
               "raw/html_safe skips escaping, so markup runs as script."),
    "rb/unsafe-deserialize": ("high", "Unsafe deserialization of input",
                              "Marshal/YAML payloads can instantiate arbitrary classes "
                              "and run code."),
    "rb/mass-assignment": ("high", "params.permit! allows every attribute",
                           "Users can set fields you never meant to expose, such as "
                           "admin flags."),
    "rb/tls-off": ("high", "Certificate checking disabled (VERIFY_NONE)",
                   "Anyone on the network can impersonate the server."),
    "rb/weak-password-hash": ("high", "Password hashed with MD5/SHA-1",
                              "Fast hashes fall to brute force; use bcrypt/argon2."),
    # --- C / C++ ---
    "c/unsafe-string": ("high", "Unbounded string function (gets/strcpy/...)",
                        "Input longer than the buffer overwrites memory."),
    "c/scanf-unbounded": ("high", "scanf %s without a field width",
                          "Input longer than the buffer overwrites memory."),
    "c/format-string": ("high", "Variable used as the printf format string",
                        "%n and friends in the value can read or write memory."),
    "c/insecure-tempfile": ("medium", "Predictable temporary file name",
                            "tmpnam/mktemp names can be guessed and pre-created by an "
                            "attacker."),
    "c/tls-off": ("high", "Certificate checking disabled",
                  "Anyone on the network can impersonate the server."),
    # --- Python extras (not in rules.py) ---
    "py/ssti": ("high", "Template rendered from a string built with input",
                "A crafted template can run code on the server, not just print text."),
    "py/zip-slip": ("high", "Archive extracted without a filter",
                    "A crafted ../ entry writes files outside the target folder."),
    "py/redos": ("medium", "Catastrophic-backtracking regex on user input",
                 "Nested quantifiers let a crafted input hang the process."),
}


# --------------------------------------------------------------------------
# Masking: blank comments and string contents, preserving length/offsets.
# Two views: `plain` (comments gone, strings intact) for rules that must read
# a literal ('none', %s, '*'), and `masked` (string contents gone too) for
# everything else. Interpolations stay visible in `masked` so taint inside
# them is seen.
# --------------------------------------------------------------------------

def _string_end(text: str, i: int, quote: str, lang: str) -> int:
    """Index just past the closing quote of the string starting at i, or -1."""
    n = len(text)
    if lang == "py" and text.startswith(quote * 3, i):
        end = text.find(quote * 3, i + 3)
        return n if end < 0 else end + 3
    j = i + 1
    while j < n:
        c = text[j]
        if c == "\\" and not (lang == "go" and quote == "`"):
            # In PHP/Ruby single quotes only \\ and \' escape; treating every
            # backslash as an escape only risks masking a little extra.
            j += 2
            continue
        if c == quote:
            return j + 1
        if c == "\n" and quote != "`" and lang in {"js", "go", "c"}:
            return -1  # unterminated on this line: an apostrophe in JSX text
        j += 1
    return n


def _interp_spans(text: str, start: int, end: int, lang: str, quote: str,
                  fstring: bool) -> list[tuple[int, int]]:
    """Code spans inside a string literal: ${...}, #{...}, "$var", f"{...}"."""
    spans: list[tuple[int, int]] = []
    body = text[start:end]
    if lang == "js" and quote == "`":
        marker = "${"
    elif lang == "rb" and quote in {'"', "`"}:
        marker = "#{"
    elif lang == "php" and quote == '"':
        marker = "{"
    elif lang == "py" and fstring:
        marker = "{"
    else:
        marker = ""
    if marker:
        i = 0
        while True:
            at = body.find(marker, i)
            if at < 0:
                break
            if lang == "py" and body.startswith("{{", at):
                i = at + 2
                continue
            depth, j = 1, at + len(marker)
            while j < len(body) and depth:
                if body[j] == "{":
                    depth += 1
                elif body[j] == "}":
                    depth -= 1
                j += 1
            spans.append((start + at, start + j))
            i = j
    if lang == "php" and quote == '"':
        for m in re.finditer(r"(?<!\{)\$[A-Za-z_]\w*(?:\[[^\]]*\])?", body):
            spans.append((start + m.start(), start + m.end()))
    return spans


_JS_REGEX_PREV = set("(,=:[!&|?{};+-*%<>^~")


def _views(text: str, lang: str) -> tuple[str, str]:
    plain = list(text)
    masked = list(text)
    n = len(text)
    i = 0
    line_comment = {"js": ("//",), "go": ("//",), "c": ("//",),
                    "php": ("//", "#"), "rb": ("#",), "py": ("#",)}[lang]
    block_comment = lang in {"js", "go", "c", "php"}
    quotes = {'"', "'"} | ({"`"} if lang in {"js", "go", "rb"} else set())
    # Fast-forward over ordinary code: only comments, strings and (JS)
    # regex literals need the char-by-char treatment below.
    interesting = re.compile(
        r'[/"\'`#<]' if lang in {"js", "php"} else
        r'[/"\'`#=]' if lang == "rb" else
        r'[/"\'`]' if lang == "go" else
        r'[/"\']' if lang == "c" else r'["\'#]')
    while i < n:
        jump = interesting.search(text, i)
        if jump is None:
            break
        i = jump.start()
        pair = text[i:i + 2]
        if lang == "rb" and (i == 0 or text[i - 1] == "\n") and text.startswith("=begin", i):
            end = text.find("\n=end", i)
            end = n if end < 0 else text.find("\n", end + 1)
            end = n if end < 0 else end
            blank(plain, i, end)
            blank(masked, i, end)
            i = end
            continue
        if any(text.startswith(marker, i) for marker in line_comment):
            end = text.find("\n", i)
            end = n if end < 0 else end
            blank(plain, i, end)
            blank(masked, i, end)
            i = end
            continue
        if block_comment and pair == "/*":
            end = text.find("*/", i + 2)
            end = n if end < 0 else end + 2
            blank(plain, i, end)
            blank(masked, i, end)
            i = end
            continue
        if lang == "php" and text.startswith("<<<", i):
            m = re.match(r"<<<['\"]?(\w+)['\"]?[^\n]*\n", text[i:])
            if m:
                close = re.search(r"(?m)^[ \t]*" + re.escape(m.group(1)) + r"\b",
                                  text[i + m.end():])
                end = n if not close else i + m.end() + close.end()
                blank(masked, i, end)
                i = end
                continue
        c = text[i]
        if c in quotes:
            # Python string prefixes (f"...", rb'...') sit just before the quote.
            fstring = lang == "py" and i > 0 and text[i - 1] in "fF" and \
                (i < 2 or not (text[i - 2].isalnum() or text[i - 2] == "_"))
            end = _string_end(text, i, c, lang)
            if end < 0:
                i += 1
                continue
            keep = _interp_spans(text, i, end, lang, c, fstring)
            blank(masked, i + 1, end - 1)
            for start, stop in keep:
                masked[start:stop] = text[start:stop]
            i = end
            continue
        if lang == "js" and c == "/":
            # Regex literal vs division: a regex can only start where a value
            # is expected. Mask it so quotes/comment markers inside are inert.
            j = i - 1
            while j >= 0 and text[j] in " \t":
                j -= 1
            prev = text[j] if j >= 0 else ""
            word = re.search(r"([A-Za-z_$][\w$]*)$", text[:j + 1]) if j >= 0 else None
            if prev in _JS_REGEX_PREV or prev == "" or (
                    word and word.group(1) in {"return", "typeof", "case", "in", "of"}):
                j, in_class = i + 1, False
                while j < n and text[j] != "\n":
                    if text[j] == "\\":
                        j += 1
                    elif text[j] == "[":
                        in_class = True
                    elif text[j] == "]":
                        in_class = False
                    elif text[j] == "/" and not in_class:
                        break
                    j += 1
                if j < n and text[j] == "/":
                    blank(masked, i + 1, j)
                    i = j + 1
                    continue
            i += 1
            continue
        i += 1
    return "".join(plain), "".join(masked)


class _File(ScannedFile):
    """Scanned file with this pack's masking (see _views above)."""

    def __init__(self, data: bytes, lang: str):
        super().__init__(data, lang, _views)


def _is_literal(masked_arg: str) -> bool:
    """True for a literal-only expression in masked text (strings are blank)."""
    arg = masked_arg.strip()
    if not arg:
        return True
    if re.fullmatch(r"(['\"])(?:(?!\1).)*\1", arg, re.S):
        return True
    if re.fullmatch(r"`[^`]*`", arg, re.S) and "${" not in arg:
        return True
    if re.fullmatch(r"-?\d[\d_.xXa-fA-F]*[a-zA-Z]*|true|false|null|undefined|nil|None|"
                    r"True|False", arg):
        return True
    if arg[0] in "[{(" and arg[-1] in "]})":
        inner = re.sub(r"(['\"`])\s*\1", "''", arg)
        inner = re.sub(r"\b(?:true|false|null|undefined|nil|None|True|False)\b", "", inner)
        inner = re.sub(r"[A-Za-z_$][\w$]*(?=\s*:)", "", inner)  # object keys
        return not re.search(r"[A-Za-z_$]", inner)
    return False


def _strip_calls(text: str, names: tuple[str, ...]) -> str:
    """Remove sanitizer calls (name + balanced parens) from masked text."""
    for name in names:
        if name not in text:
            continue
        while True:
            m = re.search(r"(?<![\w$.])" + re.escape(name) + r"\s*\(", text)
            if not m:
                break
            depth, i = 0, m.end() - 1
            while i < len(text):
                if text[i] in "([{":
                    depth += 1
                elif text[i] in ")]}":
                    depth -= 1
                    if depth == 0:
                        break
                i += 1
            text = text[:m.start()] + " 0 " + text[i + 1:]
    return text


# --------------------------------------------------------------------------
# Intra-file taint: assignments from request-shaped sources, in order.
# State per variable: "tainted" (from a source), "clean" (literal or
# sanitizer output), absent = unknown origin.
# --------------------------------------------------------------------------

_SOURCES: dict[str, re.Pattern[str]] = {
    "js": re.compile(
        r"\b(?:req|request|ctx)\s*\.\s*(?:query|body|params|headers|cookies|url|path|"
        r"originalUrl|hostname|ip)\b"
        r"|\b(?:location|document\.location|window\.location)\s*\.\s*"
        r"(?:search|hash|href)\b|\bdocument\s*\.\s*(?:URL|referrer|cookie)\b"
        r"|\bwindow\s*\.\s*name\b|\bnew\s+URLSearchParams\s*\("),
    "go": re.compile(
        r"\.\s*(?:FormValue|PostFormValue|PathValue)\s*\("
        r"|\.\s*URL\s*\.\s*Query\s*\("
        r"|\.\s*(?:Header|Form|PostForm|MultipartForm)\b"
        r"|\bmux\s*\.\s*Vars\s*\(|\bchi\s*\.\s*URLParam\s*\("
        r"|\.\s*(?:Query|Param|GetHeader|PostForm)\s*\("),
    "php": re.compile(
        r"\$_(?:GET|POST|REQUEST|COOKIE|FILES)\b"
        r"|\$_SERVER\s*\[\s*['\"](?:HTTP_|REQUEST_URI|QUERY_STRING|PHP_SELF)"
        r"|php://input"),
    "rb": re.compile(r"(?<![\w.:])params\b|\brequest\s*\.\s*"
                     r"(?:params|body|headers|query_string|fullpath|referer)\b"
                     r"|(?<![\w.:])cookies\s*\["),
    "py": re.compile(r"\brequest\s*\.\s*(?:args|form|values|json|data|cookies|headers|"
                     r"files|path|url|query_string)\b|\binput\s*\("),
    "c": re.compile(r"\bargv\b|\bgetenv\s*\("),
}

_SANITIZERS: dict[str, tuple[str, ...]] = {
    "js": ("DOMPurify.sanitize", "sanitizeHtml", "escapeHtml", "escapeHTML",
           "encodeURIComponent", "encodeURI", "Number", "parseInt", "parseFloat",
           "validator.escape"),
    "go": ("html.EscapeString", "template.HTMLEscapeString", "strconv.Atoi",
           "strconv.ParseInt", "strconv.ParseFloat", "url.QueryEscape",
           "url.PathEscape"),
    "php": ("htmlspecialchars", "htmlentities", "intval", "floatval", "urlencode",
            "rawurlencode", "password_hash"),
    "rb": ("ERB::Util.html_escape", "CGI.escapeHTML", "sanitize", "html_escape",
           "Integer", "Float"),
    "py": ("escape", "markupsafe.escape", "int", "float", "shlex.quote",
           "urllib.parse.quote", "quote"),
    "c": (),
}

# Assignment left-hand sides per language. Group 1 = target(s), then the
# operator, then the right-hand side runs to the statement end.
_ASSIGN: dict[str, re.Pattern[str]] = {
    "js": re.compile(
        r"(?:\b(?:const|let|var)\s+|\bawait\s+|(?<![\w$.=!<>+\-*/%&|^?:]))"
        r"(\{[^}]*\}|\[[^\]]*\]|[\w$]+(?:\s*\.\s*[\w$]+)*)"
        r"\s*(?::[^=;{]+)?(\+?=)(?![=>])"),
    "go": re.compile(
        r"(?<![\w.=!<>+\-*/%&|^])(\w+(?:\s*\.\s*\w+)?"
        r"(?:\s*,\s*\w+(?:\s*\.\s*\w+)?)*)\s*(\+?=|:=)(?!=)"),
    "php": re.compile(r"(\$\w+(?:\s*\[[^\]]*\])?)\s*(\.?=)(?![=>])"),
    "rb": re.compile(r"(?<![\w.:])(@{0,2}[a-z_]\w*)\s*(\+?=)(?![=~>])"),
    "py": re.compile(r"(?m)^[ \t]*([A-Za-z_]\w*(?:\s*,\s*[A-Za-z_]\w*)*)\s*(\+?=)(?!=)"),
    "c": re.compile(r"(?<![\w.=!<>])(\w+)\s*(\+?=)(?!=)"),
}

_IDENT = re.compile(r"\$?[A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*)*")


class _Taint:
    def __init__(self, f: _File):
        self.f = f
        self.events: list[tuple[int, list[str], str, str]] = []  # pos, targets, op, rhs
        pattern = _ASSIGN.get(f.lang)
        if pattern:
            for m in pattern.finditer(f.masked):
                rhs_start = m.end()
                rhs = f.masked[rhs_start:self._rhs_end(rhs_start)]
                targets = self._targets(m.group(1))
                if targets:
                    self.events.append((m.start(), targets, m.group(2), rhs))
        if f.lang == "php":  # foreach ($_GET as $k => $v)
            for m in re.finditer(r"\bforeach\s*\(([^)]*?)\bas\b([^)]*)\)", f.masked):
                targets = re.findall(r"\$\w+", m.group(2))
                if targets:
                    self.events.append((m.start(), targets, "=", m.group(1)))
        self.events.sort()

    def _rhs_end(self, start: int) -> int:
        text, depth, i = self.f.masked, 0, start
        while i < len(text) and i - start < 2000:
            c = text[i]
            if c in "([{":
                depth += 1
            elif c in ")]}":
                if depth == 0:
                    break
                depth -= 1
            elif depth == 0 and c in ";\n":
                break
            i += 1
        return i

    def _targets(self, lhs: str) -> list[str]:
        lhs = lhs.strip()
        if lhs.startswith(("{", "[")):  # JS destructuring: {a, b: c, ...rest}
            names = []
            for part in lhs[1:-1].split(","):
                part = part.strip().lstrip(".")
                if not part:
                    continue
                name = part.split(":")[-1].split("=")[0].strip()
                if re.fullmatch(r"[\w$]+", name):
                    names.append(name)
            return names
        return [re.sub(r"\s+", "", t) for t in lhs.split(",") if t.strip()]

    def state_at(self, pos: int) -> dict[str, str]:
        # Sinks are queried in file order, so keep a running state instead
        # of replaying every assignment for every sink (quadratic on big
        # files). A query behind the cursor restarts from the beginning.
        index = getattr(self, "_index", 0)
        state = getattr(self, "_state", None)
        if state is None or (index and self.events[index - 1][0] >= pos):
            index, state = 0, {}
        while index < len(self.events) and self.events[index][0] < pos:
            _at, targets, op, rhs = self.events[index]
            value = self._rhs_state(rhs, state)
            for target in targets:
                if op in {"+=", ".="} and state.get(target) == "tainted":
                    continue
                if value == "unknown":
                    state.pop(target, None)
                else:
                    state[target] = value
            index += 1
        self._index, self._state = index, state
        return state

    def _rhs_state(self, rhs: str, state: dict[str, str]) -> str:
        cleaned = _strip_calls(rhs, _SANITIZERS.get(self.f.lang, ()))
        if self.f.lang == "rb":  # params[:id].to_i is a number, not input text
            cleaned = re.sub(r"\bparams\s*(?:\[[^\]]*\])?\s*\.\s*to_[if]\b", "0", cleaned)
        if self.is_tainted(cleaned, state):
            return "tainted"
        if _is_literal(rhs):
            return "clean"
        # Sanitizer output with nothing else left over is clean too.
        if cleaned.strip() != rhs.strip() and not _IDENT.search(
                re.sub(r"(['\"`])\s*\1", "", cleaned)):
            return "clean"
        return "unknown"

    def is_tainted(self, text: str, state: dict[str, str]) -> bool:
        source = _SOURCES.get(self.f.lang)
        if source and source.search(text):
            return True
        tainted = {n for n, v in state.items() if v == "tainted"}
        if not tainted:
            return False
        names = {re.sub(r"\s+", "", m.group(0)) for m in _IDENT.finditer(text)}
        if names & tainted:
            return True
        roots = {n.split(".")[0] for n in names}
        return bool(roots & {n.split(".")[0] for n in tainted if "." in n}
                    and any(re.search(r"(?<![\w$])" + re.escape(n).replace(
                        r"\.", r"\s*\.\s*") + r"(?![\w$])", text)
                        for n in tainted if "." in n))

    def classify(self, text: str, pos: int) -> str:
        """'tainted', 'clean' (literal/sanitized) or 'unknown' for an argument."""
        state = self.state_at(pos)
        cleaned = _strip_calls(text, _SANITIZERS.get(self.f.lang, ()))
        if self.f.lang == "rb":
            cleaned = re.sub(r"\bparams\s*(?:\[[^\]]*\])?\s*\.\s*to_[if]\b", "0", cleaned)
        if self.is_tainted(cleaned, state):
            return "tainted"
        if _is_literal(text):
            return "clean"
        names = [re.sub(r"\s+", "", m.group(0)) for m in _IDENT.finditer(cleaned)]
        roots = {n.split(".")[0] for n in names}
        if names and all(state.get(n) == "clean" or state.get(n.split(".")[0]) == "clean"
                         for n in names if n.split(".")[0] not in
                         {"true", "false", "null", "undefined", "nil", "this", "self"}):
            return "clean"
        if not roots - {"true", "false", "null", "undefined", "nil", "this", "self"}:
            return "clean"
        return "unknown"


def _sink(f: _File, taint: _Taint, rule: str, pos: int, arg_text: str,
          unknown_ok: bool = False, fix: Fix | None = None) -> None:
    """Emit a hit when arg_text is tainted (or, if allowed, merely unknown)."""
    kind = taint.classify(arg_text, pos)
    if kind == "tainted":
        f.add(rule, pos, "high", None, fix)
    elif kind == "unknown" and unknown_ok:
        f.add(rule, pos, "medium", "medium", fix)


_SECRET_NAME = re.compile(r"token|session|secret|password|passwd|otp|nonce|salt|"
                          r"api_?key|auth|code|pin", re.I)


# --------------------------------------------------------------------------
# JavaScript / TypeScript
# --------------------------------------------------------------------------

def _js_rules(f: _File, taint: _Taint) -> None:
    m, plain = f.masked, f.plain

    # DOM XSS: assignment to innerHTML/outerHTML, insertAdjacentHTML, write.
    for match in re.finditer(r"\.\s*(?:innerHTML|outerHTML)\s*(\+?=)(?!=)", m):
        rhs = m[match.end():taint._rhs_end(match.end())]
        _sink(f, taint, "js/dom-xss", match.start(), rhs)
    for match, args, _ in f.calls(r"(?:\.\s*insertAdjacentHTML|"
                                  r"\bdocument\s*\.\s*write(?:ln)?|\.\s*html)"):
        if not args:
            continue
        arg = args[1] if "insertAdjacentHTML" in match.group(0) and len(args) > 1 \
            else args[0]
        _sink(f, taint, "js/dom-xss", match.start(), f.arg(arg))

    # Raw-HTML framework bindings with a non-literal value.
    for match in re.finditer(r"\bdangerouslySetInnerHTML\s*=\s*\{\s*\{\s*__html\s*:", m):
        rhs = m[match.end():taint._rhs_end(match.end())].split("}")[0]
        _sink(f, taint, "js/unsafe-html-binding", match.start(), rhs, unknown_ok=True)
    for match in re.finditer(r"\bv-html\s*=\s*\"([^\"]*)\"", plain):
        _sink(f, taint, "js/unsafe-html-binding", match.start(), match.group(1),
              unknown_ok=True)
    for match, args, _ in f.calls(r"\bbypassSecurityTrust(?:Html|Script|Url|"
                                  r"ResourceUrl|Style)"):
        if args:
            _sink(f, taint, "js/unsafe-html-binding", match.start(), f.arg(args[0]),
                  unknown_ok=True)

    # SSTI: template source itself comes from the request.
    for match, args, _ in f.calls(r"\b(?:ejs|pug|jade|nunjucks|handlebars|Handlebars|"
                                  r"_\s*\.\s*template|mustache|Mustache)"
                                  r"\s*\.\s*(?:render|compile|renderString|template)"):
        if args:
            _sink(f, taint, "js/ssti", match.start(), f.arg(args[0]))

    # NoSQL injection: the whole filter is request data, or $where is built.
    mongo = r"\.\s*(?:find|findOne|findOneAndUpdate|findOneAndDelete|updateOne|" \
            r"updateMany|deleteOne|deleteMany|countDocuments|replaceOne)"
    for match, args, _ in f.calls(mongo):
        if not args:
            continue
        first = f.arg(args[0]).strip()
        whole = re.fullmatch(r"[\w$]+(?:\s*\.\s*[\w$]+|\s*\[[^\]]*\])*", first) or \
            re.match(r"\{\s*\.\.\.", first)
        if whole:
            _sink(f, taint, "js/nosql-injection", match.start(), first)
        elif "$where" in plain[args[0][0]:args[0][1]]:
            where = re.search(r"\$where\s*:\s*([^,}]+)", f.arg(args[0]))
            if where and not _is_literal(where.group(1)):
                _sink(f, taint, "js/nosql-injection", match.start(), where.group(1),
                      unknown_ok=True)
    for match in re.finditer(r"\$where\s*:", plain):
        value = m[match.end():taint._rhs_end(match.end())]
        if re.search(r"\+|\$\{", value) and not _is_literal(value.strip().rstrip(",}")):
            _sink(f, taint, "js/nosql-injection", match.start(), value, unknown_ok=True)

    # Prototype pollution: deep merge/set fed request data (not Object.assign).
    for match, args, _ in f.calls(r"(?:_\s*\.\s*(?:merge|set|defaultsDeep|mergeWith)|"
                                  r"\b(?:merge|defaultsDeep)\s*(?=\())"):
        for span in args[1:] or args:
            before = len(f.hits)
            _sink(f, taint, "js/prototype-pollution", match.start(), f.arg(span))
            if len(f.hits) > before:
                break

    # JWT: 'none' algorithm, and decode-without-verify feeding auth.
    for match in re.finditer(r"\balgorithms?\s*:\s*(\[[^\]]*\]|['\"][^'\"]*['\"])", plain):
        if re.search(r"['\"]none['\"]", match.group(1)):
            f.add("js/jwt-none", match.start())
    for match, _args, _ in f.calls(r"\bjwt\s*\.\s*decode"):
        start, _ = f.statement(match.start())
        assigned = re.search(r"(?:const|let|var)?\s*(\{[^}]*\}|[\w$]+)\s*=\s*"
                             r"(?:await\s+)?$", m[start:match.start()])
        auth = re.compile(r"\b(?:role|isAdmin|admin|userId|user_id|sub|id|email|"
                          r"permissions|scope|tenantId)\b")
        used_for_auth = False
        if assigned:
            target = assigned.group(1)
            if target.startswith("{"):
                used_for_auth = bool(auth.search(target))
            else:
                rest = m[match.end():match.end() + 4000]
                used_for_auth = bool(
                    re.search(r"\b" + re.escape(target) + r"\s*\.\s*" + auth.pattern, rest)
                    or re.search(r"\b(?:req|request|session|res\.locals)\s*\.\s*"
                                 r"(?:user|auth|session)\s*=\s*" + re.escape(target) + r"\b",
                                 rest))
        else:  # jwt.decode(t).role inline
            used_for_auth = bool(re.match(r"\s*\)\s*\.\s*" + auth.pattern,
                                          m[match.end():match.end() + 60]))
        if used_for_auth:
            f.add("js/jwt-decode-no-verify", match.start())

    # TLS off, with a mechanical fix.
    for match in re.finditer(r"\b(rejectUnauthorized|strictSSL)\s*:\s*(false)\b", m):
        fix = f.make_fix([(match.start(2), match.end(2), "true")],
                         "Verify the server certificate; use a CA option for "
                         "private/self-signed certificates instead.")
        f.add("js/tls-off", match.start(), fix=fix)

    # Math.random for a secret-named value.
    for match in re.finditer(r"\bMath\s*\.\s*random\s*\(", m):
        start, end = f.statement(match.start())
        if _SECRET_NAME.search(m[start:end]):
            f.add("js/weak-random", match.start())

    # SSRF / open redirect: tainted URL only.
    for match, args, _ in f.calls(r"(?:\bfetch|\baxios(?:\s*\.\s*(?:get|post|put|"
                                  r"delete|head|request))?|\bgot|\bhttps?\s*\.\s*"
                                  r"(?:get|request)|\brequest)"):
        if args:
            _sink(f, taint, "js/ssrf", match.start(), f.arg(args[0]))
    for match, args, _ in f.calls(r"\.\s*redirect"):
        if args:
            target = args[-1] if len(args) > 1 else args[0]
            _sink(f, taint, "js/open-redirect", match.start(), f.arg(target))
    for match in re.finditer(r"\b(?:window\s*\.\s*)?location\s*(?:\.\s*href\s*)?="
                             r"(?![=>])", m):
        rhs = m[match.end():taint._rhs_end(match.end())]
        _sink(f, taint, "js/open-redirect", match.start(), rhs)

    # postMessage handler without an origin check in its body.
    for match in re.finditer(r"addEventListener\s*\(\s*(['\"])message\1|"
                             r"\bonmessage\s*=", plain):
        body = m[match.end():match.end() + 3000]
        brace = body.find("{")
        scope = body[brace:brace + 2500] if brace >= 0 else body[:800]
        if not re.search(r"\.\s*origin\b", scope):
            f.add("js/postmessage-origin", match.start(), "medium")

    # Explicitly insecure cookies.
    for match, args, _ in f.calls(r"\.\s*cookie"):
        if len(args) < 3:
            continue
        options = plain[args[2][0]:args[2][1]]
        insecure = re.search(r"\bhttpOnly\s*:\s*false\b", options)
        no_secure = re.search(r"\bsecure\s*:\s*(false)\b", options)
        samesite_none = re.search(r"\bsameSite\s*:\s*['\"]none['\"]", options) and \
            not re.search(r"\bsecure\s*:\s*true\b", options)
        if insecure or no_secure or samesite_none:
            cookie_fix: Fix | None = None
            if no_secure:
                at = args[2][0] + no_secure.start(1)
                cookie_fix = f.make_fix([(at, at + 5, "true")],
                                        "Only send the cookie over HTTPS.")
            f.add("js/insecure-cookie", match.start(), fix=cookie_fix)

    # CORS '*' together with credentials, in one options object or header set.
    for match in re.finditer(r"\borigin\s*:\s*['\"]\*['\"]", plain):
        window = plain[max(0, match.start() - 300):match.end() + 300]
        if re.search(r"\bcredentials\s*:\s*true\b", window):
            f.add("js/cors-credentials", match.start())
    if re.search(r"Access-Control-Allow-Origin['\"]?\s*[:,]\s*['\"]\*['\"]", plain) and \
            re.search(r"Access-Control-Allow-Credentials['\"]?\s*[:,]\s*['\"]true['\"]",
                      plain):
        at = plain.find("Access-Control-Allow-Origin")
        f.add("js/cors-credentials", at)


# --------------------------------------------------------------------------
# Go
# --------------------------------------------------------------------------

def _go_rules(f: _File, taint: _Taint) -> None:
    m, plain = f.masked, f.plain

    for match in re.finditer(r"\bInsecureSkipVerify\s*:\s*(true)\b", m):
        fix = f.make_fix([(match.start(1), match.end(1), "false")],
                         "Verify the server certificate; set RootCAs for a "
                         "private CA instead.")
        f.add("go/tls-off", match.start(), fix=fix)

    for match, args, _ in f.calls(r"\btemplate\s*\.\s*HTML"):
        if args:
            _sink(f, taint, "go/template-html", match.start(), f.arg(args[0]),
                  unknown_ok=True)

    if '"text/template"' in plain:
        for match, args, _ in f.calls(r"\.\s*Execute(?:Template)?"):
            if args and re.fullmatch(r"\s*(?:w|rw|res|resp|writer|responseWriter)\s*",
                                     f.arg(args[0])):
                f.add("go/text-template-http", match.start())

    for match, args, _ in f.calls(r"\bhttp\s*\.\s*(?:Get|Post|Head|PostForm)|"
                                  r"\.\s*(?:Get|Head)\s*(?=\()"):
        if args and not re.search(r"\b(?:cache|store|session|cookie|header)s?\s*$",
                                  m[max(0, match.start() - 30):match.start()], re.I):
            _sink(f, taint, "go/ssrf", match.start(), f.arg(args[0]))

    # Zip slip: Join with an archive entry name, written, no containment check.
    guarded = re.search(r"\bfilepath\s*\.\s*IsLocal\s*\(|"
                        r"\bstrings\s*\.\s*HasPrefix\s*\([^)]*filepath\s*\.\s*Clean", m)
    if not guarded:
        entry = re.compile(r"\b\w+\s*\.\s*(?:Name|Filename)\b")
        for match, args, _ in f.calls(r"\bos\s*\.\s*(?:Create|OpenFile|WriteFile)|"
                                      r"\bioutil\s*\.\s*WriteFile"):
            if not args:
                continue
            target = f.arg(args[0])
            state = taint.state_at(match.start())
            joined = "filepath.Join" in target or "filepath.Clean" in target
            var_from_join = any(
                state.get(re.sub(r"\s+", "", target.strip())) == "tainted"
                for _ in [0]) if re.fullmatch(r"\s*\w+\s*", target) else False
            if (joined and entry.search(target)) or var_from_join:
                f.add("go/zip-slip", match.start())
        # Taint the Join result so the var_from_join path above can see it:
        # handled by _go_zip_taint pre-pass in analyze_web.

    for match, _args, _close in f.calls(r"\.\s*ParseUnverified|\bParseUnverified"):
        f.add("go/jwt-unverified", match.start())

    for match in re.finditer(r'"crypto/(des|rc4)"|\b(des|rc4)\s*\.\s*NewCipher\s*\(',
                             plain):
        f.add("go/weak-crypto", match.start())

    if '"math/rand"' in plain:
        for match in re.finditer(r"\brand\s*\.\s*(?:Intn|Int|Int63|Read|Float64|"
                                 r"Perm|Shuffle)\s*\(", m):
            start, end = f.statement(match.start())
            context = m[max(0, start - 200):end]
            if _SECRET_NAME.search(m[start:end]) or \
                    re.search(r"func\s+\w*(?:[Tt]oken|[Ss]ecret|[Ss]ession|[Pp]assword)",
                              context):
                f.add("go/weak-random", match.start())


def _go_zip_taint(f: _File, taint: _Taint) -> None:
    """Mark filepath.Join(dir, entry.Name) results as tainted for zip-slip.

    The generic taint pass only knows request sources; an archive entry name
    is attacker-controlled in the same way.
    """
    for at, targets, _op, rhs in taint.events:
        if "filepath.Join" in rhs and re.search(r"\b\w+\s*\.\s*(?:Name|Filename)\b", rhs):
            taint.events.append((at, targets, "=", "r.FormValue(\"x\")"))
    taint.events.sort()


# --------------------------------------------------------------------------
# PHP
# --------------------------------------------------------------------------

def _php_rules(f: _File, taint: _Taint) -> None:
    m, plain = f.masked, f.plain

    for match in re.finditer(r"(?:\becho\b|\bprint\b|<\?=)", m):
        rhs = m[match.end():taint._rhs_end(match.end())]
        # echo $twig->render('page', ['name' => $_GET['name']]) is escaped
        # by the template engine; the input is data, not markup.
        rhs = re.sub(r"->\s*(?:render|display|fetch|createTemplate)\s*\((?:[^()]|\([^()]*\))*\)",
                     "''", rhs)
        _sink(f, taint, "php/xss", match.start(), rhs)

    for match, args, _ in f.calls(r"\bunserialize"):
        if not args:
            continue
        options = plain[args[1][0]:args[1][1]] if len(args) > 1 else ""
        if re.search(r"allowed_classes['\"]?\s*=>\s*false", options):
            continue
        _sink(f, taint, "php/unserialize", match.start(), f.arg(args[0]),
              unknown_ok=True)

    for match, args, _ in f.calls(r"->\s*createTemplate"):
        if args:
            _sink(f, taint, "php/ssti", match.start(), f.arg(args[0]),
                  unknown_ok=True)

    for match, args, _ in f.calls(r"\bextract"):
        if args:
            _sink(f, taint, "php/extract-input", match.start(), f.arg(args[0]))

    for match, args, _ in f.calls(r"\b(?:md5|sha1)"):
        if args and re.search(r"pass|pwd|secret", plain[args[0][0]:args[0][1]], re.I):
            f.add("php/weak-password-hash", match.start())

    for match in re.finditer(r"(?<![=!<>])(==|!=)(?!=)", m):
        start, end = f.statement(match.start())
        stmt = plain[start:end]
        sensitive = re.search(r"\$(?:\w*(?:hash|token|secret|password|passwd|signature|"
                              r"hmac)\w*)|\b(?:md5|sha1|hash|hash_hmac)\s*\(", stmt, re.I)
        if sensitive and not re.search(r"\bnull\b|\btrue\b|\bfalse\b|\bcount\s*\(",
                                       stmt):
            fix = f.make_fix([(match.start(1), match.end(1),
                               "===" if match.group(1) == "==" else "!==")],
                             "Strict comparison avoids type-juggling bypasses; "
                             "use hash_equals() for secrets.")
            f.add("php/loose-compare", match.start(), fix=fix)

    for match in re.finditer(r"\bCURLOPT_SSL_VERIFYPEER\s*,\s*(false|0)\b", m):
        fix = f.make_fix([(match.start(1), match.end(1), "true")],
                         "Verify the server certificate; set CURLOPT_CAINFO for "
                         "a private CA instead.")
        f.add("php/tls-off", match.start(), fix=fix)
    for match in re.finditer(r"\bCURLOPT_SSL_VERIFYHOST\s*,\s*(false|0|1)\b", m):
        fix = f.make_fix([(match.start(1), match.end(1), "2")],
                         "Verify that the certificate matches the host name.")
        f.add("php/tls-off", match.start(), fix=fix)

    for match in re.finditer(r"\bLIBXML_NOENT\b", m):
        # Remove "LIBXML_NOENT |", "| LIBXML_NOENT", or a lone argument -> 0.
        before = m[max(0, match.start() - 40):match.start()]
        after = m[match.end():match.end() + 40]
        if re.search(r"\|\s*$", before):
            span = (match.start() - (len(before) - before.rfind("|")), match.end(), "")
        elif re.match(r"\s*\|", after):
            span = (match.start(), match.end() + after.index("|") + 1, "")
        else:
            span = (match.start(), match.end(), "0")
        fix = f.make_fix([span], "Do not substitute external entities; "
                                 "libxml2 disables them by default.")
        f.add("php/xxe", match.start(), fix=fix)


# --------------------------------------------------------------------------
# Ruby
# --------------------------------------------------------------------------

def _rb_rules(f: _File, taint: _Taint) -> None:
    m = f.masked

    for match, args, _ in f.calls(r"(?<![\w.:])raw"):
        if args:
            _sink(f, taint, "rb/xss", match.start(), f.arg(args[0]))
    for match in re.finditer(r"\.\s*html_safe\b", m):
        start = max(m.rfind(";", 0, match.start()), m.rfind("\n", 0, match.start()),
                    m.rfind("=", 0, match.start())) + 1
        _sink(f, taint, "rb/xss", match.start(), m[start:match.start()])

    # Marshal.load / YAML.unsafe_load only; plain YAML.load is not flagged
    # (Psych 4 made it safe_load by default).
    for match, args, _ in f.calls(r"\bMarshal\s*\.\s*load|\b(?:YAML|Psych)\s*\.\s*"
                                  r"unsafe_load"):
        if args and "Marshal.dump" not in f.arg(args[0]):
            _sink(f, taint, "rb/unsafe-deserialize", match.start(), f.arg(args[0]),
                  unknown_ok=True)

    for match in re.finditer(r"\bparams\s*(?:\.\s*require\s*\([^)]*\)\s*)?\.\s*permit!",
                             m):
        f.add("rb/mass-assignment", match.start())

    for match in re.finditer(r"\bVERIFY_NONE\b", m):
        fix = f.make_fix([(match.start(), match.end(), "VERIFY_PEER")],
                         "Verify the server certificate; configure a CA file "
                         "for a private CA instead.")
        f.add("rb/tls-off", match.start(), fix=fix)

    for match, args, _ in f.calls(r"\bDigest\s*::\s*(?:MD5|SHA1)\s*\.\s*"
                                  r"(?:hexdigest|digest|base64digest)"):
        if args and re.search(r"pass|pwd|secret", f.plain[args[0][0]:args[0][1]], re.I):
            f.add("rb/weak-password-hash", match.start())


# --------------------------------------------------------------------------
# C / C++
# --------------------------------------------------------------------------

def _c_rules(f: _File, taint: _Taint) -> None:
    m, plain = f.masked, f.plain

    for match, args, _ in f.calls(r"(?<![\w.])(gets|strcpy|strcat|sprintf|vsprintf)"):
        if not args:
            continue
        # A declaration/prototype (char *strcpy(char *, const char *);) has
        # type keywords as arguments and no assignment before it.
        if re.match(r"\s*(?:const\s+)?(?:char|void|int|unsigned|size_t|long)\b",
                    f.arg(args[0])):
            continue  # prototype/declaration, not a call
        severity = None if match.group(1) == "gets" else "medium"
        f.add("c/unsafe-string", match.start(), severity=severity)

    for match, args, _ in f.calls(r"(?<![\w.])(scanf|fscanf|sscanf|vscanf)"):
        fmt_index = 0 if match.group(1) in {"scanf", "vscanf"} else 1
        if len(args) <= fmt_index:
            continue
        fmt = plain[args[fmt_index][0]:args[fmt_index][1]].strip()
        literal = re.fullmatch(r'"([^"]*)"', fmt)
        if literal and re.search(r"%(?!\d|\*)\s*(?:\[[^\]]*\]|s\b)", literal.group(1)):
            f.add("c/scanf-unbounded", match.start())

    for match, args, _ in f.calls(r"(?<![\w.])(printf|fprintf|syslog|vprintf)"):
        fmt_index = 0 if match.group(1) in {"printf", "vprintf"} else 1
        if len(args) != fmt_index + 1:
            continue  # format plus arguments, or nothing: not this bug
        fmt = f.arg(args[fmt_index]).strip()
        if _is_literal(fmt):
            continue
        insert_at = args[fmt_index][0] + (len(f.arg(args[fmt_index])) -
                                          len(f.arg(args[fmt_index]).lstrip()))
        fix = f.make_fix([(insert_at, insert_at, '"%s", ')],
                         "Print the value as data, not as a format string.")
        f.add("c/format-string", match.start(), fix=fix)

    for match, _args, _close in f.calls(r"(?<![\w.])(?:tmpnam|mktemp)"):
        f.add("c/insecure-tempfile", match.start())

    for match in re.finditer(r"\bCURLOPT_SSL_VERIFYPEER\s*,\s*(0L?|false)\b", m):
        fix = f.make_fix([(match.start(1), match.end(1), "1L")],
                         "Verify the server certificate; set CURLOPT_CAINFO for "
                         "a private CA instead.")
        f.add("c/tls-off", match.start(), fix=fix)
    for match in re.finditer(r"\bCURLOPT_SSL_VERIFYHOST\s*,\s*(0L?|1L?)\b", m):
        fix = f.make_fix([(match.start(1), match.end(1), "2L")],
                         "Verify that the certificate matches the host name.")
        f.add("c/tls-off", match.start(), fix=fix)


# --------------------------------------------------------------------------
# Python extras
# --------------------------------------------------------------------------

_NESTED_QUANTIFIER = re.compile(
    r"\((?:\?:)?[^()]*(?:[+*]|\{\d+,\d*\})[^()]*\)\s*(?:[+*]|\{\d+,\d*\})")


def _py_rules(f: _File, taint: _Taint) -> None:
    m, plain = f.masked, f.plain

    for match, args, _ in f.calls(r"\brender_template_string|\bTemplate"):
        if not args:
            continue
        first_plain = plain[args[0][0]:args[0][1]].strip()
        if re.match(r"[fF]['\"]", first_plain) and "{" in first_plain:
            f.add("py/ssti", match.start())
        else:
            _sink(f, taint, "py/ssti", match.start(), f.arg(args[0]))

    tarfile = bool(re.search(r"\btarfile\b", m))
    for match, args, close in f.calls(r"\.\s*extractall"):
        arg_text = m[args[0][0]:close] if args else ""
        if "filter" in arg_text:
            continue
        fix = None
        if tarfile:
            insert = ", filter='data'" if args else "filter='data'"
            fix = f.make_fix([(close, close, insert)],
                             "The 'data' filter rejects entries that would "
                             "write outside the destination.")
        f.add("py/zip-slip", match.start(), fix=fix)

    # ReDoS: nested-quantifier pattern applied to input. The pattern may be
    # inline or a compiled variable.
    dangerous: dict[str, int] = {}
    for match in re.finditer(r"\bre\s*\.\s*compile\s*\(\s*[rR]?(['\"])((?:(?!\1).)*)\1",
                             plain):
        if _NESTED_QUANTIFIER.search(match.group(2)):
            start, _ = f.statement(match.start())
            assigned = re.search(r"([A-Za-z_]\w*)\s*=\s*$", m[start:match.start()])
            if assigned:
                dangerous[assigned.group(1)] = match.start()
    for match, args, _ in f.calls(r"\bre\s*\.\s*(?:match|search|fullmatch|findall|"
                                  r"finditer|sub)"):
        if len(args) < 2:
            continue
        pattern = plain[args[0][0]:args[0][1]].strip()
        literal = re.fullmatch(r"[rR]?(['\"])((?:(?!\1).)*)\1", pattern)
        if literal and _NESTED_QUANTIFIER.search(literal.group(2)):
            if taint.classify(f.arg(args[1]), match.start()) == "tainted":
                f.add("py/redos", match.start(), "medium")
    for name, _at in dangerous.items():
        for match, args, _ in f.calls(r"\b" + re.escape(name) +
                                      r"\s*\.\s*(?:match|search|fullmatch|findall)"):
            if args and taint.classify(f.arg(args[0]), match.start()) == "tainted":
                f.add("py/redos", match.start(), "medium")


# --------------------------------------------------------------------------
# Dispatch
# --------------------------------------------------------------------------

_SUFFIX_LANG = {
    ".js": "js", ".jsx": "js", ".ts": "js", ".tsx": "js", ".mjs": "js",
    ".cjs": "js", ".vue": "js",
    ".go": "go",
    ".php": "php",
    ".rb": "rb", ".erb": "rb",
    ".c": "c", ".h": "c", ".cpp": "c", ".cc": "c", ".cxx": "c",
    ".hpp": "c", ".hh": "c",
    ".py": "py",
}

_RULE_FUNCS = {"js": _js_rules, "go": _go_rules, "php": _php_rules,
               "rb": _rb_rules, "c": _c_rules, "py": _py_rules}


def analyze_web(path: str, data: bytes) -> list[Hit]:
    """Findings for one file, ordered by line; [] for unsupported suffixes."""
    suffix = "." + path.rsplit(".", 1)[-1].lower() if "." in path else ""
    lang = _SUFFIX_LANG.get(suffix)
    if lang is None or not data:
        return []
    f = _File(data, lang)
    taint = _Taint(f)
    if lang == "go":
        _go_zip_taint(f, taint)
    _RULE_FUNCS[lang](f, taint)
    return unique_hits(f.hits, prefer_high=True)
