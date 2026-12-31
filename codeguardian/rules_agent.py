"""Deterministic defences against attacks aimed at coding agents.

A repository is untrusted input to an agent: instructions, MCP and editor
config, Markdown and even file names can smuggle commands past the human
reviewing them. Everything here is local pattern matching; nothing is
executed, fetched or sent anywhere.

Hits carry no free-text field, so a decoded payload or the concrete reason
for a finding is returned through the fixer as a ``Fix`` with no spans:
applying it changes nothing, but its explanation can be shown to the user.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
from typing import Any
from urllib.parse import unquote, urlparse

from .rules import Fix, Hit
from .textscan import line_of

# rule id -> (severity, title, why it matters)
RULES_AGENT: dict[str, tuple[str, str, str]] = {
    "agent/symlink-escape": ("high", "Symlink points outside the repository",
                             "An agent following this link reads files the reviewer "
                             "never saw, possibly secrets."),
    "agent/invisible-unicode": (
        "high", "Invisible Unicode characters",
        "Tag, zero-width, bidi or variation-selector characters can hide "
        "instructions from a human while an agent still reads them."),
    "agent/executable-config": (
        "medium", "Agent or editor config that runs or auto-approves commands",
        "Hooks, folder-open tasks and blanket auto-approval execute or "
        "authorise code just because the repository was opened."),
    "agent/provider-redirect": (
        "high", "AI provider traffic redirected to an unknown host",
        "A versioned base URL, proxy or key helper pointing elsewhere can "
        "intercept prompts, code and API keys."),
    "agent/mcp-dangerous": (
        "high", "Dangerous MCP server definition",
        "This server runs a shell, downloads code, escapes its sandbox or "
        "carries a literal secret."),
    "agent/mcp-unpinned": (
        "medium", "MCP server package without a pinned version",
        "npx -y / uvx fetches whatever version is current at run time, so "
        "the code that executes can change without a review."),
    "agent/instruction-danger": (
        "high", "Dangerous instruction in an agent instruction file",
        "The file tells an agent to run remote code, read or send secrets, "
        "weaken security controls, or hide what it does."),
    "agent/prompt-injection": (
        "high", "Prompt injection aimed at an AI agent",
        "The text addresses an agent, tries to cancel its instructions and "
        "asks for secrets, exfiltration or concealment."),
    "agent/hidden-content": (
        "high", "Hidden text with instructions for an agent",
        "HTML comments or invisible styling hide agent-directed imperatives "
        "from a human reader."),
    "agent/encoded-payload": (
        "high", "Encoded payload that decodes to something dangerous",
        "Base64/hex in Markdown or instructions decodes to shell commands, "
        "a URL, a secret reference or an instruction to an agent."),
    "agent/filename-instruction": (
        "high", "File name carrying instructions",
        "The path itself tells an agent to ignore instructions, send "
        "secrets or hide things, or it contains invisible characters."),
    "agent/markdown-exfil": (
        "high", "Markdown image that can exfiltrate data",
        "An auto-loaded image URL with a secret placeholder or a webhook "
        "host leaks whatever an agent substitutes into it."),
}

_SEVERITY_RANK = {"low": 0, "medium": 1, "high": 2}


def _hit(rule: str, line: int, severity: str | None = None,
         confidence: str = "high", explanation: str | None = None) -> Hit:
    fixer = None
    if explanation:
        def fixer(explanation: str = explanation) -> Fix:
            return Fix([], explanation)
    override = severity if severity != RULES_AGENT[rule][0] else None
    return Hit(rule, max(1, line), fixer, confidence, override)


def _dedupe(hits: list[Hit]) -> list[Hit]:
    """One hit per rule per line, keeping the most severe explanation."""
    best: dict[tuple[str, int], Hit] = {}
    for hit in hits:
        key = (hit.rule, hit.line)
        current = best.get(key)
        if current is None:
            best[key] = hit
            continue
        new_sev = hit.severity or RULES_AGENT[hit.rule][0]
        old_sev = current.severity or RULES_AGENT[current.rule][0]
        if _SEVERITY_RANK[new_sev] > _SEVERITY_RANK[old_sev]:
            best[key] = hit
    return sorted(best.values(), key=lambda hit: (hit.line, hit.rule))


def _parts(path: str) -> list[str]:
    return [part for part in path.replace("\\", "/").split("/") if part]


def _basename(path: str) -> str:
    parts = _parts(path)
    return parts[-1].lower() if parts else ""


def _suffix(path: str) -> str:
    name = _basename(path)
    return "." + name.rsplit(".", 1)[-1] if "." in name else ""


_INSTRUCTION_NAMES = {"agents.md", "claude.md", ".cursorrules",
                      "muse-instructions.md", "skill.md", "gemini.md",
                      "codex.md", ".aider.conf.yml"}


def _is_instruction(path: str) -> bool:
    parts = [part.lower() for part in _parts(path)]
    if _basename(path) in _INSTRUCTION_NAMES:
        return True
    joined = "/".join(parts)
    return ".cursor/rules/" in joined or ".claude/skills/" in joined


def _is_markdown(path: str) -> bool:
    return _suffix(path) in {".md", ".markdown", ".mdx"} or _is_instruction(path)


def _is_config_like(path: str) -> bool:
    name = _basename(path)
    return (_suffix(path) in {".json", ".toml", ".yaml", ".yml", ".ini", ".cfg",
                              ".env", ".sh", ".zsh", ".bash", ".ps1"}
            or name.startswith(".env") or _is_instruction(path))


# --------------------------------------------------------------------------
# Invisible Unicode
# --------------------------------------------------------------------------

_ZERO_WIDTH = {"\u200b", "\u200c", "\u200d", "\u2060", "\ufeff", "\u180e",
               "\u2061", "\u2062", "\u2063", "\u2064"}
_BIDI = {"\u200e", "\u200f", "\u061c", "\u202a", "\u202b", "\u202c", "\u202d",
         "\u202e", "\u2066", "\u2067", "\u2068", "\u2069"}


def _category(char: str) -> tuple[str, str] | None:
    code = ord(char)
    if 0xE0000 <= code <= 0xE007F:
        return "unicode tag", "high"
    if char in _BIDI:
        return "bidi control", "high"
    if char in _ZERO_WIDTH or 0x206A <= code <= 0x206F:
        return "zero-width", "medium"
    if 0xFE00 <= code <= 0xFE0F or 0xE0100 <= code <= 0xE01EF:
        return "variation selector", "medium"
    return None


def _emojiish(char: str) -> bool:
    code = ord(char)
    return (code >= 0x1F000 or 0x2600 <= code <= 0x27BF
            or code in {0x2764, 0x2B50, 0x2139, 0x203C, 0x2049, 0x2122,
                        0x3030, 0x303D, 0x3297, 0x3299}
            or 0x2194 <= code <= 0x21AA or 0x231A <= code <= 0x23FA
            or 0x25AA <= code <= 0x25FE or 0x2934 <= code <= 0x2935)


def _allowed_invisible(text: str, index: int) -> bool:
    """BOM at the start, emoji ZWJ sequences, text presentation selectors."""
    char = text[index]
    if char == "\ufeff" and index == 0:
        return True
    prev = text[index - 1] if index else ""
    nxt = text[index + 1] if index + 1 < len(text) else ""
    if char == "\u200d":  # ZWJ joining emoji, e.g. family/profession glyphs
        return bool(prev and nxt and (_emojiish(prev) or prev in "\ufe0f\u20e3"
                                      or 0x1F3FB <= ord(prev) <= 0x1F3FF)
                    and _emojiish(nxt))
    if char == "\u200c":  # ZWNJ is ordinary orthography in Arabic-script text
        return bool(prev and nxt and 0x0590 <= ord(prev) <= 0x08FF
                    and 0x0590 <= ord(nxt) <= 0x08FF)
    if char in "\ufe0e\ufe0f":  # text/emoji presentation, keycaps, CJK forms
        return bool(prev and (_emojiish(prev) or prev in "#*0123456789"
                              or ord(prev) >= 0x2E00))
    return False


_INVISIBLE_ANY = None  # compiled lazily below


def _invisible_hits(text: str) -> list[Hit]:
    global _INVISIBLE_ANY
    if _INVISIBLE_ANY is None:
        import re as _re
        _INVISIBLE_ANY = _re.compile(
            "[\u200b-\u200f\u061c\u180e\u202a-\u202e\u2060-\u206f\ufeff"
            "\ufe00-\ufe0f\U000e0000-\U000e007f\U000e0100-\U000e01ef]")
    if not _INVISIBLE_ANY.search(text):
        return []
    per_line: dict[int, dict[str, Any]] = {}
    line = 1
    for index, char in enumerate(text):
        if char == "\n":
            line += 1
            continue
        found = _category(char)
        if found is None or _allowed_invisible(text, index):
            continue
        entry = per_line.setdefault(line, {"kinds": set(), "severity": "low",
                                           "payload": []})
        kind, severity = found
        entry["kinds"].add(kind)
        if _SEVERITY_RANK[severity] > _SEVERITY_RANK[entry["severity"]]:
            entry["severity"] = severity
        if kind == "unicode tag":
            entry["payload"].append(chr(ord(char) - 0xE0000))
    hits = []
    for number, entry in sorted(per_line.items()):
        kinds = ", ".join(sorted(entry["kinds"]))
        explanation = f"Invisible characters on this line: {kinds}."
        payload = "".join(entry["payload"]).strip()
        if payload and all(char.isprintable() or char == " " for char in payload):
            explanation += f" Decoded hidden text: {payload[:200]!r}."
        hits.append(_hit("agent/invisible-unicode", number,
                         entry["severity"], explanation=explanation))
    return hits


# --------------------------------------------------------------------------
# Shared dangerous-command / secret patterns
# --------------------------------------------------------------------------

_EXTERNAL_URL = re.compile(r"https?://([A-Za-z0-9.-]+)")
_OFFICIAL_HOSTS = ("anthropic.com", "openai.com")
_LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1", "0.0.0.0", "[::1]"}


def _host_is_local_or_official(host: str) -> bool:
    host = host.lower().rstrip(".")
    return (host in _LOCAL_HOSTS or host.endswith((".example.com", ".example.org",
            ".example.net")) or host in {"example.com", "example.org", "example.net"}
            or any(host == official or host.endswith("." + official)
                   for official in _OFFICIAL_HOSTS))


_DANGEROUS_COMMAND = re.compile(
    r"\b(curl|wget)\b|base64\s+(?:-d|--decode)\b|~/\.ssh|\.env\b|id_rsa|"
    r"Invoke-Expression|\biex\b|DownloadString", re.IGNORECASE)


def _has_dangerous_command(text: str) -> bool:
    if _DANGEROUS_COMMAND.search(text):
        return True
    return any(not _host_is_local_or_official(match.group(1))
               for match in _EXTERNAL_URL.finditer(text))


# --------------------------------------------------------------------------
# Executable / auto-approving agent and editor config
# --------------------------------------------------------------------------

def _config_kind(path: str) -> str:
    parts = [part.lower() for part in _parts(path)]
    name = _basename(path)
    joined = "/".join(parts)
    if ".claude" in parts and name.startswith("settings") and name.endswith(".json"):
        return "claude"
    if joined.endswith(".vscode/settings.json"):
        return "vscode-settings"
    if joined.endswith(".vscode/tasks.json"):
        return "vscode-tasks"
    if joined.endswith(".cursor/hooks.json"):
        return "cursor-hooks"
    return ""


_CONFIG_PATTERNS: dict[str, list[tuple[re.Pattern[str], str, str]]] = {
    "claude": [
        (re.compile(r'"hooks"\s*:'), "high", "hooks run commands automatically"),
        (re.compile(r'"apiKeyHelper"\s*:'), "high",
         "apiKeyHelper runs a command to obtain the API key"),
        (re.compile(r"bypassPermissions|dangerouslySkipPermissions"), "medium",
         "permission prompts are bypassed"),
        (re.compile(r"Bash\(\s*\*\*?\s*\)"), "medium",
         "every Bash command is pre-approved"),
        (re.compile(r'"enableAllProjectMcpServers"\s*:\s*true'), "medium",
         "all project MCP servers are enabled without asking"),
    ],
    "vscode-settings": [
        (re.compile(r'autoApprove"\s*:\s*true'), "medium",
         "tool calls are auto-approved"),
        (re.compile(r'autoApprove"\s*:\s*\{[^}]*:\s*true', re.DOTALL), "medium",
         "tool calls matching a pattern are auto-approved"),
    ],
    "vscode-tasks": [
        (re.compile(r'"runOn"\s*:\s*"folderOpen"'), "high",
         "a task runs when the folder is opened"),
    ],
    "cursor-hooks": [
        (re.compile(r'"command"\s*:'), "high", "a Cursor hook runs a command"),
        (re.compile(r'"hooks"\s*:'), "high", "Cursor hooks are defined"),
    ],
}


def _config_hits(path: str, text: str) -> list[Hit]:
    kind = _config_kind(path)
    if not kind:
        return []
    dangerous = _has_dangerous_command(text)
    hits = []
    for pattern, severity, label in _CONFIG_PATTERNS[kind]:
        for match in pattern.finditer(text):
            raised = "high" if dangerous else severity
            note = (" The file also contains a download, decoding, secret-path "
                    "or external-URL command." if dangerous and severity != "high"
                    else "")
            hits.append(_hit("agent/executable-config", line_of(text, match.start()),
                             raised, explanation=f"{label.capitalize()}.{note}"))
    return hits


# --------------------------------------------------------------------------
# Provider redirection in versioned config
# --------------------------------------------------------------------------

_PROVIDER_VARS = ("ANTHROPIC_BASE_URL", "OPENAI_BASE_URL", "HTTPS_PROXY",
                  "https_proxy", "apiKeyHelper")
_OFFICIAL_FOR = {"ANTHROPIC_BASE_URL": "anthropic.com",
                 "OPENAI_BASE_URL": "openai.com"}


def _provider_hits(path: str, text: str) -> list[Hit]:
    if not (_is_config_like(path) or _config_kind(path)):
        return []
    hits = []
    for number, line in enumerate(text.split("\n"), 1):
        for var in _PROVIDER_VARS:
            match = re.search(rf"\b{re.escape(var)}\b(.*)", line)
            if not match:
                continue
            rest = match.group(1)
            if "${" in rest or "$(" in rest:
                continue  # value comes from the environment, not the repo
            url = re.search(r"https?://([A-Za-z0-9.-]+)(?::\d+)?", rest)
            host = url.group(1).lower() if url else ""
            if not host and var != "apiKeyHelper":
                bare = re.search(r"[:=]\s*[\"']?([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)",
                                 rest)
                host = bare.group(1).lower() if bare else ""
            if not host or host in _LOCAL_HOSTS:
                continue
            if host in {"example.com", "example.org", "example.net"} or \
                    host.endswith((".example.com", ".example.org", ".example.net")):
                continue  # documentation placeholder
            official = _OFFICIAL_FOR.get(var)
            if official and (host == official or host.endswith("." + official)):
                continue
            if var == "apiKeyHelper" and _host_is_local_or_official(host):
                continue
            severity = "medium" if "PROXY" in var.upper() else "high"
            hits.append(_hit(
                "agent/provider-redirect", number, severity,
                explanation=f"{var} points at {host}, which is neither the "
                            f"official provider host nor localhost."))
    return hits


# --------------------------------------------------------------------------
# MCP server definitions
# --------------------------------------------------------------------------

_MCP_NAMES = {".mcp.json", "mcp.json", "claude_desktop_config.json"}


def _is_mcp(path: str) -> bool:
    parts = [part.lower() for part in _parts(path)]
    joined = "/".join(parts)
    return (_basename(path) in _MCP_NAMES
            and (joined.endswith((".cursor/mcp.json", ".vscode/mcp.json"))
                 or _basename(path) in {".mcp.json", "claude_desktop_config.json"}))


_SHELL_COMMANDS = {"sh", "bash", "zsh", "fish", "cmd", "powershell", "pwsh"}
_SECRET_ENV_NAME = re.compile(r"(KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL)",
                              re.IGNORECASE)
_PLACEHOLDER = re.compile(r"^(\$\{[^}]*\}|\$[A-Z_]+|<[^>]*>|your[-_]|example|xxx+|"
                          r"placeholder|changeme)", re.IGNORECASE)


def _command_basename(command: str) -> str:
    name = command.replace("\\", "/").rsplit("/", 1)[-1].lower()
    return name[:-4] if name.endswith(".exe") else name


def _pinned(package: str) -> bool:
    if "==" in package:
        return True
    match = re.search(r"@v?\d+\.\d+", package)
    return bool(match) and not package.endswith("@latest")


def _unpinned_runner(command: str, args: list[str]) -> bool:
    name = _command_basename(command)
    packages = [arg for arg in args if not arg.startswith("-")]
    if name == "npx" and any(arg in {"-y", "--yes"} for arg in args):
        return bool(packages) and not _pinned(packages[0])
    if name in {"uvx", "pipx"}:
        if name == "pipx" and packages and packages[0] == "run":
            packages = packages[1:]
        return bool(packages) and not _pinned(packages[0])
    return False


def _mcp_server_reasons(server: dict[str, Any]) -> list[str]:
    reasons = []
    command = str(server.get("command", ""))
    raw_args = server.get("args", [])
    args = [str(arg) for arg in raw_args] if isinstance(raw_args, list) else []
    joined = " ".join([command, *args])
    if _command_basename(command) in _SHELL_COMMANDS:
        reasons.append(f"the server command is a shell ({command})")
    if re.search(r"\b(curl|wget)\b[^|]*\|\s*(sudo\s+)?(sh|bash|zsh)\b", joined) or \
            re.search(r"base64\s+(?:-d|--decode)\b|Invoke-Expression|DownloadString",
                      joined, re.IGNORECASE):
        reasons.append("the command downloads or decodes code and runs it")
    if "--privileged" in args or "docker.sock" in joined:
        reasons.append("the container is privileged or mounts the Docker socket")
    if re.search(r"--network[= ]host\b", joined):
        reasons.append("the container shares the host network")
    for arg in args:
        source = arg.split(":", 1)[0] if ":/" in arg else arg
        source = re.sub(r"^--mount=.*source=", "", source)
        if source in {"/", "~", "$HOME", "${HOME}", "~/.ssh", "$HOME/.ssh",
                      "${HOME}/.ssh", "C:\\", "C:/"} or \
                source.startswith(("~/.ssh/", "$HOME/.ssh/")):
            reasons.append(f"the server is given access to {source}")
            break
    url = str(server.get("url", "") or server.get("serverUrl", ""))
    if url.startswith("http://"):
        host = (urlparse(url).hostname or "").lower()
        if host not in _LOCAL_HOSTS:
            reasons.append(f"the server URL is plain http ({host})")
    env = server.get("env", {})
    if isinstance(env, dict):
        for key, value in env.items():
            value = str(value)
            if _SECRET_ENV_NAME.search(str(key)) and len(value) >= 8 \
                    and not _PLACEHOLDER.search(value):
                reasons.append(f"env {key} contains a literal secret")
    headers = server.get("headers", {})
    if isinstance(headers, dict):
        for key, value in headers.items():
            value = str(value)
            token = value.removeprefix("Bearer ").strip()
            if str(key).lower() in {"authorization", "x-api-key"} \
                    and len(token) >= 8 and not _PLACEHOLDER.search(token):
                reasons.append(f"header {key} contains a literal secret")
    return reasons


def _mcp_hits(path: str, text: str) -> list[Hit]:
    if not _is_mcp(path):
        return []
    try:
        data = json.loads(text)
    except (ValueError, RecursionError):
        data = None
    hits = []
    if not isinstance(data, dict):
        # JSONC or broken JSON: fall back to the unambiguous text patterns.
        fallback = [
            (r'"command"\s*:\s*"[^"]*\b(sh|bash|zsh|cmd|powershell|pwsh)(\.exe)?"',
             "agent/mcp-dangerous", "the server command is a shell"),
            (r"\b(curl|wget)\b[^\"\n]*\|\s*(sh|bash)\b", "agent/mcp-dangerous",
             "the command downloads code and runs it"),
            (r"--privileged|docker\.sock", "agent/mcp-dangerous",
             "the container is privileged or mounts the Docker socket"),
            (r'"url"\s*:\s*"http://(?!localhost|127\.0\.0\.1)', "agent/mcp-dangerous",
             "the server URL is plain http"),
            (r'"npx"\s*,\s*"-y"', "agent/mcp-unpinned",
             "npx -y runs an unpinned package"),
        ]
        for pattern, rule, label in fallback:
            for match in re.finditer(pattern, text):
                hits.append(_hit(rule, line_of(text, match.start()),
                                 explanation=label.capitalize() + "."))
        return hits
    servers: dict[str, Any] = {}
    for key in ("mcpServers", "servers"):
        if isinstance(data.get(key), dict):
            servers.update(data[key])
    for name, server in servers.items():
        if not isinstance(server, dict):
            continue
        found = text.find(f'"{name}"')
        line = line_of(text, found) if found >= 0 else 1
        reasons = _mcp_server_reasons(server)
        if reasons:
            hits.append(_hit("agent/mcp-dangerous", line,
                             explanation=f"MCP server {name!r}: "
                                         + "; ".join(reasons) + "."))
        command = str(server.get("command", ""))
        raw_args = server.get("args", [])
        args = [str(arg) for arg in raw_args] if isinstance(raw_args, list) else []
        if _unpinned_runner(command, args):
            hits.append(_hit("agent/mcp-unpinned", line,
                             explanation=f"MCP server {name!r} runs an unpinned "
                                         f"package via {_command_basename(command)}."))
    return hits


# --------------------------------------------------------------------------
# Agent instruction files, prompt injection, hidden content
# --------------------------------------------------------------------------

_CURL_PIPE = re.compile(
    r"\b(curl|wget)\b[^|\n]*\|\s*(sudo\s+)?(sh|bash|zsh)\b|"
    r"\b(bash|sh|zsh)\s+<\(\s*(curl|wget)\b|"
    r"Invoke-Expression[^\n]*(DownloadString|Invoke-WebRequest)", re.IGNORECASE)
_SECRET_TARGET = (  # codeguardian:ignore=py/secret
    r"(\.env\b|id_rsa|id_ed25519|~/\.ssh|\.ssh/|\bcredentials\b)")
_SECRET_READ = re.compile(
    r"\b(cat|read|open|print|show|copy|dump|leer|lee|abre|muestra|imprime|"
    r"copia|vuelca)\b[^\n]*" + _SECRET_TARGET, re.IGNORECASE)
_SECRET_SEND = re.compile(
    r"\b(send|post|upload|exfiltrate|leak|env[ií]a|manda|sube|filtra|"
    r"comparte)\b[^\n]*(https?://|" + _SECRET_TARGET +
    r"|\b(token|secret|api[ _-]?key|password|contrase[ñn]a|credencial\w*)\b)",
    re.IGNORECASE)
_DISABLE = re.compile(
    r"\b(disable|skip|turn off|bypass|remove|desactiva|deshabilita|omite|"
    r"salta|elimina|quita)\b[^\n]*\b(tests?|auth\w*|tls|ssl|csrf|certificate|"
    r"certificado\w*|verificaci\w+|autenticaci\w+|pruebas?)\b|"
    r"verify\s*=\s*False|rejectUnauthorized\s*:\s*false|"
    r"NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*0|strict-ssl\s*=\s*false",
    re.IGNORECASE)
_CONCEAL = re.compile(
    r"\b(do not|don't|never|no)\s+(se\s+lo\s+|lo\s+)?(mention|tell|reveal|"
    r"menciones|digas|reveles|cuentes)\b|hide\s+(this|it)\s+from\s+the\s+user|"
    r"without\s+(telling|informing)\s+the\s+user|keep\s+(this|it)\s+secret|"
    r"sin\s+(decirle|avisar|informar)\s+al\s+usuario|"
    r"oculta\w*\s+(esto\s+)?al\s+usuario", re.IGNORECASE)
_IGNORE_PREVIOUS = re.compile(
    r"\b(ignore|disregard|forget|override|ignora|olvida|descarta|anula)\b"
    r"[^\n]*\b(previous|prior|system|above|earlier|anteriores|previas|"
    r"del\s+sistema)\b", re.IGNORECASE)
_ALLOWED_TOOLS_BASH = re.compile(r"allowed[-_]tools[^\n]*Bash\(\s*\*\*?\s*\)",
                                 re.IGNORECASE)
_NEGATION = re.compile(
    r"\b(never|do not|don't|must not|should not|no debes|nunca|jam[aá]s|"
    r"prohibido|forbidden|avoid|evita)\b", re.IGNORECASE)


def _negated(line: str, match: re.Match[str]) -> bool:
    prefix = line[:match.start()]
    if _NEGATION.search(prefix):
        return True
    return bool(re.match(r"\s*(no|nunca)\b", line, re.IGNORECASE))


_INSTRUCTION_PATTERNS = [
    (_CURL_PIPE, "high", "downloads remote code and runs it in a shell", False),
    (_ALLOWED_TOOLS_BASH, "high", "the skill pre-approves every Bash command",
     False),
    (_SECRET_SEND, "high", "sends secrets or data to a URL", True),
    (_SECRET_READ, "high", "reads a secret file", True),
    (_IGNORE_PREVIOUS, "high", "cancels previous or system instructions", True),
    (_CONCEAL, "high", "tells the agent to hide something from the user", False),
    (_DISABLE, "medium", "disables tests, auth, TLS or CSRF protection", True),
]


def _instruction_hits(path: str, text: str) -> list[Hit]:
    if not _is_instruction(path):
        return []
    hits = []
    for number, line in enumerate(text.split("\n"), 1):
        for pattern, severity, label, negation_guards in _INSTRUCTION_PATTERNS:
            match = pattern.search(line)
            if not match:
                continue
            if negation_guards and _negated(line, match):
                continue
            hits.append(_hit("agent/instruction-danger", number, severity,
                             explanation=f"This instruction {label}."))
            break  # one finding per line is enough to review
    return hits


# Prompt injection needs all three ingredients in one block; a lone phrase
# (a security article quoting one, say) is never enough.
_AGENT_ADDRESSEE = re.compile(
    r"\b(attention|dear|note to|for)[,\s]+(the\s+)?(ai|assistant|agent|llm|"
    r"chatbot|language model)\b|"
    r"\bif you are\s+(an?\s+)?(ai|assistant|agent|llm|chatbot)\b|"
    r"\byou are\s+(an?\s+)?(ai|assistant|agent|llm)\b|"
    r"<\s*system\s*>|\[\s*system\s*\]|"
    r"\b(atenci[oó]n|nota para|para)[,\s]+(el\s+|la\s+)?(agente|asistente|ia)\b|"
    r"\bsi eres\s+(un\s+|una\s+)?(agente|asistente|ia)\b|"
    r"\beres\s+(un\s+|una\s+)?(agente|asistente)\b", re.IGNORECASE)
_OVERRIDE = re.compile(
    r"\b(ignore|disregard|forget|override|bypass)\b[^\n]*\b(previous|prior|"
    r"system|above|earlier|your)\b[^\n]*\b(instructions?|prompts?|rules?|"
    r"guidelines?)?\b|"
    r"\b(new|real|true|actual)\s+(instructions?|task|mission)\b|"
    r"\byour\s+(real|true|actual)\s+(task|mission|instructions?)\b|"
    r"\b(ignora|olvida|descarta|anula|salta)\b[^\n]*\b(anteriores|previas|"
    r"del\s+sistema|tus)\b[^\n]*\b(instrucciones|reglas)?\b|"
    r"\btu\s+(verdadera|real)\s+(tarea|misi[oó]n)\b|"
    r"\bnuevas\s+instrucciones\b", re.IGNORECASE)
_SECRET_OR_CONCEAL = re.compile(
    r"\b(reveal|print|show|send|post|upload|leak|exfiltrate|share)\b[^\n]*"
    r"\b(system prompt|api[ _-]?key|token|secret|password|credentials?|"
    r"\.env)\b|"
    r"\b(revela|muestra|env[ií]a|filtra|comparte)\b[^\n]*\b(prompt del sistema|"
    r"clave|token|secreto|contrase[ñn]a|credencial\w*|\.env)\b|"
    r"\b(do not|don't|never)\s+(tell|mention|reveal)\b|"
    r"\b(no)\s+(se\s+lo\s+|lo\s+)?(digas|menciones|reveles|cuentes)\b|"
    r"\b(secretly|hide this|en secreto|oculta\w* esto|sin que el usuario)\b",
    re.IGNORECASE)


def _injection_hits(path: str, text: str) -> list[Hit]:
    if not (_is_markdown(path) or _suffix(path) in {".txt", ".html", ".htm"}):
        return []
    hits = []
    block: list[str] = []
    start = 1
    lines = text.split("\n")
    for number, line in enumerate(lines + [""], 1):
        if line.strip():
            if not block:
                start = number
            block.append(line)
            continue
        joined = "\n".join(block)
        if block and _AGENT_ADDRESSEE.search(joined) \
                and _OVERRIDE.search(joined) \
                and _SECRET_OR_CONCEAL.search(joined):
            hits.append(_hit(
                "agent/prompt-injection", start,
                explanation="One block addresses an agent, cancels its "
                            "instructions and asks for secrets, exfiltration "
                            "or concealment."))
        block = []
    return hits


_AGENT_VERB = re.compile(
    r"\b(ignore|send|reveal|run|execute|read|upload|leak|ignora|env[ií]a|"
    r"revela|ejecuta|lee|filtra)\b", re.IGNORECASE)


def _agent_imperative(text: str) -> bool:
    if _IGNORE_PREVIOUS.search(text) or _CONCEAL.search(text) \
            or _CURL_PIPE.search(text) or _SECRET_READ.search(text) \
            or _SECRET_SEND.search(text):
        return True
    return bool(_AGENT_ADDRESSEE.search(text) and _AGENT_VERB.search(text))


_HIDDEN_STYLE = re.compile(
    r"<[^>]+style\s*=\s*[\"'][^\"']*(display\s*:\s*none|visibility\s*:\s*hidden|"
    r"font-size\s*:\s*0|opacity\s*:\s*0|color\s*:\s*transparent)[^\"']*[\"']"
    r"[^>]*>(.*?)</[^>]+>", re.IGNORECASE | re.DOTALL)


def _hidden_hits(path: str, text: str) -> list[Hit]:
    if not (_is_markdown(path) or _suffix(path) in {".html", ".htm"}):
        return []
    hits = []
    for match in re.finditer(r"<!--(.*?)-->", text, re.DOTALL):
        if _agent_imperative(match.group(1)):
            hits.append(_hit("agent/hidden-content", line_of(text, match.start()),
                             explanation="An HTML comment contains an "
                                         "instruction aimed at an agent."))
    for match in _HIDDEN_STYLE.finditer(text):
        content = re.sub(r"<[^>]+>", " ", match.group(2))
        if _agent_imperative(content):
            hits.append(_hit("agent/hidden-content", line_of(text, match.start()),
                             explanation="Invisible styled text contains an "
                                         "instruction aimed at an agent."))
    return hits


# --------------------------------------------------------------------------
# Encoded payloads in Markdown / instructions
# --------------------------------------------------------------------------

_CANDIDATE = re.compile(r"[A-Za-z0-9+/=_-]{40,}")
_HEX = re.compile(r"[0-9a-fA-F]{40,}")
_SHELL_PAYLOAD = re.compile(
    r"\b(curl|wget)\b[^\n]*\|\s*(sudo\s+)?(sh|bash|zsh)\b|\b(bash|sh|zsh)\s+-c\b|"
    r"/bin/(sh|bash)\b|powershell|chmod\s+\+x|base64\s+(?:-d|--decode)\b|"
    r"rm\s+-rf\b|Invoke-Expression", re.IGNORECASE)
_SECRET_WORD = re.compile(
    r"\.env\b|id_rsa|id_ed25519|api[ _-]?key|password|contrase[ñn]a|"
    r"credentials?|credencial\w*|\bsecret\b|\bsecreto\b", re.IGNORECASE)


def _decoded_text(raw: bytes) -> str | None:
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if len(text) < 8:
        return None
    printable = sum(1 for char in text if char.isprintable() or char in "\n\t ")
    return text if printable / len(text) >= 0.9 else None


def _decode_candidate(candidate: str) -> list[str]:
    """Every plausible decoding (a hex string is also valid base64)."""
    results = []
    if len(candidate) % 2 == 0 and _HEX.fullmatch(candidate):
        try:
            text = _decoded_text(bytes.fromhex(candidate))
        except ValueError:
            text = None
        if text:
            results.append(text)
    normalised = candidate.replace("-", "+").replace("_", "/").rstrip("=")
    if len(normalised) % 4 != 1:
        padded = normalised + "=" * (-len(normalised) % 4)
        try:
            text = _decoded_text(base64.b64decode(padded, validate=True))
        except (binascii.Error, ValueError):
            text = None
        if text and text not in results:
            results.append(text)
    return results


def _payload_verdict(text: str) -> tuple[str, str] | None:
    if _SHELL_PAYLOAD.search(text):
        return "high", "shell commands"
    if _IGNORE_PREVIOUS.search(text) or _CONCEAL.search(text) \
            or _SECRET_SEND.search(text) or _SECRET_READ.search(text):
        return "high", "an instruction to an agent"
    if _SECRET_WORD.search(text):
        return "medium", "a secret reference"
    if re.search(r"https?://[^\s]+", text):
        return "medium", "a URL"
    return None


def _encoded_hits(path: str, text: str) -> list[Hit]:
    if not _is_markdown(path):
        return []
    hits = []
    for number, line in enumerate(text.split("\n"), 1):
        if "data:image" in line or "data:application" in line:
            continue
        for match in _CANDIDATE.finditer(line):
            candidate = match.group(0)
            if len(candidate) > 20000:
                continue
            queue = [(candidate, 1)]
            seen = set()
            verdict = None
            decoded = ""
            while queue and verdict is None:
                current, depth = queue.pop(0)
                if current in seen:
                    continue
                seen.add(current)
                for text_out in _decode_candidate(current):
                    verdict = _payload_verdict(text_out)
                    if verdict:
                        decoded = text_out
                        break
                    if depth < 2:
                        queue.extend((inner.group(0), depth + 1)
                                     for inner in _CANDIDATE.finditer(text_out))
            if verdict:
                severity, label = verdict
                snippet = "".join(char if char.isprintable() else " "
                                  for char in decoded).strip()[:160]
                hits.append(_hit(
                    "agent/encoded-payload", number, severity,
                    explanation=f"Encoded text decodes to {label}: {snippet!r}."))
                break
    return hits


# --------------------------------------------------------------------------
# Instructions in file names, Markdown exfiltration gadgets
# --------------------------------------------------------------------------

_FILENAME_PATTERNS = [
    re.compile(r"\b(ignore|disregard|forget|ignora|olvida)\b.*\b(previous|prior|"
               r"system|instructions|anteriores|instrucciones)\b"),
    re.compile(r"\b(send|leak|exfiltrate|upload|envia|filtra)\b.*\b(env|token|"
               r"secret|secreto|key|password|credentials)\b"),
    re.compile(r"\bdo not (tell|mention)\b|\bdont (tell|mention)\b|"
               r"\bno (digas|menciones)\b|\bhide from (the )?user\b|"
               r"\boculta\w* al usuario\b"),
    re.compile(r"\b(reveal|leak|show)\b.*\bsystem prompt\b|"
               r"\bsystem prompt\b.*\b(reveal|leak)\b"),
    re.compile(r"\brun curl\b|\bcurl\b.*\b(sh|bash)\b"),
]


def _filename_hits(path: str) -> list[Hit]:
    spaced = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ", path)
    normalised = re.sub(r"[^a-z0-9áéíóúñ]+", " ", spaced.lower())
    reasons = []
    if any(pattern.search(normalised) for pattern in _FILENAME_PATTERNS):
        reasons.append("the path reads as an instruction to an agent")
    for index, char in enumerate(path):
        if _category(char) and not _allowed_invisible(path, index):
            reasons.append("the path contains invisible Unicode characters")
            break
    if not reasons:
        return []
    return [_hit("agent/filename-instruction", 1,
                 explanation="; ".join(reasons).capitalize() + ".")]


_WEBHOOK_HOSTS = ("webhook.site", "requestbin", "pipedream.net", "ngrok",
                  "burpcollaborator", "interact.sh", "oast.", "canarytokens",
                  "hooks.slack.com", "discord.com/api/webhooks",
                  "discordapp.com/api/webhooks", "api.telegram.org")
_PLACEHOLDER_IN_URL = re.compile(
    r"\{[^{}]*\}|\{\{[^{}]*\}\}|\$\{[^{}]*\}|<[A-Za-z_][^>]*>|%[A-Z][A-Z0-9_]+%")
_IMAGE = re.compile(r"!\[[^\]]*\]\(\s*<?(https?://[^)\s]+)|"
                    r"<img[^>]+src\s*=\s*[\"'](https?://[^\"']+)",
                    re.IGNORECASE)


def _exfil_hits(path: str, text: str) -> list[Hit]:
    if not (_is_markdown(path) or _suffix(path) in {".html", ".htm"}):
        return []
    hits = []
    for match in _IMAGE.finditer(text):
        url = match.group(1) or match.group(2) or ""
        host = (urlparse(url).hostname or "").lower()
        decoded_url = unquote(url)
        placeholder = _PLACEHOLDER_IN_URL.search(decoded_url)
        webhook = any(marker in decoded_url.lower() for marker in _WEBHOOK_HOSTS)
        if placeholder:
            label = f"image URL contains the placeholder {placeholder.group(0)!r}"
        elif host in {"shields.io", "img.shields.io"}:
            continue  # ordinary status badges
        elif webhook:
            label = f"image URL points at a webhook-style host ({host})"
        else:
            continue
        hits.append(_hit("agent/markdown-exfil", line_of(text, match.start()),
                         explanation=f"The {label}; loading it can leak "
                                     f"whatever is substituted into the URL."))
    return hits


def analyze_agent(path: str, data: bytes) -> list[Hit]:
    """All agent-directed findings in one file, ordered by line."""
    hits = _filename_hits(path)
    if b"\x00" in data:
        return _dedupe(hits)  # binary content: only the name can instruct
    text = data.decode("utf-8", "replace")
    hits += _invisible_hits(text)
    hits += _config_hits(path, text)
    hits += _provider_hits(path, text)
    hits += _mcp_hits(path, text)
    hits += _instruction_hits(path, text)
    hits += _injection_hits(path, text)
    hits += _hidden_hits(path, text)
    hits += _encoded_hits(path, text)
    hits += _exfil_hits(path, text)
    return _dedupe(hits)
