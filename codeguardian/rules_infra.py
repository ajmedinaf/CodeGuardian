"""Supply-chain, CI and infrastructure rules: explicit dangerous values only.

Everything here is line based (plus json/tomllib where a real parser exists in
the standard library). YAML is read with a small indentation-aware scanner
instead of a YAML parser on purpose: there is no YAML parser in the standard
library, and a YAML 1.1 parser would also turn the GitHub Actions ``on:`` key
into the boolean ``True``. The scanner only recognises the shapes these rules
need (keys, list items, block scalars) and stays silent on anything else.

Precision over recall: a rule fires only on a value that is visibly dangerous
in the file itself (``privileged: true``, ``0.0.0.0/0`` on port 22, a literal
secret). Absent hardening (no ``USER``, no ``permissions:``) is not flagged.
Fixes are proposed only where the edit is mechanical and cannot invent data:
no SHA, version, checksum or CIDR is ever made up.
"""

from __future__ import annotations

import json
import re
import tomllib
from collections.abc import Callable
from typing import Any

from .rules import Fix, Hit, unique_hits

# rule id -> (severity, title, why it matters)
RULES_INFRA: dict[str, tuple[str, str, str]] = {
    "ci/script-injection": ("high", "Untrusted event text interpolated into a shell script",
                            "A crafted issue or PR title can run commands in the workflow."),
    "ci/dangerous-checkout": ("high", "Privileged trigger checks out the pull request head",
                              "pull_request_target/workflow_run run with secrets; checking out "
                              "fork code there executes untrusted code with those secrets."),
    "ci/unpinned-action": ("high", "Action not pinned to a commit SHA",
                           "A moved tag can silently swap the code your workflow runs."),
    "ci/broad-permissions": ("high", "Workflow token granted broad write permissions",
                             "Any compromised step can then write to the repository."),
    "ci/secret-echo": ("medium", "Secret printed in a workflow step",
                       "Log masking is best-effort; printed secrets leak through transforms."),
    "infra/curl-pipe-shell": ("high", "Remote script piped straight into an interpreter",
                              "Whatever the server returns runs immediately, unverified."),
    "infra/tls-verify-off": ("high", "TLS certificate verification disabled",
                             "Anyone on the network can impersonate the server."),
    "infra/secret-literal": ("high", "Secret value written literally in a config file",
                             "Everyone with access to the repository can read it. Rotate it."),
    "supply/install-script": ("high", "Install hook downloads and/or executes obfuscated code",
                              "It runs on every install, before anyone reviews the package."),
    "supply/unpinned-dependency": ("medium", "Dependency not pinned to immutable content",
                                   "The same spec can resolve to different code tomorrow."),
    "supply/insecure-index": ("high", "Package index configuration can be spoofed or confused",
                              "An extra or plain-HTTP index lets an attacker serve packages."),
    "docker/unpinned-base": ("medium", "Base image without a specific tag",
                             "The image contents change under you between builds."),
    "docker/add-remote-no-checksum": ("medium", "ADD of a remote file without a checksum",
                                      "A changed or spoofed download is baked into the image."),
    "docker/chmod-777": ("medium", "chmod 777 in the image build",
                         "Any user or process in the container can modify the file."),
    "docker/root-user": ("medium", "Container explicitly runs as root",
                         "A compromised process then owns the container."),
    "compose/privileged": ("high", "Privileged container in Compose",
                           "It can escape to the host almost trivially."),
    "compose/host-namespace": ("high", "Container shares a host namespace",
                               "Host network/PID/IPC removes most of the isolation."),
    "compose/dangerous-capability": ("high", "Dangerous Linux capability granted",
                                     "SYS_ADMIN or ALL is close to privileged."),
    "compose/docker-socket": ("high", "Docker socket mounted into a container",
                              "Access to the socket is root access to the host."),
    "compose/db-port-exposed": ("low", "Database port published on all interfaces",
                                "Bind it to 127.0.0.1 unless the LAN really needs it."),
    "k8s/privileged": ("high", "Privileged container in Kubernetes",
                       "It can escape to the node almost trivially."),
    "k8s/host-namespace": ("high", "Pod shares a host namespace",
                           "hostNetwork/hostPID/hostIPC removes most of the isolation."),
    "k8s/hostpath-dangerous": ("high", "hostPath mount of / or the Docker socket",
                               "The pod can read or control the whole node."),
    "k8s/dangerous-capability": ("high", "Dangerous Linux capability granted",
                                 "SYS_ADMIN or ALL is close to privileged."),
    "k8s/privilege-escalation": ("medium", "allowPrivilegeEscalation is true",
                                 "Processes can gain more privileges than their parent."),
    "k8s/root-user": ("medium", "Container explicitly runs as UID 0",
                      "A compromised process then owns the container."),
    "tf/open-security-group": ("high", "Sensitive port open to the whole internet",
                               "0.0.0.0/0 on an admin or database port invites scanning."),
    "tf/public-acl": ("high", "Storage ACL grants public access",
                      "Anyone on the internet can read (or write) the objects."),
    "tf/wildcard-principal": ("high", "Policy principal is * with no condition",
                              "Any AWS principal can assume or use the resource."),
    "tf/public-access-block-off": ("medium", "S3 public access block disabled",
                                   "A later ACL or policy mistake becomes public exposure."),
    "tf/publicly-accessible": ("high", "Database is publicly accessible",
                               "It gets a public endpoint reachable from the internet."),
    "tf/unencrypted-storage": ("medium", "Storage encryption explicitly disabled",
                               "Data at rest is readable from a leaked snapshot or disk."),
    "tf/wildcard-iam": ("high", "IAM policy allows every action on every resource",
                        "Action * with Resource * is full account access."),
}


class _Doc:
    """Decoded text plus byte-offset bookkeeping so Fix spans stay exact."""

    def __init__(self, data: bytes):
        try:
            self.text = data.decode("utf-8")
            self.encoding = "utf-8"
        except UnicodeDecodeError:
            # latin-1 maps bytes 1:1, so ASCII patterns and offsets still work.
            self.text = data.decode("latin-1")
            self.encoding = "latin-1"
        self.lines = [line.rstrip("\r") for line in self.text.split("\n")]
        self.starts: list[int] = []
        offset = 0
        for line in self.text.split("\n"):
            self.starts.append(offset)
            offset += len(line.encode(self.encoding)) + 1

    def span(self, line: int, start_col: int, end_col: int) -> tuple[int, int]:
        """Byte span for columns [start_col, end_col) of 0-based `line`."""
        text = self.lines[line]
        base = self.starts[line]
        return (base + len(text[:start_col].encode(self.encoding)),
                base + len(text[:end_col].encode(self.encoding)))

    def fixer(self, line: int, start_col: int, end_col: int, new: str,
              explanation: str) -> Callable[[], Fix | None]:
        span = self.span(line, start_col, end_col)
        return lambda: Fix([(*span, new)], explanation)

    def find_line(self, needle: str, start: int = 0) -> int:
        for index in range(start, len(self.lines)):
            if needle in self.lines[index]:
                return index
        return 0


# --- shared value checks -----------------------------------------------------

_SECRET_SEGMENTS = {"password", "passwd", "secret", "token", "auth", "credential",
                    "credentials", "apikey", "privatekey", "accesskey", "secretkey"}
_SECRET_NOT_VALUE = ("_url", "_path", "_file", "_name", "_id", "_user", "_username",
                     "_host", "_port", "_env", "_header", "_field", "_prefix", "_suffix")


def _secret_name(name: str) -> bool:
    """True when a variable/key name denotes a secret value (not a reference)."""
    lowered = name.lower()
    if lowered.endswith(_SECRET_NOT_VALUE):
        return False
    segments = re.split(r"[_\-]", lowered)
    if any(segment in _SECRET_SEGMENTS for segment in segments):
        return True
    squashed = re.sub(r"[_\-]", "", lowered)
    return any(word in squashed for word in ("apikey", "privatekey", "accesskey"))


_PLACEHOLDERS = {"", "changeme", "change-me", "change_me", "example", "placeholder",
                 "todo", "xxx", "***", "password", "secret", "test", "dummy", "fake",
                 "sample", "null", "none", "true", "false", "redacted", "your-password",
                 "your_password", "your-token", "your_token", "insert-here", "..."}


def _is_placeholder(value: str) -> bool:
    text = value.strip().strip("\"'")
    lowered = text.lower()
    if lowered in _PLACEHOLDERS or len(set(text)) == 1:
        return True
    if text.startswith(("${", "$", "{{", "<", "%")):
        return True
    return any(marker in lowered for marker in
               ("example", "your-", "your_", "replace", "placeholder", "changeme",
                "change-me", "...", "xxxx", "todo"))


def _literal_secret(name: str | None, value: str) -> bool:
    """A secret-named key holding a value that looks like a real secret."""
    text = value.strip().strip("\"'")
    return _secret_name(name or "") and len(text) >= 6 and not _is_placeholder(text)


# --- shell fragments (workflow run:, Dockerfile RUN, scripts, install hooks) --

_CURL_PIPE = re.compile(
    r"\b(?:curl|wget)\b[^|;&\n]*\|\s*(?:sudo\s+)?"
    r"(?:sh|bash|zsh|dash|python3?|perl|ruby|node)\b"
    r"|\b(?:sh|bash|zsh)\s+<\(\s*(?:curl|wget)\b"
    r"|\beval\s+[\"']?\$\(\s*(?:curl|wget)\b")
_CURL_INSECURE = re.compile(
    r"\bcurl\b[^|;&\n]*?(?P<flag>\s--insecure\b|\s-[A-Za-z]*k[A-Za-z]*(?=\s|$|\"|'))"
    r"|\bwget\b[^|;&\n]*?(?P<wflag>\s--no-check-certificate\b)")
_TLS_ENV = re.compile(
    r"\b(?P<name>NODE_TLS_REJECT_UNAUTHORIZED|GIT_SSL_NO_VERIFY)\b\s*[:=]\s*"
    r"(?P<quote>[\"']?)(?P<value>0|1|true|false)(?P=quote)(?![\w])", re.IGNORECASE)
_GIT_SSL_OFF = re.compile(r"\bgit\s+config\s+(?:--global\s+)?http\.sslVerify\s+false\b")
_NPM_SSL_OFF = re.compile(r"\b(?:npm|yarn)\s+config\s+set\s+strict-ssl\s+false\b")


def _tls_env_hit(doc: _Doc, line: int, text: str, col_offset: int,
                 allow_fix: bool) -> list[Hit]:
    hits = []
    for match in _TLS_ENV.finditer(text):
        name, value = match["name"].upper(), match["value"].lower()
        disabled = value == "0" if name.startswith("NODE") else value in {"1", "true"}
        if not disabled:
            continue
        fixer = None
        if allow_fix:
            fixed = "1" if name.startswith("NODE") else ("false" if value == "true" else "0")
            fixer = doc.fixer(line, col_offset + match.start("value"),
                              col_offset + match.end("value"), fixed,
                              "Certificate verification is turned back on.")
        hits.append(Hit("infra/tls-verify-off", line + 1, fixer))
    return hits


def _scan_shell(doc: _Doc, line: int, text: str, col_offset: int = 0,
                allow_fix: bool = True, curl_insecure: bool = True) -> list[Hit]:
    """curl|sh, curl -k and TLS-off switches inside one shell fragment.

    `text` is the fragment; `col_offset` is where it starts in the document
    line, so fix spans point at the right bytes. Package.json scripts pass
    allow_fix=False because the fragment is not a slice of the raw line.
    """
    hits: list[Hit] = []
    if _CURL_PIPE.search(text):
        hits.append(Hit("infra/curl-pipe-shell", line + 1))
    if curl_insecure:
        for match in _CURL_INSECURE.finditer(text):
            fixer = None
            if allow_fix:
                group = "flag" if match["flag"] else "wflag"
                flag = match[group]
                # -ksSL keeps its other letters; a bare -k/--insecure just goes.
                kept = ""
                if flag.strip().startswith("-") and not flag.strip().startswith("--"):
                    letters = flag.strip()[1:].replace("k", "")
                    kept = (" -" + letters) if letters else ""
                fixer = doc.fixer(line, col_offset + match.start(group),
                                  col_offset + match.end(group), kept,
                                  "curl verifies the certificate again. If the server "
                                  "uses a private CA, pass --cacert instead.")
            hits.append(Hit("infra/tls-verify-off", line + 1, fixer))
    hits += _tls_env_hit(doc, line, text, col_offset, allow_fix)
    for pattern in (_GIT_SSL_OFF, _NPM_SSL_OFF):
        env_match = pattern.search(text)
        if env_match:
            fixer = None
            if allow_fix:
                start = col_offset + env_match.end() - len("false")
                fixer = doc.fixer(line, start, start + len("false"), "true",
                                  "Certificate verification is turned back on.")
            hits.append(Hit("infra/tls-verify-off", line + 1, fixer))
    return hits


# --- lightweight YAML ---------------------------------------------------------

_YAML_KEY = re.compile(
    r"^(?P<indent>\s*)(?P<dash>- )?(?P<key>[\"']?[\w.\-/]+[\"']?)\s*:(?:\s+(?P<value>.*))?$")
_YAML_ITEM = re.compile(r"^(?P<indent>\s*)- (?:(?P<value>.*))?$")
_BLOCK_SCALARS = {"|", ">", "|-", ">-", "|+", ">+", "|2", ">2"}


def _strip_yaml_comment(value: str) -> str:
    quote = ""
    for index, char in enumerate(value):
        if quote:
            if char == quote:
                quote = ""
        elif char in "\"'":
            quote = char
        elif char == "#" and index > 0 and value[index - 1] in " \t":
            return value[:index].rstrip()
    return value.strip()


def _yaml_scalar(value: str) -> str:
    return _strip_yaml_comment(value).strip().strip("\"'")


class _Entry:
    __slots__ = ("line", "indent", "key", "value", "value_col", "ancestors")

    def __init__(self, line: int, indent: int, key: str | None, value: str,
                 value_col: int, ancestors: tuple[str, ...]):
        self.line = line            # 0-based
        self.indent = indent        # effective indent of the key/item
        self.key = key              # None for a plain list item
        self.value = value          # raw value text ("" when absent)
        self.value_col = value_col  # column where the value starts
        self.ancestors = ancestors  # tuple of enclosing keys


def _yaml_entries(doc: _Doc) -> list[_Entry]:
    """Key and list-item entries with their enclosing keys, block scalars skipped."""
    entries: list[_Entry] = []
    stack: list[tuple[int, str]] = []  # (indent, key)
    block_indent: int | None = None
    for index, raw in enumerate(doc.lines):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#") or stripped in {"---", "..."}:
            continue
        indent = len(raw) - len(raw.lstrip())
        if block_indent is not None:
            if indent > block_indent:
                continue
            block_indent = None
        key_match = _YAML_KEY.match(raw)
        if key_match:
            effective = indent + (2 if key_match["dash"] else 0)
            value = key_match["value"] or ""
            while stack and stack[-1][0] >= effective:
                stack.pop()
            ancestors = tuple(key for _, key in stack)
            entries.append(_Entry(index, effective, key_match["key"].strip("\"'"),
                                  value, key_match.start("value") if value else len(raw),
                                  ancestors))
            if _strip_yaml_comment(value) in _BLOCK_SCALARS:
                block_indent = effective
            elif not _strip_yaml_comment(value):
                stack.append((effective, key_match["key"].strip("\"'")))
            continue
        item_match = _YAML_ITEM.match(raw)
        if item_match:
            while stack and stack[-1][0] > indent:
                stack.pop()
            value = item_match["value"] or ""
            entries.append(_Entry(index, indent, None, value,
                                  item_match.start("value") if value else len(raw),
                                  tuple(key for _, key in stack)))
    return entries


def _is_true(value: str) -> bool:
    return _yaml_scalar(value).lower() in {"true", "yes", "on"}


# --- GitHub Actions -----------------------------------------------------------

_UNTRUSTED_FIELDS = {"title", "body", "head_ref", "label", "message", "name", "email"}
_EXPRESSION = re.compile(r"\$\{\{(.*?)\}\}", re.DOTALL)
_EVENT_PATH = re.compile(r"github\.event((?:\.[A-Za-z_][\w-]*|\['[^']+'\])+)")
_SECRET_ECHO = re.compile(r"\b(?:echo|printf)\b[^|;&\n]*\$\{\{\s*secrets\.")
_HEAD_REF = re.compile(
    r"github\.event\.pull_request\.head\.(?:sha|ref|repo)\b"
    r"|github\.head_ref\b"
    r"|github\.event\.workflow_run\.head_(?:sha|branch)\b")
_SHA_PIN = re.compile(r"@[0-9a-f]{40}$")


def _script_injection(text: str) -> bool:
    for expression in _EXPRESSION.findall(text):
        if "github.head_ref" in expression:
            return True
        for path in _EVENT_PATH.findall(expression):
            fields = [part.strip(".[]'") for part in
                      re.findall(r"\.[A-Za-z_][\w-]*|\['[^']+'\]", path)]
            if fields and fields[-1] in _UNTRUSTED_FIELDS:
                return True
            if fields[-2:] == ["head", "ref"]:  # pull_request.head.ref is a branch name
                return True
    return False


def _workflow_triggers(doc: _Doc) -> set[str]:
    """Trigger names from the top-level `on:` (quoted or not; never a boolean)."""
    triggers: set[str] = set()
    for index, raw in enumerate(doc.lines):
        match = re.match(r"^[\"']?(?:on|true)[\"']?\s*:(?:\s+(.*))?$", raw)
        if not match:
            continue
        inline = _strip_yaml_comment(match[1] or "")
        if inline:
            triggers |= {token.strip(" []\"'") for token in inline.split(",")}
        else:
            child_indent = None
            for following in doc.lines[index + 1:]:
                if not following.strip() or following.strip().startswith("#"):
                    continue
                indent = len(following) - len(following.lstrip())
                if indent == 0:
                    break
                if child_indent is None:
                    child_indent = indent
                if indent == child_indent:
                    key = _YAML_KEY.match(following)
                    if key:
                        triggers.add(key["key"].strip("\"'"))
        break
    return triggers


def _run_fragments(doc: _Doc) -> list[tuple[int, str, int]]:
    """(line, shell text, column offset) for every run:/script: value."""
    fragments: list[tuple[int, str, int]] = []
    for index, raw in enumerate(doc.lines):
        match = re.match(r"^(?P<indent>\s*)(?:- )?(?:run|script)\s*:(?:\s+(?P<value>.*))?$",
                         raw)
        if not match:
            continue
        value = match["value"] or ""
        key_indent = len(match["indent"]) + (2 if raw.lstrip().startswith("- ") else 0)
        if _strip_yaml_comment(value) in _BLOCK_SCALARS:
            for following in range(index + 1, len(doc.lines)):
                line = doc.lines[following]
                if line.strip() and len(line) - len(line.lstrip()) <= key_indent:
                    break
                if line.strip() and not line.strip().startswith("#"):
                    fragments.append((following, line, 0))
        elif value.strip():
            fragments.append((index, value, match.start("value")))
    return fragments


def _analyze_workflow(doc: _Doc) -> list[Hit]:
    hits: list[Hit] = []
    triggers = _workflow_triggers(doc)
    for line, text, offset in _run_fragments(doc):
        if _script_injection(text):
            hits.append(Hit("ci/script-injection", line + 1))
        if _SECRET_ECHO.search(text) and "::add-mask::" not in text:
            hits.append(Hit("ci/secret-echo", line + 1))
        hits += _scan_shell(doc, line, text, offset)
    # TLS switches can also sit in env: maps anywhere in the workflow.
    for index, raw in enumerate(doc.lines):
        if raw.strip().startswith("#"):
            continue
        hits += _tls_env_hit(doc, index, raw, 0, allow_fix=True)

    entries = _yaml_entries(doc)
    for entry in entries:
        if entry.key == "uses" and entry.value.strip():
            action = _yaml_scalar(entry.value).split()[0]
            if action.startswith(("./", "../")) or _SHA_PIN.search(action):
                continue
            if action.startswith("docker://") and re.search(r"@sha256:[0-9a-f]{64}$", action):
                continue
            owner = action.split("/")[0].lower()
            severity = "medium" if owner in {"actions", "github"} or \
                action.startswith("docker://") else None
            hits.append(Hit("ci/unpinned-action", entry.line + 1, None, "high", severity))
        elif entry.key == "permissions":
            inline = _yaml_scalar(entry.value)
            if inline == "write-all":
                hits.append(Hit("ci/broad-permissions", entry.line + 1))
            elif entry.indent == 0 and inline.startswith("{") and \
                    re.search(r":\s*write\b", inline):
                hits.append(Hit("ci/broad-permissions", entry.line + 1, None, "high", "medium"))
        elif entry.indent > 0 and entry.ancestors == ("permissions",) and \
                _yaml_scalar(entry.value) == "write":
            # Only top-level write grants: job-scoped write is the scoped pattern.
            hits.append(Hit("ci/broad-permissions", entry.line + 1, None, "high", "medium"))
        elif entry.ancestors and entry.ancestors[-1] == "env" and \
                _literal_secret(entry.key, entry.value):
            # env: values should come from secrets.*, not be written literally.
            hits.append(Hit("infra/secret-literal", entry.line + 1))

    if triggers & {"pull_request_target", "workflow_run"}:
        hits += _dangerous_checkout(doc)
    return hits


def _dangerous_checkout(doc: _Doc) -> list[Hit]:
    """actions/checkout of the PR head inside a privileged-trigger workflow."""
    hits: list[Hit] = []
    lines = doc.lines
    for index, raw in enumerate(lines):
        step = re.match(r"^(?P<indent>\s*)- ", raw)
        if not step:
            continue
        step_indent = len(step["indent"])
        block = []
        for following in range(index, len(lines)):
            line = lines[following]
            if following > index and line.strip():
                indent = len(line) - len(line.lstrip())
                if indent < step_indent or (indent == step_indent and
                                            line.lstrip().startswith("- ")):
                    break
            block.append(following)
        uses = ref = repository = None
        for line_index in block:
            match = _YAML_KEY.match(lines[line_index])
            if not match:
                continue
            key, value = match["key"].strip("\"'"), match["value"] or ""
            if key == "uses":
                uses = _yaml_scalar(value)
            elif key == "ref":
                ref = (line_index, value)
            elif key == "repository":
                repository = (line_index, value)
        if not uses or not uses.startswith("actions/checkout"):
            continue
        for candidate in (ref, repository):
            if candidate and _HEAD_REF.search(candidate[1]):
                hits.append(Hit("ci/dangerous-checkout", candidate[0] + 1))
                break
    return hits


# --- docker-compose -----------------------------------------------------------

_DB_PORTS = {1433, 3306, 5432, 5984, 6379, 9042, 9200, 11211, 27017}
_DANGEROUS_CAPS = {"SYS_ADMIN", "ALL"}
_PORT_MAPPING = re.compile(
    r"^(?:(?P<host>\[[^\]]+\]|[\w.\-]+):)?(?P<host_port>\d+)(?:-\d+)?:"
    r"(?P<container_port>\d+)(?:-(?P<container_end>\d+))?(?:/(?:tcp|udp|sctp))?$")
_PORT_SINGLE = re.compile(r"^(?P<port>\d+)(?:/(?:tcp|udp|sctp))?$")


def _flow_items(value: str) -> list[str]:
    inner = _strip_yaml_comment(value).strip()
    if inner.startswith("[") and inner.endswith("]"):
        return [_yaml_scalar(item) for item in inner[1:-1].split(",") if item.strip()]
    return []


def _port_hit(doc: _Doc, line: int, mapping: str, col: int) -> Hit | None:
    """A database container port published without a loopback bind."""
    text = mapping.strip().strip("\"'")
    match = _PORT_MAPPING.match(text)
    if match:
        if match["host"] in {"127.0.0.1", "::1", "[::1]", "localhost"}:
            return None
        low = int(match["container_port"])
        high = int(match["container_end"] or low)
        if not any(low <= port <= high for port in _DB_PORTS):
            return None
    else:
        single = _PORT_SINGLE.match(text)
        if not single or int(single["port"]) not in _DB_PORTS:
            return None
    fixer = doc.fixer(line, col, col, "127.0.0.1:",
                      "The port is only reachable from this machine now. Remove the "
                      "prefix if other hosts really need it.")
    return Hit("compose/db-port-exposed", line + 1, fixer)


def _analyze_compose(doc: _Doc) -> list[Hit]:
    hits: list[Hit] = []
    entries = _yaml_entries(doc)
    for index, raw in enumerate(doc.lines):
        if raw.strip().startswith("#"):
            continue
        if "docker.sock" in raw:
            hits.append(Hit("compose/docker-socket", index + 1))
        hits += _tls_env_hit(doc, index, raw, 0, allow_fix=True)
    for entry in entries:
        value = _yaml_scalar(entry.value)
        if entry.key == "privileged" and _is_true(entry.value):
            fixer = doc.fixer(entry.line, entry.value_col,
                              entry.value_col + len(entry.value.strip()), "false",
                              "The container loses host-level privileges. If it truly "
                              "needs one device, pass just that device instead.")
            hits.append(Hit("compose/privileged", entry.line + 1, fixer))
        elif entry.key in {"network_mode", "pid", "ipc"} and value == "host":
            hits.append(Hit("compose/host-namespace", entry.line + 1))
        elif entry.key == "cap_add":
            caps = _flow_items(entry.value) or ([value] if value else [])
            if _DANGEROUS_CAPS & {cap.upper() for cap in caps}:
                hits.append(Hit("compose/dangerous-capability", entry.line + 1))
        elif entry.key is None and "cap_add" in entry.ancestors:
            if value.upper() in _DANGEROUS_CAPS:
                hits.append(Hit("compose/dangerous-capability", entry.line + 1))
        elif entry.key == "ports":
            for item in _flow_items(entry.value):
                hit = _port_hit(doc, entry.line, item,
                                doc.lines[entry.line].find(item))
                if hit:
                    hit.fixer = None  # flow list: rewriting in place is fiddly
                    hits.append(hit)
        elif entry.key is None and "ports" in entry.ancestors:
            col = entry.value_col + (1 if entry.value[:1] in "\"'" else 0)
            hit = _port_hit(doc, entry.line, entry.value, col)
            if hit:
                hits.append(hit)
        elif entry.key == "environment" and entry.value.strip().startswith("{"):
            for pair in entry.value.strip().strip("{}").split(","):
                name, _, val = pair.partition(":")
                if _literal_secret(name.strip(), val):
                    hits.append(Hit("infra/secret-literal", entry.line + 1))
        elif entry.key == "environment" and entry.value.strip().startswith("["):
            for item in _flow_items(entry.value):
                name, sep, val = item.partition("=")
                if sep and _literal_secret(name.strip(), val):
                    hits.append(Hit("infra/secret-literal", entry.line + 1))
        elif entry.ancestors and entry.ancestors[-1] == "environment":
            if entry.key is None:  # - KEY=value
                name, _, val = value.partition("=")
                if val and _literal_secret(name, val):
                    hits.append(Hit("infra/secret-literal", entry.line + 1))
            elif _literal_secret(entry.key, entry.value):
                hits.append(Hit("infra/secret-literal", entry.line + 1))
    hits += _compose_long_ports(doc, entries)
    return hits


def _compose_long_ports(doc: _Doc, entries: list[_Entry]) -> list[Hit]:
    """Long port syntax: published/target/host_ip grouped per list item."""
    hits: list[Hit] = []
    item: dict[str, tuple[int, str]] = {}

    def flush() -> None:
        if "published" in item and "host_ip" not in item:
            line, published = item["published"]
            target = item.get("target", (line, published))[1]
            if published.isdigit() and target.isdigit() and int(target) in _DB_PORTS:
                hits.append(Hit("compose/db-port-exposed", line + 1))
        item.clear()

    for entry in entries:
        if "ports" not in entry.ancestors:
            flush()
            continue
        if entry.key in {"target", "published", "host_ip"}:
            if entry.key in item:  # a new item started
                flush()
            item[entry.key] = (entry.line, _yaml_scalar(entry.value))
    flush()
    return hits


# --- Kubernetes ---------------------------------------------------------------


def _analyze_k8s(doc: _Doc) -> list[Hit]:
    hits: list[Hit] = []
    env_name = ""
    for entry in _yaml_entries(doc):
        value = _yaml_scalar(entry.value)
        if entry.key == "name" and "env" in entry.ancestors and \
                "valueFrom" not in entry.ancestors:
            env_name = value
        elif entry.key == "value" and "env" in entry.ancestors and \
                _literal_secret(env_name, entry.value):
            # env: value: should be a secretKeyRef, not a literal secret.
            hits.append(Hit("infra/secret-literal", entry.line + 1))
        if entry.key == "privileged" and _is_true(entry.value):
            fixer = doc.fixer(entry.line, entry.value_col,
                              entry.value_col + len(entry.value.strip()), "false",
                              "The container loses host-level privileges.")
            hits.append(Hit("k8s/privileged", entry.line + 1, fixer))
        elif entry.key in {"hostNetwork", "hostPID", "hostIPC"} and _is_true(entry.value):
            fixer = doc.fixer(entry.line, entry.value_col,
                              entry.value_col + len(entry.value.strip()), "false",
                              "The pod gets its own namespace again.")
            hits.append(Hit("k8s/host-namespace", entry.line + 1, fixer))
        elif entry.key == "allowPrivilegeEscalation" and _is_true(entry.value):
            fixer = doc.fixer(entry.line, entry.value_col,
                              entry.value_col + len(entry.value.strip()), "false",
                              "Processes can no longer gain extra privileges.")
            hits.append(Hit("k8s/privilege-escalation", entry.line + 1, fixer))
        elif entry.key == "runAsUser" and value == "0":
            hits.append(Hit("k8s/root-user", entry.line + 1))
        elif entry.key == "path" and "hostPath" in entry.ancestors:
            if value == "/" or "docker.sock" in value:
                hits.append(Hit("k8s/hostpath-dangerous", entry.line + 1))
        elif entry.key == "add" and "capabilities" in entry.ancestors:
            caps = _flow_items(entry.value) or ([value] if value else [])
            if _DANGEROUS_CAPS & {cap.upper() for cap in caps}:
                hits.append(Hit("k8s/dangerous-capability", entry.line + 1))
        elif entry.key is None and "add" in entry.ancestors and \
                "capabilities" in entry.ancestors:
            if value.upper() in _DANGEROUS_CAPS:
                hits.append(Hit("k8s/dangerous-capability", entry.line + 1))
        elif entry.ancestors and entry.ancestors[-1] == "stringData" and entry.key:
            # Any literal in a Secret's stringData is a committed secret,
            # whatever the key is called; placeholders and refs are exempt.
            text = value.strip()
            if len(text) >= 6 and not _is_placeholder(text):
                hits.append(Hit("infra/secret-literal", entry.line + 1))
    return hits


# --- Dockerfile and shell scripts ---------------------------------------------

_CHMOD_777 = re.compile(r"\bchmod\s+(?:-\w+\s+)*(?P<mode>0?777|a\+rwx)\b")


def _logical_lines(doc: _Doc) -> list[tuple[int, str, bool]]:
    """(first line, joined text, is_single_physical_line), continuations joined."""
    logical: list[tuple[int, str, bool]] = []
    index = 0
    while index < len(doc.lines):
        text = doc.lines[index]
        start, single = index, True
        while text.rstrip().endswith("\\") and index + 1 < len(doc.lines):
            index += 1
            single = False
            text = text.rstrip()[:-1] + " " + doc.lines[index].strip()
        logical.append((start, text, single))
        index += 1
    return logical


def _analyze_dockerfile(doc: _Doc) -> list[Hit]:
    hits: list[Hit] = []
    stages: set[str] = set()
    for line, text, single in _logical_lines(doc):
        stripped = text.strip()
        if not stripped or stripped.startswith("#"):
            continue
        match = re.match(r"\s*(?P<instr>[A-Za-z]+)\s+(?P<rest>.*)$", text)
        if not match:
            continue
        instr, rest = match["instr"].upper(), match["rest"]
        rest_col = match.start("rest")
        if instr == "FROM":
            tokens = [token for token in rest.split() if not token.startswith("--")]
            if not tokens:
                continue
            image = tokens[0]
            known_stage = image.lower() in stages
            if len(tokens) >= 3 and tokens[1].upper() == "AS":
                stages.add(tokens[2].lower())
            if known_stage or image == "scratch" or "$" in image or \
                    "@sha256:" in image:
                continue
            last = image.rsplit("/", 1)[-1]
            if ":" not in last or last.rsplit(":", 1)[-1] == "latest":
                hits.append(Hit("docker/unpinned-base", line + 1))
        elif instr in {"ENV", "ARG"}:
            pairs = re.findall(r"([A-Za-z_][\w]*)=(\"[^\"]*\"|'[^']*'|\S+)", rest)
            if not pairs and instr == "ENV":
                name, _, value = rest.partition(" ")
                pairs = [(name, value)] if value else []
            for name, value in pairs:
                if _literal_secret(name, value):
                    hits.append(Hit("infra/secret-literal", line + 1))
            hits += _tls_env_hit(doc, line, text, 0, allow_fix=single)
        elif instr == "ADD":
            if "--checksum=" not in rest and re.search(r"\bhttps?://", rest):
                hits.append(Hit("docker/add-remote-no-checksum", line + 1))
        elif instr == "USER":
            user = rest.split()[0] if rest.split() else ""
            if user.split(":")[0] in {"root", "0"}:
                hits.append(Hit("docker/root-user", line + 1))
        elif instr == "RUN":
            hits += _scan_shell(doc, line, rest, rest_col, allow_fix=single)
            chmod = _CHMOD_777.search(rest)
            if chmod:
                fixer = None
                if single:
                    safer = "755" if "777" in chmod["mode"] else "a+rx"
                    fixer = doc.fixer(line, rest_col + chmod.start("mode"),
                                      rest_col + chmod.end("mode"), safer,
                                      "Others can read and run it, but no longer modify it.")
                hits.append(Hit("docker/chmod-777", line + 1, fixer))
    return hits


def _analyze_shell(doc: _Doc) -> list[Hit]:
    hits: list[Hit] = []
    for index, raw in enumerate(doc.lines):
        if raw.strip().startswith("#"):
            continue
        hits += _scan_shell(doc, index, raw, 0)
    return hits


# --- package.json -------------------------------------------------------------

_INSTALL_HOOKS = {"install", "preinstall", "postinstall", "prepare"}
_NETWORK = re.compile(r"\b(?:curl|wget)\b|https?://|require\(['\"](?:https?|net)['\"]\)"
                      r"|\bfetch\s*\(")
_EXECUTION = re.compile(r"\bnode\s+(?:-e|--eval)\b|\beval\s*\(|\bexec(?:Sync)?\s*\("
                        r"|\bspawn(?:Sync)?\s*\(|\b(?:sh|bash)\s+-c\b|chmod\s+\+x"
                        r"|(?:&&|;)\s*\./|\bpython3?\s+-c\b|\bperl\s+-e\b")
_OBFUSCATION = re.compile(r"base64\s+(?:-d|--decode)\b|\batob\s*\(|String\.fromCharCode"
                          r"|Buffer\.from\([^)]*['\"]base64['\"]|(?:\\x[0-9a-fA-F]{2}){4,}")
_GIT_SPEC = re.compile(r"^(?:git\+|git://|github:|gitlab:|bitbucket:)")
_SHORTHAND = re.compile(r"^[\w.\-]+/[\w.\-]+(?:#.*)?$")
_COMMIT_PIN = re.compile(r"#[0-9a-f]{40}$")


def _npm_dependency_unpinned(spec: str) -> bool:
    if spec.startswith(("file:", "link:", "workspace:", "npm:", "portal:", "catalog:")):
        return False
    if _GIT_SPEC.match(spec) or _SHORTHAND.match(spec):
        return not _COMMIT_PIN.search(spec)
    return spec.startswith(("http://", "https://"))  # tarball URL, no integrity here


def _analyze_package_json(doc: _Doc) -> list[Hit]:
    try:
        package = json.loads(doc.text)
    except (json.JSONDecodeError, ValueError):
        return []
    if not isinstance(package, dict):
        return []
    hits: list[Hit] = []
    scripts = package.get("scripts")
    if isinstance(scripts, dict):
        for name, command in scripts.items():
            if name not in _INSTALL_HOOKS or not isinstance(command, str):
                continue
            line = doc.find_line(f'"{name}"')
            shell_hits = _scan_shell(doc, line, command, allow_fix=False)
            hits += shell_hits
            piped = any(hit.rule == "infra/curl-pipe-shell" for hit in shell_hits)
            if not piped and ((_NETWORK.search(command) and _EXECUTION.search(command))
                              or _OBFUSCATION.search(command)):
                hits.append(Hit("supply/install-script", line + 1))
    for section in ("dependencies", "devDependencies", "optionalDependencies",
                    "peerDependencies"):
        deps = package.get(section)
        if not isinstance(deps, dict):
            continue
        for name, spec in deps.items():
            if isinstance(spec, str) and _npm_dependency_unpinned(spec):
                line = doc.find_line(f'"{name}"')
                hits.append(Hit("supply/unpinned-dependency", line + 1))
    return hits


# --- Python packaging: requirements*.txt and pyproject.toml -------------------

def _git_ref_unpinned(url: str) -> bool:
    """True when a git+ URL has no full commit SHA as its ref."""
    bare = url.split("#", 1)[0].split()[0].strip("\"'")
    after_scheme = bare.split("://", 1)[-1]
    if "/" not in after_scheme or "@" not in after_scheme.split("/", 1)[1]:
        return True
    ref = after_scheme.rsplit("@", 1)[-1]
    return not re.fullmatch(r"[0-9a-f]{40}", ref)


def _python_spec_hits(doc: _Doc, line: int, spec: str) -> list[Hit]:
    """Unpinned git/direct-URL dependency in one PEP 508-ish string."""
    hits: list[Hit] = []
    for match in re.finditer(r"git\+[^\s\"'\]]+", spec):
        if _git_ref_unpinned(match[0]):
            hits.append(Hit("supply/unpinned-dependency", line + 1))
    direct = re.search(r"(?:^|@\s*)(https?://[^\s\"'\]]+)", spec)
    if direct and "git+" not in spec[:direct.start(1)]:
        url = direct[1]
        if "#sha256=" not in url:
            hits.append(Hit("supply/unpinned-dependency", line + 1))
    return hits


def _analyze_requirements(doc: _Doc) -> list[Hit]:
    hits: list[Hit] = []
    for line, text, single in _logical_lines(doc):
        stripped = text.strip()
        if not stripped or stripped.startswith("#"):
            continue
        # Inline comment, but keep #sha256=/#egg= fragments.
        content = re.split(r"\s#(?!(?:sha256|egg|subdirectory)=)", text, maxsplit=1)[0]
        if re.search(r"--extra-index-url\b", content):
            hits.append(Hit("supply/insecure-index", line + 1))
        index_url = re.search(r"(?:--index-url|-i)[=\s]+(http://\S+)", content)
        if index_url:
            fixer = None
            if single:
                start = index_url.start(1)
                fixer = doc.fixer(line, start, start + len("http://"), "https://",
                                  "The index is fetched over HTTPS, so it cannot be "
                                  "spoofed on the network.")
            hits.append(Hit("supply/insecure-index", line + 1, fixer))
        if re.search(r"--trusted-host\b", content):
            hits.append(Hit("supply/insecure-index", line + 1, None, "high", "medium"))
        find_links = re.search(r"(?:--find-links|-f)[=\s]+http://", content)
        if find_links:
            hits.append(Hit("supply/insecure-index", line + 1, None, "high", "medium"))
        hits += _python_spec_hits(doc, line, content)
    return hits


def _toml_dependency_strings(node: object) -> list[str]:
    found: list[str] = []
    if isinstance(node, str):
        found.append(node)
    elif isinstance(node, list):
        for item in node:
            found += _toml_dependency_strings(item)
    elif isinstance(node, dict):
        for value in node.values():
            found += _toml_dependency_strings(value)
    return found


def _analyze_pyproject(doc: _Doc) -> list[Hit]:
    hits: list[Hit] = []
    # Index settings are line-shaped in every tool's table ([tool.uv], ...).
    for index, raw in enumerate(doc.lines):
        match = re.match(r"\s*(extra-index-url|index-url|trusted-host)\s*=\s*"
                         r"(?:\[\s*)?[\"']([^\"']*)", raw)
        if not match:
            continue
        key, url = match[1], match[2]
        if key == "extra-index-url":
            hits.append(Hit("supply/insecure-index", index + 1))
        elif key == "trusted-host":
            hits.append(Hit("supply/insecure-index", index + 1, None, "high", "medium"))
        elif url.startswith("http://"):
            start = raw.find("http://")
            fixer = doc.fixer(index, start, start + len("http://"), "https://",
                              "The index is fetched over HTTPS.")
            hits.append(Hit("supply/insecure-index", index + 1, fixer))
    try:
        data = tomllib.loads(doc.text)
    except tomllib.TOMLDecodeError:
        return hits
    project = data.get("project", {}) if isinstance(data, dict) else {}
    tool = data.get("tool", {}) if isinstance(data, dict) else {}
    specs: list[str] = []
    specs += _toml_dependency_strings(project.get("dependencies", []))
    specs += _toml_dependency_strings(project.get("optional-dependencies", {}))
    specs += _toml_dependency_strings(data.get("dependency-groups", {}))
    build = data.get("build-system", {})
    specs += _toml_dependency_strings(build.get("requires", []))
    if isinstance(tool, dict):
        specs += _toml_dependency_strings(tool.get("pdm", {}).get("dev-dependencies", {}))
        specs += _toml_dependency_strings(tool.get("uv", {}).get("dev-dependencies", []))
    # Poetry/uv table-style dependencies: {git = ..., branch = ...} / {url = ...}.
    tables: list[dict[str, Any]] = []

    def collect(node: object) -> None:
        if isinstance(node, dict):
            if "git" in node or "url" in node:
                tables.append(node)
            for value in node.values():
                collect(value)
        elif isinstance(node, list):
            for item in node:
                collect(item)

    for section in ("poetry", "uv", "pdm"):
        collect(tool.get(section, {}))
    for spec in specs:
        if "@" in spec or "://" in spec:
            needle = spec.split("@")[-1].strip().split()[0][:60]
            hits += _python_spec_hits(doc, doc.find_line(needle), spec)
    for table in tables:
        if "git" in table and isinstance(table["git"], str):
            rev = table.get("rev")
            if not (isinstance(rev, str) and re.fullmatch(r"[0-9a-f]{40}", rev)):
                hits.append(Hit("supply/unpinned-dependency",
                                doc.find_line(table["git"][:60]) + 1))
        elif "url" in table and isinstance(table["url"], str) and \
                table["url"].startswith(("http://", "https://")) and \
                "#sha256=" not in table["url"]:
            hits.append(Hit("supply/unpinned-dependency",
                            doc.find_line(table["url"][:60]) + 1))
    uv = tool.get("uv", {}) if isinstance(tool, dict) else {}
    for index_entry in uv.get("index", []) if isinstance(uv, dict) else []:
        if isinstance(index_entry, dict) and \
                str(index_entry.get("url", "")).startswith("http://"):
            hits.append(Hit("supply/insecure-index",
                            doc.find_line(str(index_entry["url"])[:60]) + 1))
    return hits


# --- .npmrc, .env, service-account JSON ---------------------------------------


def _analyze_npmrc(doc: _Doc) -> list[Hit]:
    hits: list[Hit] = []
    for index, raw in enumerate(doc.lines):
        stripped = raw.strip()
        if not stripped or stripped.startswith(("#", ";")):
            continue
        key, sep, value = stripped.partition("=")
        if not sep:
            continue
        key, value = key.strip(), value.strip()
        if key == "registry" or key.endswith(":registry"):
            if value.startswith("http://"):
                start = raw.find("http://")
                fixer = doc.fixer(index, start, start + len("http://"), "https://",
                                  "The registry is fetched over HTTPS.")
                hits.append(Hit("supply/insecure-index", index + 1, fixer))
        elif key == "strict-ssl" and value.lower() == "false":
            start = raw.lower().rfind("false")
            fixer = doc.fixer(index, start, start + len("false"), "true",
                              "Certificate verification is turned back on.")
            hits.append(Hit("infra/tls-verify-off", index + 1, fixer))
        elif key.endswith(("_authToken", "_password", "_auth")):
            if len(value) >= 6 and not _is_placeholder(value):
                hits.append(Hit("infra/secret-literal", index + 1))
    return hits


_URL_PASSWORD = re.compile(r"://[^/@\s:]+:(?P<password>[^/@\s]+)@")


def _analyze_env(doc: _Doc) -> list[Hit]:
    hits: list[Hit] = []
    for index, raw in enumerate(doc.lines):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        hits += _tls_env_hit(doc, index, raw, 0, allow_fix=True)
        match = re.match(r"(?:export\s+)?([A-Za-z_][\w]*)\s*=\s*(.*)$", stripped)
        if not match:
            continue
        name, value = match[1], match[2].strip()
        if _literal_secret(name, value):
            hits.append(Hit("infra/secret-literal", index + 1))
            continue
        url_password = _URL_PASSWORD.search(value)
        if url_password and len(url_password["password"]) >= 6 and \
                not _is_placeholder(url_password["password"]):
            hits.append(Hit("infra/secret-literal", index + 1))
    return hits


def _analyze_json(doc: _Doc) -> list[Hit]:
    try:
        data = json.loads(doc.text)
    except (json.JSONDecodeError, ValueError):
        return []
    if not isinstance(data, dict):
        return []
    private_key = data.get("private_key")
    service_account = data.get("type") == "service_account" or \
        ("private_key_id" in data and "client_email" in data)
    if service_account and isinstance(private_key, str) and \
            "BEGIN" in private_key and "PRIVATE KEY" in private_key and \
            len(private_key) > 80 and "..." not in private_key:
        return [Hit("infra/secret-literal", doc.find_line('"private_key"') + 1)]
    return []


# --- Terraform (lightweight) --------------------------------------------------

_SENSITIVE_PORTS = {21, 22, 23, 25, 389, 445, 1433, 1521, 2049, 2181, 2375, 2376,
                    2379, 3306, 4369, 5432, 5672, 5900, 5984, 6379, 6443, 8500,
                    9042, 9092, 9200, 10250, 11211, 15672, 27017, 3389}
_OPEN_CIDR = re.compile(r'"(?:0\.0\.0\.0/0|::/0)"')
_BLOCK_PUBLIC = re.compile(
    r"\b(block_public_acls|block_public_policy|ignore_public_acls|"
    r"restrict_public_buckets)\s*=\s*false\b")


class _Block:
    __slots__ = ("start", "end", "header")

    def __init__(self, start: int, header: str):
        self.start = start    # 0-based line of the opening brace
        self.end = start      # 0-based line of the closing brace
        self.header = header  # text before the brace on its line


def _tf_blocks(doc: _Doc) -> list[_Block]:
    """Brace blocks, ignoring braces in strings and comments.

    Heredoc JSON policies are scanned too, so a policy statement is a block.
    """
    blocks: list[_Block] = []
    stack: list[_Block] = []
    for index, raw in enumerate(doc.lines):
        state = ""
        column = 0
        while column < len(raw):
            char = raw[column]
            pair = raw[column:column + 2]
            if state == '"':
                if char == "\\":
                    column += 1
                elif char == '"':
                    state = ""
            elif state == "line":
                break
            elif state == "block":
                if pair == "*/":
                    state = ""
                    column += 1
            elif pair == "/*":
                state = "block"
                column += 1
            elif pair == "//" or char == "#":
                break
            elif char == '"':
                state = '"'
            elif char == "{":
                block = _Block(index, raw[:column].strip())
                blocks.append(block)
                stack.append(block)
            elif char == "}" and stack:
                stack.pop().end = index
            column += 1
    for block in stack:  # unbalanced input: treat as running to EOF
        block.end = len(doc.lines) - 1
    return blocks


def _enclosing(blocks: list[_Block], line: int) -> list[_Block]:
    """Blocks containing `line`, innermost first."""
    inside = [block for block in blocks if block.start <= line <= block.end]
    return sorted(inside, key=lambda block: block.end - block.start)


def _block_text(doc: _Doc, block: _Block) -> str:
    return "\n".join(doc.lines[block.start:block.end + 1])


def _tf_open_security_group(doc: _Doc, blocks: list[_Block]) -> list[Hit]:
    hits: list[Hit] = []
    for index, raw in enumerate(doc.lines):
        if raw.strip().startswith(("#", "//")) or not _OPEN_CIDR.search(raw):
            continue
        if not re.search(r"\b(?:cidr_blocks|ipv6_cidr_blocks|cidr_ipv4|cidr_ipv6)\b", raw):
            continue
        enclosing = _enclosing(blocks, index)
        headers = " ".join(block.header for block in enclosing)
        scope = enclosing[0] if enclosing else None
        scope_text = _block_text(doc, scope) if scope else raw
        if "egress" in headers or re.search(r'\btype\s*=\s*"egress"', scope_text):
            continue  # open egress is the normal default
        ingress = "ingress" in headers or \
            re.search(r'\btype\s*=\s*"ingress"', scope_text)
        if not ingress:
            continue  # a bare CIDR (variable default, ACL, ...) proves nothing
        protocol = re.search(r'\b(?:protocol|ip_protocol)\s*=\s*"([^"]+)"', scope_text)
        if protocol and protocol[1] in {"-1", "all"}:
            hits.append(Hit("tf/open-security-group", index + 1))
            continue
        from_port = re.search(r"\bfrom_port\s*=\s*(\d+)", scope_text)
        to_port = re.search(r"\bto_port\s*=\s*(\d+)", scope_text)
        if from_port and to_port:
            low, high = int(from_port[1]), int(to_port[1])
            if any(low <= port <= high for port in _SENSITIVE_PORTS):
                hits.append(Hit("tf/open-security-group", index + 1))
        elif protocol and protocol[1] in {"tcp", "udp"} and \
                "aws_vpc_security_group_ingress_rule" in headers and \
                "from_port" not in scope_text:
            # That resource with no ports at all means all ports. A variable
            # port (from_port = var.x) proves nothing either way: stay silent.
            hits.append(Hit("tf/open-security-group", index + 1))
    return hits


_PRINCIPAL_STAR = re.compile(
    r'"Principal"\s*:\s*"\*"'
    r'|"Principal"\s*:\s*\{\s*"(?:AWS|Service|Federated)"\s*:\s*(?:"\*"|\[\s*"\*"\s*\])'
    r"|\bPrincipal\s*=\s*\"\*\"")
_ACTION_STAR = re.compile(
    r'"Action"\s*:\s*(?:"\*"|\[\s*"\*"\s*\])'
    r'|\bAction\s*=\s*"\*"'
    r'|\bactions\s*=\s*\[\s*"\*"\s*\]')
_RESOURCE_STAR = re.compile(
    r'"Resource"\s*:\s*(?:"\*"|\[\s*"\*"\s*\])'
    r'|\bResource\s*=\s*"\*"'
    r'|\bresources\s*=\s*\[\s*"\*"\s*\]')
_CONDITION = re.compile(r'"Condition"|\bCondition\s*=|\bcondition\s*\{')


def _statement_text(doc: _Doc, blocks: list[_Block], line: int) -> str:
    """Text of the smallest enclosing block that looks like a policy statement."""
    for block in _enclosing(blocks, line):
        text = _block_text(doc, block)
        if block.end - block.start <= 80 and (
                "Statement" in text or "statement" in block.header
                or "Principal" in text or "Action" in text or "actions" in text):
            return text
    start, end = max(0, line - 25), min(len(doc.lines), line + 26)
    return "\n".join(doc.lines[start:end])


def _analyze_terraform(doc: _Doc) -> list[Hit]:
    hits: list[Hit] = []
    blocks = _tf_blocks(doc)
    hits += _tf_open_security_group(doc, blocks)
    action_lines: list[int] = []
    for index, raw in enumerate(doc.lines):
        stripped = raw.strip()
        if stripped.startswith(("#", "//")):
            continue
        acl = re.search(r'\bacl\s*=\s*"(public-read-write|public-read)"', raw)
        if acl:
            start = raw.find(acl[1])
            fixer = doc.fixer(index, start, start + len(acl[1]), "private",
                              "The ACL becomes private. Serve public assets through a "
                              "CDN or signed URLs instead.")
            severity = None if acl[1] == "public-read-write" else "medium"
            hits.append(Hit("tf/public-acl", index + 1, fixer, "high", severity))
        block_public = _BLOCK_PUBLIC.search(raw)
        if block_public:
            start = raw.rfind("false")
            fixer = doc.fixer(index, start, start + len("false"), "true",
                              "Public access is blocked again at the bucket level.")
            hits.append(Hit("tf/public-access-block-off", index + 1, fixer))
        if re.search(r"\bpublicly_accessible\s*=\s*true\b", raw):
            start = raw.rfind("true")
            fixer = doc.fixer(index, start, start + len("true"), "false",
                              "The database no longer gets a public endpoint. Reach it "
                              "from inside the VPC (bastion, VPN or app tier).")
            hits.append(Hit("tf/publicly-accessible", index + 1, fixer))
        if re.search(r"\bstorage_encrypted\s*=\s*false\b", raw):
            hits.append(Hit("tf/unencrypted-storage", index + 1))
        principal: re.Match[str] | bool | None = _PRINCIPAL_STAR.search(raw)
        if not principal and re.search(r'"AWS"\s*:\s*"\*"', raw) and any(
                '"Principal"' in doc.lines[near]
                for near in range(max(0, index - 3), index)):
            principal = True
        if principal and not _CONDITION.search(_statement_text(doc, blocks, index)):
            hits.append(Hit("tf/wildcard-principal", index + 1))
        if _ACTION_STAR.search(raw):
            action_lines.append(index)
    for action in action_lines:
        # Resource * must be in the same statement, not merely the same file:
        # Action * on one ARN plus s3:GetObject on * is not full access.
        if _RESOURCE_STAR.search(_statement_text(doc, blocks, action)):
            hits.append(Hit("tf/wildcard-iam", action + 1))
    return hits


# --- dispatch -----------------------------------------------------------------


def analyze_infra(path: str, data: bytes) -> list[Hit]:
    """All supply-chain/CI/IaC findings in one file, ordered by line."""
    doc = _Doc(data)
    normalized = path.replace("\\", "/").lower()
    parts = normalized.split("/")
    name = parts[-1]
    hits: list[Hit] = []
    if ".github/workflows/" in normalized + "/" and name.endswith((".yml", ".yaml")):
        hits = _analyze_workflow(doc)
    elif name in {"docker-compose.yml", "docker-compose.yaml", "compose.yml",
                  "compose.yaml"} or re.fullmatch(r"docker-compose\.[\w-]+\.ya?ml", name):
        hits = _analyze_compose(doc)
    elif name == "dockerfile" or name.startswith("dockerfile.") or \
            name.endswith(".dockerfile"):
        hits = _analyze_dockerfile(doc)
    elif name == "package.json":
        hits = _analyze_package_json(doc)
    elif re.fullmatch(r"requirements[\w.\-]*\.txt", name) or \
            ("requirements" in parts and name.endswith(".txt")):
        hits = _analyze_requirements(doc)
    elif name == "pyproject.toml":
        hits = _analyze_pyproject(doc)
    elif name == ".npmrc":
        hits = _analyze_npmrc(doc)
    elif name.endswith(".tf"):
        hits = _analyze_terraform(doc)
    elif name.endswith((".sh", ".bash", ".zsh")):
        hits = _analyze_shell(doc)
    elif (name in {".env", ".envrc"} or name.startswith(".env.") or
          name.endswith(".env")) and \
            not name.endswith((".example", ".sample", ".template", ".dist")):
        hits = _analyze_env(doc)
    elif name.endswith(".json"):
        hits = _analyze_json(doc)
    elif name.endswith((".yml", ".yaml")) and \
            re.search(r"(?m)^(?:apiVersion|kind)\s*:", doc.text):
        hits = _analyze_k8s(doc)
    return unique_hits(hits)
