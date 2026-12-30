import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "benchmarks"))

from cases_infra import CASES_INFRA  # noqa: E402

from codeguardian.patches import apply_fix  # noqa: E402
from codeguardian.rules_infra import RULES_INFRA, analyze_infra  # noqa: E402

SHA = "0123456789abcdef0123456789abcdef01234567"
WF = ".github/workflows/ci.yml"


def rules(path: str, content: str) -> list[str]:
    return [hit.rule for hit in analyze_infra(path, content.encode())]


def fixed(path: str, content: str, rule: str) -> str | None:
    data = content.encode()
    hit = next(h for h in analyze_infra(path, data) if h.rule == rule)
    fix = hit.fixer() if hit.fixer else None
    return apply_fix(path, data, fix).decode() if fix else None


def test_corpus_cases_match_labels():
    for path, expected, content in CASES_INFRA:
        found = tuple(hit.rule for hit in analyze_infra(path, content.encode()))
        assert found == expected, (path, content)


def test_every_rule_has_a_vulnerable_case():
    covered = {rule for _, expected, _ in CASES_INFRA for rule in expected}
    assert covered == set(RULES_INFRA)


def test_corpus_has_innocent_cases():
    assert sum(1 for _, expected, _ in CASES_INFRA if not expected) >= 20


@pytest.mark.parametrize("path, before, rule, after", [
    (WF, "on: push\njobs:\n  b:\n    steps:\n      - run: curl -k https://example.com/x\n",
     "infra/tls-verify-off",
     "on: push\njobs:\n  b:\n    steps:\n      - run: curl https://example.com/x\n"),
    (WF, "on: push\njobs:\n  b:\n    steps:\n"
         "      - run: curl -ksSL https://example.com/x -o x\n",
     "infra/tls-verify-off",
     "on: push\njobs:\n  b:\n    steps:\n"
     "      - run: curl -sSL https://example.com/x -o x\n"),
    (WF, 'on: push\nenv:\n  NODE_TLS_REJECT_UNAUTHORIZED: "0"\n',
     "infra/tls-verify-off",
     'on: push\nenv:\n  NODE_TLS_REJECT_UNAUTHORIZED: "1"\n'),
    ("install.sh", "export GIT_SSL_NO_VERIFY=1\n", "infra/tls-verify-off",
     "export GIT_SSL_NO_VERIFY=0\n"),
    ("install.sh", "git config --global http.sslVerify false\n", "infra/tls-verify-off",
     "git config --global http.sslVerify true\n"),
    (".npmrc", "registry=http://registry.example.com/\nstrict-ssl=false\n",
     "supply/insecure-index",
     "registry=https://registry.example.com/\nstrict-ssl=false\n"),
    (".npmrc", "registry=https://registry.example.com/\nstrict-ssl=false\n",
     "infra/tls-verify-off",
     "registry=https://registry.example.com/\nstrict-ssl=true\n"),
    ("requirements.txt", "--index-url http://pypi.example.com/simple\n",
     "supply/insecure-index", "--index-url https://pypi.example.com/simple\n"),
    ("Dockerfile", "FROM python:3.12\nRUN chmod -R 777 /app/data\n",
     "docker/chmod-777", "FROM python:3.12\nRUN chmod -R 755 /app/data\n"),
    ("docker-compose.yml",
     "services:\n  app:\n    image: app:1.0\n    privileged: true\n",
     "compose/privileged",
     "services:\n  app:\n    image: app:1.0\n    privileged: false\n"),
    ("docker-compose.yml",
     "services:\n  db:\n    image: postgres:16\n    ports:\n      - \"5432:5432\"\n",
     "compose/db-port-exposed",
     "services:\n  db:\n    image: postgres:16\n    ports:\n"
     "      - \"127.0.0.1:5432:5432\"\n"),
    ("k8s/pod.yaml",
     "apiVersion: v1\nkind: Pod\nspec:\n  hostNetwork: true\n",
     "k8s/host-namespace",
     "apiVersion: v1\nkind: Pod\nspec:\n  hostNetwork: false\n"),
    ("infra/main.tf", 'resource "aws_s3_bucket" "a" {\n  acl = "public-read"\n}\n',
     "tf/public-acl", 'resource "aws_s3_bucket" "a" {\n  acl = "private"\n}\n'),
    ("infra/main.tf",
     'resource "aws_s3_bucket_public_access_block" "a" {\n'
     "  block_public_acls = false\n}\n",
     "tf/public-access-block-off",
     'resource "aws_s3_bucket_public_access_block" "a" {\n'
     "  block_public_acls = true\n}\n"),
    ("infra/main.tf",
     'resource "aws_db_instance" "db" {\n  publicly_accessible = true\n}\n',
     "tf/publicly-accessible",
     'resource "aws_db_instance" "db" {\n  publicly_accessible = false\n}\n'),
])
def test_mechanical_fixes(path, before, rule, after):
    assert fixed(path, before, rule) == after
    # The fixed file no longer triggers the rule.
    assert rule not in rules(path, after)


@pytest.mark.parametrize("path, content, rule", [
    # No fix may invent a SHA, version, checksum, CIDR or user.
    (WF, "on: push\njobs:\n  b:\n    steps:\n      - uses: actions/checkout@v4\n",
     "ci/unpinned-action"),
    (WF, "on: push\npermissions: write-all\n", "ci/broad-permissions"),
    ("Dockerfile", "FROM python:latest\n", "docker/unpinned-base"),
    ("Dockerfile", "FROM python:3.12\nADD https://example.com/x.tgz /opt/\n",
     "docker/add-remote-no-checksum"),
    ("Dockerfile", "FROM python:3.12\nUSER root\n", "docker/root-user"),
    ("requirements.txt", "--extra-index-url https://pypi.example.com/simple\n",
     "supply/insecure-index"),
    (".env", "API_TOKEN=token-value-123456\n", "infra/secret-literal"),
    ("infra/main.tf",
     'resource "aws_db_instance" "db" {\n  storage_encrypted = false\n}\n',
     "tf/unencrypted-storage"),
])
def test_no_fix_when_it_would_invent_data(path, content, rule):
    assert fixed(path, content, rule) is None


def test_fix_offsets_survive_non_ascii():
    before = "# señal ñ\ncurl -k https://example.com/x\n"
    assert fixed("install.sh", before, "infra/tls-verify-off") == \
        "# señal ñ\ncurl https://example.com/x\n"


def test_severity_overrides():
    third_party = analyze_infra(
        WF, b"on: push\njobs:\n  b:\n    steps:\n      - uses: evil/action@v1\n")[0]
    official = analyze_infra(
        WF, b"on: push\njobs:\n  b:\n    steps:\n      - uses: actions/checkout@v4\n")[0]
    assert third_party.severity is None  # rule default: high
    assert official.severity == "medium"
    assert RULES_INFRA["ci/unpinned-action"][0] == "high"
    write_all = analyze_infra(WF, b"on: push\npermissions: write-all\n")[0]
    top_write = analyze_infra(WF, b"on: push\npermissions:\n  contents: write\n")[0]
    assert write_all.severity is None
    assert top_write.severity == "medium"
    trusted = analyze_infra("requirements.txt", b"--trusted-host pypi.example.com\n")[0]
    assert trusted.severity == "medium"


def test_on_key_is_not_a_boolean():
    # Quoted "on", flow list and block forms all name the trigger.
    for header in ('"on": pull_request_target\n', "on: [pull_request_target]\n",
                   "on:\n  pull_request_target:\n    types: [opened]\n"):
        content = (header + "jobs:\n  b:\n    steps:\n"
                   f"      - uses: actions/checkout@{SHA}\n"
                   "        with:\n"
                   "          ref: ${{ github.event.pull_request.head.sha }}\n")
        assert rules(WF, content) == ["ci/dangerous-checkout"], header


def test_script_injection_fields():
    dangerous = ["github.event.pull_request.title", "github.event.issue.body",
                 "github.event.head_commit.message", "github.event.pusher.email",
                 "github.event.pull_request.head.ref", "github.head_ref"]
    for field in dangerous:
        content = f"on: push\njobs:\n  b:\n    steps:\n      - run: echo ${{{{ {field} }}}}\n"
        assert rules(WF, content) == ["ci/script-injection"], field
    safe = ["github.sha", "github.ref", "github.event.action",
            "github.event.pull_request.number", "github.actor"]
    for field in safe:
        content = f"on: push\njobs:\n  b:\n    steps:\n      - run: echo ${{{{ {field} }}}}\n"
        assert rules(WF, content) == [], field


def test_run_block_scalar_and_defaults_run():
    content = ("on: push\ndefaults:\n  run:\n    shell: bash\njobs:\n  b:\n"
               "    steps:\n      - run: |\n"
               "          curl -fsSL https://example.com/i.sh | sh\n"
               "          echo done\n")
    hits = analyze_infra(WF, content.encode())
    assert [(h.rule, h.line) for h in hits] == [("infra/curl-pipe-shell", 9)]


def test_terraform_sensitive_ports_only():
    template = ('resource "aws_security_group" "x" {{\n  ingress {{\n'
                "    from_port = {port}\n    to_port = {port}\n"
                '    protocol = "tcp"\n    cidr_blocks = ["0.0.0.0/0"]\n  }}\n}}\n')
    for port in (22, 3389, 5432, 6379, 27017):
        assert rules("main.tf", template.format(port=port)) == \
            ["tf/open-security-group"], port
    for port in (80, 443, 8080, 3000):
        assert rules("main.tf", template.format(port=port)) == [], port


def test_k8s_rules_need_a_kubernetes_document():
    # A plain config file that happens to say privileged: true is not a pod.
    assert rules("config.yaml", "privileged: true\nhostNetwork: true\n") == []
    assert rules("config.yaml", "kind: Pod\nspec:\n  hostNetwork: true\n") == \
        ["k8s/host-namespace"]


def test_env_example_and_placeholders_are_innocent():
    content = "API_TOKEN=token-value-123456\n"
    assert rules(".env", content) == ["infra/secret-literal"]
    assert rules(".env.example", content) == []
    assert rules(".env", "API_TOKEN=${API_TOKEN}\nPASSWORD=changeme\n") == []


def test_malformed_input_never_crashes():
    for path, data in [("package.json", b"{not json"), ("pyproject.toml", b"[tool"),
                       (WF, b"on: [unclosed\n  - run: {{"),
                       ("docker-compose.yml", b"\xff\xfe privileged: true"),
                       ("main.tf", b'resource "x" { ingress {'),
                       (".env", b""), ("Dockerfile", b"")]:
        assert isinstance(analyze_infra(path, data), list)


def test_unknown_files_are_ignored():
    assert analyze_infra("app.py", b"import os\nos.system('curl x | sh')\n") == []
    assert analyze_infra("README.md", b"curl https://example.com | sh\n") == []
