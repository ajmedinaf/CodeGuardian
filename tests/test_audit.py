"""Decision audit log: hash chain, tamper detection, no secrets stored."""

import json

from codeguardian import audit

FINDING = {"rule": "py/eval", "path": "app.py", "line": 3,
           "severity": "high", "sha": "abc123"}


def test_chain_verifies_and_detects_tampering(tmp_path):
    audit.record(tmp_path, "accepted", FINDING)
    audit.record(tmp_path, "rejected", FINDING | {"rule": "py/pickle"})
    ok, count, problem = audit.verify(tmp_path)
    assert (ok, count, problem) == (True, 2, "")

    path = audit.audit_path(tmp_path)
    lines = path.read_text().splitlines()
    entry = json.loads(lines[0])
    entry["event"] = "rejected"  # rewrite history
    lines[0] = json.dumps(entry, sort_keys=True)
    path.write_text("\n".join(lines) + "\n")
    ok, _, problem = audit.verify(tmp_path)
    assert not ok and "modified" in problem


def test_missing_log_is_intact(tmp_path):
    assert audit.verify(tmp_path) == (True, 0, "")


def test_log_stores_no_code_or_secrets(tmp_path):
    audit.record(tmp_path, "accepted", FINDING | {"snippet": "eval(secret)"})
    text = audit.audit_path(tmp_path).read_text()
    assert "eval(secret)" not in text and "py/eval" in text
