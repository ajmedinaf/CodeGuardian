import http.client
import json
import threading
from pathlib import Path

import pytest
from conftest import open_findings

from codeguardian.cli import main
from codeguardian.errors import GuardianError
from codeguardian.sandbox import Sandbox
from codeguardian.server import Server


@pytest.fixture
def server(make_project):
    server = Server(make_project({"a.py": "x = eval(s)\n"}))
    threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True).start()
    yield server
    server.shutdown()
    server.server_close()


def call(server, method, path, body=None, **headers):
    connection = http.client.HTTPConnection("127.0.0.1", server.server_address[1], timeout=10)
    defaults = {"X-Session": server.token, "Origin": server.origin,
                "Content-Type": "application/json"}
    merged = {k: v for k, v in (defaults | {k.replace("_", "-"): v for k, v in headers.items()})
              .items() if v is not None}
    connection.request(method, path, json.dumps(body) if body is not None else None, merged)
    response = connection.getresponse()
    data = response.read()
    connection.close()
    return response.status, data


def test_page_and_full_review_over_http(server):
    status, page = call(server, "GET", "/")
    # The token is never served: it only travels in the launch URL, so a
    # local process fetching the page cannot learn it.
    assert status == 200 and server.token.encode() not in page
    assert server.token in server.url
    for asset in ("/app.js", "/style.css"):
        assert call(server, "GET", asset)[0] == 200
    fid = json.loads(call(server, "GET", "/api/state")[1])["findings"][0]["id"]
    proposal = json.loads(call(server, "POST", "/api/propose", {"id": fid})[1])
    status, state = call(server, "POST", "/api/accept", {"id": fid, "digest": proposal["digest"]})
    assert status == 200 and json.loads(state)["can_undo"] == fid
    assert "literal_eval" in (server.project.root / "a.py").read_text()
    assert call(server, "POST", "/api/undo", {"id": fid})[0] == 200


@pytest.mark.parametrize("headers", [
    {"X_Session": "wrong"}, {"X_Session": None}, {"Origin": "http://evil.example"},
    {"Origin": None}, {"Host": "evil.example"},
])
def test_writes_need_token_origin_and_host(server, headers):
    fid = open_findings(server.project)[0]["id"]
    assert call(server, "POST", "/api/reject", {"id": fid}, **headers)[0] == 403
    assert open_findings(server.project)


def test_reads_are_protected_and_paths_fixed(server):
    assert call(server, "GET", "/api/state", X_Session="no")[0] == 403
    assert call(server, "GET", "/api/state", Host="evil.example")[0] == 400
    assert call(server, "GET", "/../pyproject.toml")[0] == 404
    assert call(server, "POST", "/api/nope", {})[0] == 404
    assert call(server, "POST", "/api/accept", {"id": "x"})[0] == 409
    assert call(server, "POST", "/api/accept", [1])[0] == 400


def test_imported_sarif_and_sonar_reports(make_project, tmp_path):
    sarif = tmp_path / "r.sarif"
    sarif.write_text(json.dumps({"runs": [{"tool": {"driver": {"name": "Semgrep"}}, "results": [
        {"ruleId": "x", "level": "error", "message": {"text": "Bad call"}, "locations": [
            {"physicalLocation": {"artifactLocation": {"uri": "a.js"},
                                  "region": {"startLine": 2}}}]},
        {"ruleId": "escape", "locations": [{"physicalLocation": {
            "artifactLocation": {"uri": "../../etc/passwd"}, "region": {"startLine": 1}}}]},
    ]}]}))
    project = make_project({"a.js": "one\nbad()\n"}, report=sarif)
    [finding] = open_findings(project)
    assert (finding["rule"], finding["line"], finding["severity"]) == ("Semgrep: x", 2, "high")

    sonar = tmp_path / "sonar.json"
    sonar.write_text(json.dumps({"issues": [{"component": "key:a.js", "rule": "js:S1",
                                             "severity": "MAJOR", "message": "m", "line": 1}]}))
    project = make_project({}, report=sonar)
    assert open_findings(project)[0]["rule"] == "Sonar: js:S1"


def test_unreadable_report_is_explained(make_project, tmp_path):
    report = tmp_path / "bad.json"
    report.write_text("[]")
    with pytest.raises(GuardianError, match="SARIF"):
        make_project({"a.py": ""}, report=report)


def test_scan_command(tmp_path, capsys):
    (tmp_path / "a.py").write_text("eval(s)\n")
    assert main(["scan", str(tmp_path)]) == 0
    assert main(["scan", str(tmp_path), "--fail"]) == 1
    assert "a.py:1" in capsys.readouterr().out
    assert main(["scan", str(tmp_path), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)[0]["rule"] == "py/eval"
    assert main(["scan", str(tmp_path / "missing")]) == 2


def test_sandbox_is_locked_down():
    command = Sandbox().command_line(Path("/tmp/w"), "n")
    for flags in (["--network", "none"], ["--cap-drop", "ALL"], ["--user", "10001:10001"],
                  ["--pull", "never"]):
        start = command.index(flags[0])
        assert command[start:start + 2] == flags
    assert "--read-only" in command
    with pytest.raises(GuardianError):
        Sandbox(image="--privileged")


@pytest.mark.parametrize("results, ok", [
    ([(True, 3), (True, 3)], True),
    ([(True, 3), (False, 3)], False),
    ([(True, 3), (True, 2)], False),
    ([(False, 3)], None),
    ([(True, 0)], None),
])
def test_sandbox_verdicts(tmp_path, monkeypatch, results, ok):
    (tmp_path / "a.py").write_text("x = 1\n")
    sandbox, queue = Sandbox(), list(results)
    monkeypatch.setattr(sandbox, "_run", lambda workspace: queue.pop(0))
    assert sandbox.check(tmp_path, "a.py", b"x = 2\n")["ok"] is ok
    assert (tmp_path / "a.py").read_text() == "x = 1\n"


def test_sarif_skips_malformed_results_and_uses_rule_level(make_project, tmp_path):
    sarif = tmp_path / "r.sarif"
    sarif.write_text(json.dumps({"runs": [{"tool": {"driver": {"name": "X", "rules": [
        {"id": "r", "defaultConfiguration": {"level": "error"}}]}}, "results": [
        {"ruleId": "broken"},
        {"ruleId": "r", "message": {"text": "Bad"}, "locations": [
            {"physicalLocation": {"artifactLocation": {"uri": "a.py"},
                                  "region": {"startLine": 1}}}]},
    ]}]}))
    project = make_project({"a.py": "x = 1\n"}, report=sarif)
    [finding] = open_findings(project)
    assert finding["severity"] == "high"


def test_sonar_impacts_severity_is_used(make_project, tmp_path):
    sonar = tmp_path / "sonar.json"
    sonar.write_text(json.dumps({"issues": [{"component": "key:a.py", "rule": "py:S1",
                                             "message": "m", "line": 1,
                                             "impacts": [{"severity": "HIGH"}]}]}))
    project = make_project({"a.py": "x = 1\n"}, report=sonar)
    assert open_findings(project)[0]["severity"] == "high"


def test_unreadable_files_are_reported_as_skipped(make_project, tmp_path, capsys):
    project = make_project({"a.py": "x = 1\n"})
    (project.root / "b.py").write_bytes(b"\xff\xfe eval")
    project.scan()
    assert [s["path"] for s in project.state()["skipped"]] == ["b.py"]
    assert main(["scan", str(project.root)]) == 0
    assert "skipped" in capsys.readouterr().err


def test_cli_rejects_bad_port_and_suggests_command(capsys):
    with pytest.raises(SystemExit):
        main(["demo", "--port", "70000"])
    assert main(["scna"]) == 2
    assert "Did you mean 'scan'" in capsys.readouterr().err


def test_server_assets_tolerate_query_and_ids_must_be_a_list(server):
    assert call(server, "GET", "/?x=1")[0] == 200
    assert call(server, "POST", "/api/reject", {"ids": "abc"})[0] == 400
