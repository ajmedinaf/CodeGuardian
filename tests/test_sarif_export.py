import json

import pytest

from codeguardian import __version__
from codeguardian.baseline import fingerprint
from codeguardian.errors import GuardianError
from codeguardian.reports import load_report, to_sarif, write_sarif
from codeguardian.rules import RULES


def finding(**overrides):
    row = {
        "id": "abc123",
        "rule": "py/eval",
        "severity": "high",
        "confidence": "high",
        "title": "eval() runs any code it is given",
        "message": "If the text comes from a user, they can run commands on your machine.",
        "path": "app/main.py",
        "line": 10,
        "snippet": "x = eval(s)",
        "status": "open",
        "area": "source",
    }
    return row | overrides


def run_of(document):
    assert document["version"] == "2.1.0"
    assert document["$schema"].endswith("sarif-2.1.0.json")
    assert len(document["runs"]) == 1
    return document["runs"][0]


def test_sarif_structure_for_github_security():
    document = to_sarif([finding()])
    run = run_of(document)
    driver = run["tool"]["driver"]
    assert driver["name"] == "CodeGuardian"
    assert driver["version"] == __version__
    assert run["automationDetails"]["id"] == "codeguardian"

    (rule,) = driver["rules"]
    assert rule["id"] == "py/eval"
    assert rule["name"] == "PyEval"
    assert rule["shortDescription"]["text"] == RULES["py/eval"][1]
    assert rule["fullDescription"]["text"] == RULES["py/eval"][2]
    assert rule["help"]["text"] == RULES["py/eval"][2]
    assert rule["defaultConfiguration"]["level"] == "error"
    assert rule["properties"]["tags"] == ["security"]
    assert rule["properties"]["security-severity"] == "8.0"

    (result,) = run["results"]
    assert result["ruleId"] == "py/eval"
    assert result["ruleIndex"] == 0
    assert result["level"] == "error"
    assert "eval() runs any code" in result["message"]["text"]
    location = result["locations"][0]["physicalLocation"]
    assert location["artifactLocation"]["uri"] == "app/main.py"
    assert location["region"]["startLine"] == 10
    assert location["region"]["snippet"]["text"] == "x = eval(s)"
    assert result["partialFingerprints"] == {"codeguardian/v1": fingerprint(finding())}
    assert result["properties"] == {
        "severity": "high", "confidence": "high", "area": "source"}


@pytest.mark.parametrize("severity,level", [
    ("high", "error"), ("medium", "warning"), ("low", "note"), ("odd", "warning"),
])
def test_severity_maps_to_sarif_level(severity, level):
    run = run_of(to_sarif([finding(severity=severity)]))
    assert run["results"][0]["level"] == level


def test_fingerprint_survives_line_movement_but_location_updates():
    before = run_of(to_sarif([finding(line=10)]))["results"][0]
    after = run_of(to_sarif([finding(line=250)]))["results"][0]
    assert before["partialFingerprints"] == after["partialFingerprints"]
    region = after["locations"][0]["physicalLocation"]["region"]
    assert region["startLine"] == 250


def test_uris_are_relative_and_percent_encoded(tmp_path):
    rows = [
        finding(path=str(tmp_path / "src" / "my file.py")),
        finding(path="src\\win.py", rule="py/pickle", snippet="pickle.loads(b)"),
        finding(path="./src/plain.py", rule="py/secret", snippet="token = x"),
    ]
    run = run_of(to_sarif(rows, root=tmp_path))
    uris = [r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            for r in run["results"]]
    assert uris == ["src/my%20file.py", "src/plain.py", "src/win.py"]  # sorted by path
    assert all(not uri.startswith(("/", "file:")) and ".." not in uri for uri in uris)


@pytest.mark.parametrize("path", ["/etc/passwd.py", "../outside.py", "a/../../b.py", ""])
def test_unexportable_paths_are_a_clear_error(path):
    with pytest.raises(GuardianError, match="SARIF"):
        to_sarif([finding(path=path)])


def test_absolute_path_outside_root_is_rejected(tmp_path):
    with pytest.raises(GuardianError, match="outside the project root"):
        to_sarif([finding(path="/somewhere/else/a.py")], root=tmp_path)


def test_imported_rules_get_generic_metadata_and_a_safe_id():
    imported = finding(
        rule="Sonar: java:S2077", severity="medium",
        title="Make sure this SQL query is safe",
        message="Make sure this SQL query is safe", path="Main.java", line=4,
        snippet="query.execute(sql)")
    run = run_of(to_sarif([imported]))
    (rule,) = run["tool"]["driver"]["rules"]
    assert rule["id"] == "Sonar-java-S2077"
    assert rule["shortDescription"]["text"] == "Make sure this SQL query is safe"
    assert rule["defaultConfiguration"]["level"] == "warning"
    (result,) = run["results"]
    assert result["ruleId"] == rule["id"]
    # Title already is the message; it is not repeated.
    assert result["message"]["text"] == "Make sure this SQL query is safe"


def test_only_fired_rules_are_declared_and_indexes_match():
    rows = [
        finding(rule="py/weak-hash", severity="medium", path="b.py", line=2,
                title=RULES["py/weak-hash"][1], message=RULES["py/weak-hash"][2],
                snippet="hashlib.md5(s)"),
        finding(path="a.py", line=9),
        finding(path="a.py", line=3),
    ]
    run = run_of(to_sarif(rows))
    rules = run["tool"]["driver"]["rules"]
    assert [rule["id"] for rule in rules] == ["py/eval", "py/weak-hash"]
    for result in run["results"]:
        assert rules[result["ruleIndex"]]["id"] == result["ruleId"]
    # Deterministic order: file, then line.
    places = [(r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
               r["locations"][0]["physicalLocation"]["region"]["startLine"])
              for r in run["results"]]
    assert places == [("a.py", 3), ("a.py", 9), ("b.py", 2)]


def test_empty_and_decided_findings_export_as_an_empty_run():
    run = run_of(to_sarif([finding(status="rejected"), finding(status="accepted")]))
    assert run["results"] == []
    assert run["tool"]["driver"]["rules"] == []
    assert run_of(to_sarif([]))["results"] == []


def test_invalid_line_or_rule_is_a_clear_error():
    with pytest.raises(GuardianError, match="line"):
        to_sarif([finding(line=0)])
    with pytest.raises(GuardianError, match="rule"):
        to_sarif([finding(rule="")])


def test_write_sarif_round_trips_through_the_importer(tmp_path):
    path = write_sarif([finding(), finding(
        rule="py/weak-hash", severity="medium", path="b.py", line=2,
        title=RULES["py/weak-hash"][1], message=RULES["py/weak-hash"][2],
        snippet="hashlib.md5(s)")], tmp_path / "out.sarif")
    document = json.loads(path.read_text())
    assert document["version"] == "2.1.0"
    imported = load_report(path, tmp_path)
    assert imported == [
        {"rule": "CodeGuardian: py/eval", "severity": "high",
         "message": "eval() runs any code it is given. If the text comes from a user, "
                    "they can run commands on your machine.",
         "path": "app/main.py", "line": 10},
        {"rule": "CodeGuardian: py/weak-hash", "severity": "medium",
         "message": RULES["py/weak-hash"][1] + ". " + RULES["py/weak-hash"][2],
         "path": "b.py", "line": 2},
    ]
