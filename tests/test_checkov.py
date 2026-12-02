import json

import pytest

from secgate.models import Category, Severity
from secgate.parsers import ReportError, detect_tool, load_report
from secgate.parsers.checkov import severity_table


def test_detect_all_checkov_shapes(fixtures):
    for name in ("checkov.json", "checkov-empty.json", "checkov-parse-error.json"):
        assert detect_tool(json.loads((fixtures / name).read_text())) == "checkov", name


def test_checkov_findings(fixtures):
    findings = load_report(fixtures / "checkov.json")
    assert len(findings) == 34
    assert all(f.category is Category.IAC for f in findings)
    assert {f.extra["framework"] for f in findings} == {"kubernetes", "dockerfile", "terraform"}

    by_rule = {f.rule_id: f for f in findings}
    ssh = by_rule["CKV_AWS_24"]
    assert ssh.severity is Severity.HIGH
    assert (ssh.file, ssh.line) == ("infra/terraform/main.tf", 15)  # chemin relatif
    assert ssh.extra["resource"] == "aws_security_group.ssh"


@pytest.mark.parametrize(
    "check, expected",
    [
        ("CKV_K8S_16", Severity.HIGH),  # conteneur privilégié
        ("CKV_AWS_20", Severity.HIGH),  # S3 en lecture publique
        ("CKV_DOCKER_3", Severity.MEDIUM),  # pas d'utilisateur non root
        ("CKV2_AWS_62", Severity.LOW),  # notifications S3 : hygiène, valeur par défaut
    ],
)
def test_severity_table_applied(fixtures, check, expected):
    by_rule = {f.rule_id: f for f in load_report(fixtures / "checkov.json")}
    assert by_rule[check].severity is expected


def test_severity_from_checkov_wins_when_present(fixtures, tmp_path):
    report = json.loads((fixtures / "checkov.json").read_text())
    for fw in report:
        for c in fw["results"]["failed_checks"]:
            c["severity"] = "CRITICAL"
    p = tmp_path / "c.json"
    p.write_text(json.dumps(report))
    assert {f.severity for f in load_report(p)} == {Severity.CRITICAL}


def test_severity_table_is_valid():
    default, checks = severity_table()
    assert default is Severity.LOW
    assert all(k.startswith(("CKV_", "CKV2_")) for k in checks)


def test_fingerprint_does_not_depend_on_lines(fixtures, tmp_path):
    report = json.loads((fixtures / "checkov.json").read_text())
    for fw in report:
        for c in fw["results"]["failed_checks"]:
            c["file_line_range"] = [c["file_line_range"][0] + 10, c["file_line_range"][1] + 10]
    p = tmp_path / "shifted.json"
    p.write_text(json.dumps(report))
    before = {f.fingerprint for f in load_report(fixtures / "checkov.json")}
    assert before == {f.fingerprint for f in load_report(p)}
    assert len(before) == 34


def test_empty_report(fixtures):
    assert load_report(fixtures / "checkov-empty.json") == []


def test_parsing_errors_are_reported(fixtures):
    [f] = load_report(fixtures / "checkov-parse-error.json")
    assert f.rule_id == "checkov-parsing-error"
    assert f.severity is Severity.MEDIUM
    assert f.extra == {"framework": "terraform", "count": 1}


def test_malformed_check_fails_closed(fixtures, tmp_path):
    report = json.loads((fixtures / "checkov.json").read_text())
    del report[0]["results"]["failed_checks"][0]["check_id"]
    p = tmp_path / "bad.json"
    p.write_text(json.dumps(report))
    with pytest.raises(ReportError, match="mal formé"):
        load_report(p)
