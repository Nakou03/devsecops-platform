import datetime as dt
import json

from secgate.cli import DEFAULT_POLICY, main
from secgate.grouping import group_results, primaries
from secgate.models import Category, Finding, Severity
from secgate.parsers import load_report
from secgate.policy import Action, FindingResult, SecurityException, evaluate, load_policy
from secgate.report import github_annotations, to_json, to_markdown

TODAY = dt.date(2026, 12, 1)


def result(
    fp,
    rule="r",
    *,
    line=10,
    file="app.py",
    tool="semgrep",
    severity=Severity.HIGH,
    confidence=None,
    action=Action.WARN,
    category=Category.SAST,
    exception=None,
):
    f = Finding(
        tool=tool,
        category=category,
        rule_id=rule,
        severity=severity,
        title=rule,
        file=file,
        line=line,
        confidence=confidence,
        fingerprint=fp,
    )
    return FindingResult(f, action, [], exception)


def test_same_location_is_grouped_under_the_strongest_finding():
    results = [
        result("a", "low-conf", confidence="LOW"),
        result("b", "high-conf", confidence="HIGH"),
        result("c", "medium", severity=Severity.MEDIUM, confidence="HIGH"),
    ]
    groups = group_results(results)
    assert groups["b"].primary == "b"
    assert groups["b"].others == ("low-conf", "medium")
    assert groups["a"].primary == groups["c"].primary == "b"
    assert [r.finding.fingerprint for r in primaries(results, groups)] == ["b"]


def test_findings_alone_or_elsewhere_are_not_grouped():
    results = [result("a", line=10), result("b", line=11), result("c", file="other.py")]
    assert group_results(results) == {}


def test_only_semgrep_findings_with_a_line_are_grouped():
    results = [
        result("a", tool="trivy"),
        result("b", tool="trivy"),
        result("c", line=None),
        result("d", line=None),
    ]
    assert group_results(results) == {}


def test_a_blocking_finding_is_never_hidden_behind_a_weaker_one():
    exc = SecurityException("faux positif", "moi", TODAY, rule_id="accepted")
    results = [
        result("block", "b", action=Action.BLOCK),
        result("warn", "w", action=Action.WARN),
        result("accepted", "accepted", action=Action.BLOCK, exception=exc),
        result("iac", "i", action=Action.WARN, category=Category.IAC),
    ]
    groups = group_results(results)
    assert groups == {}
    assert len(primaries(results, groups)) == 4


def test_report_marks_duplicates_and_keeps_every_finding(fixtures):
    findings = load_report(fixtures / "semgrep.json")
    ev = evaluate(findings, load_policy(DEFAULT_POLICY), [], TODAY)
    data = to_json(ev, {})

    assert data["summary"]["total"] == 21
    assert data["summary"]["distinct"] == 13
    assert len(data["findings"]) == 21
    by_fp = {f["fingerprint"]: f for f in data["findings"]}
    for f in data["findings"]:
        if "duplicate_of" in f["extra"]:
            primary = by_fp[f["extra"]["duplicate_of"]]
            assert f["rule_id"] in primary["extra"]["also_reported_by"]
            assert (primary["file"], primary["line"], primary["action"]) == (
                f["file"],
                f["line"],
                f["action"],
            )


def test_markdown_and_annotations_show_each_location_once(fixtures):
    ev = evaluate(load_report(fixtures / "semgrep.json"), load_policy(DEFAULT_POLICY), [], TODAY)
    md = to_markdown(ev)
    assert "13 emplacement(s) distinct(s)" in md
    assert "+ 3 autre(s) règle(s) au même endroit" in md
    assert md.count("`app/app.py:33`") == 1

    annotations = github_annotations(ev)
    assert sum("app/app.py,line=33" in a for a in annotations) == 1
    assert any("aussi signalé par" in a for a in annotations)


def test_grouping_does_not_change_the_decision(fixtures, tmp_path):
    out = tmp_path / "secgate.json"
    code = main(["evaluate", "-r", f"semgrep={fixtures / 'semgrep.json'}", "--output-json", str(out)])
    data = json.loads(out.read_text())
    assert code == 1
    assert data["decision"] == "fail"
    assert data["summary"]["blocking"] == 3
