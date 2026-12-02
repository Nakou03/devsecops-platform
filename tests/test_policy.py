import datetime as dt
from pathlib import Path

import pytest

from secgate.cli import DEFAULT_POLICY
from secgate.models import Category, Finding, Severity
from secgate.policy import (
    Action,
    Decision,
    PolicyError,
    SecurityException,
    evaluate,
    load_exceptions,
    load_policy,
)

TODAY = dt.date(2026, 12, 1)


def finding(**kw) -> Finding:
    base = dict(
        tool="t", category=Category.SAST, rule_id="r", severity=Severity.LOW, title="t", fingerprint="fp"
    )
    base.update(kw)
    return Finding(**base)


@pytest.fixture
def policy():
    return load_policy(DEFAULT_POLICY)


def test_default_policy_loads(policy):
    assert [r.id for r in policy.rules][:3] == [
        "block-secrets",
        "block-critical-fixable",
        "block-sast-high-confidence",
    ]


def test_no_findings_pass(policy):
    assert evaluate([], policy, today=TODAY).decision is Decision.PASS


def test_low_findings_pass(policy):
    assert evaluate([finding()], policy, today=TODAY).decision is Decision.PASS


@pytest.mark.parametrize(
    "f, expected",
    [
        (finding(category=Category.SECRET, severity=Severity.CRITICAL), Decision.FAIL),
        (finding(category=Category.SCA, severity=Severity.CRITICAL, fixed_version="2.0"), Decision.FAIL),
        # Critique sans correctif disponible : on ne bloque pas une équipe qui ne peut rien faire.
        (finding(category=Category.IMAGE, severity=Severity.CRITICAL), Decision.WARN),
        (finding(category=Category.SAST, severity=Severity.HIGH, confidence="HIGH"), Decision.FAIL),
        (finding(category=Category.SAST, severity=Severity.HIGH, confidence="MEDIUM"), Decision.WARN),
        (finding(category=Category.IAC, severity=Severity.MEDIUM), Decision.WARN),
        (finding(category=Category.IAC, severity=Severity.HIGH), Decision.FAIL),
        (finding(category=Category.SCA, severity=Severity.MEDIUM, fixed_version="1.1"), Decision.PASS),
    ],
)
def test_decisions(policy, f, expected):
    assert evaluate([f], policy, today=TODAY).decision is expected


def test_strongest_action_wins(policy):
    f = finding(category=Category.SECRET, severity=Severity.CRITICAL)
    [result] = evaluate([f], policy, today=TODAY).results
    assert result.action is Action.BLOCK
    assert result.matched_rules == ["block-secrets", "warn-high"]


def _exc(**kw):
    base = dict(
        justification="faux positif : fichier de test",
        owner="sacha",
        expires=dt.date(2026, 12, 31),
        fingerprint="fp",
    )
    base.update(kw)
    return SecurityException(**base)


def test_active_exception_neutralizes_blocking_finding(policy):
    f = finding(category=Category.SECRET, severity=Severity.CRITICAL)
    ev = evaluate([f], policy, [_exc()], today=TODAY)
    assert ev.decision is Decision.PASS
    assert len(ev.accepted) == 1


def test_expired_exception_is_ignored_and_reported(policy):
    f = finding(category=Category.SECRET, severity=Severity.CRITICAL)
    ev = evaluate([f], policy, [_exc(expires=dt.date(2026, 11, 30))], today=TODAY)
    assert ev.decision is Decision.FAIL
    assert len(ev.expired_exceptions) == 1


def test_expired_unrelated_exception_warns(policy):
    ev = evaluate([], policy, [_exc(expires=dt.date(2026, 1, 1))], today=TODAY)
    assert ev.decision is Decision.WARN


def test_exception_by_rule_and_package(policy):
    f = finding(
        category=Category.SCA, severity=Severity.CRITICAL, rule_id="CVE-1", package="lib", fixed_version="2"
    )
    match = _exc(fingerprint=None, rule_id="CVE-1", package="lib")
    other_pkg = _exc(fingerprint=None, rule_id="CVE-1", package="autre")
    assert evaluate([f], policy, [match], today=TODAY).decision is Decision.PASS
    ev = evaluate([f], policy, [other_pkg], today=TODAY)
    assert ev.decision is Decision.FAIL
    assert ev.unused_exceptions == [other_pkg]


def write(tmp_path: Path, content: str) -> Path:
    p = tmp_path / "f.toml"
    p.write_text(content)
    return p


def test_load_exceptions(tmp_path, policy):
    p = write(
        tmp_path,
        """
[[exceptions]]
rule_id = "CVE-2020-14343"
package = "PyYAML"
justification = "yaml.load n'est jamais appelé sur une entrée externe"
owner = "sacha"
expires = 2027-01-15
ticket = "SEC-12"
""",
    )
    [e] = load_exceptions(p, policy, TODAY)
    assert e.expires == dt.date(2027, 1, 15) and e.ticket == "SEC-12"


@pytest.mark.parametrize(
    "body, message",
    [
        ('rule_id = "X"\nowner = "a"\nexpires = 2026-12-20', "justification"),
        ('rule_id = "X"\njustification = "j"\nowner = "a"\nexpires = 2028-01-01', "trop lointaine"),
        ('rule_id = "X"\njustification = "j"\nowner = "a"\nexpires = "bientôt"', "date TOML"),
        ('justification = "j"\nowner = "a"\nexpires = 2026-12-20', "soit 'fingerprint', soit 'rule_id'"),
        (
            'rule_id = "X"\nfingerprint = "y"\njustification = "j"\nowner = "a"\nexpires = 2026-12-20',
            "soit 'fingerprint', soit 'rule_id'",
        ),
    ],
)
def test_invalid_exceptions_are_rejected(tmp_path, policy, body, message):
    with pytest.raises(PolicyError, match=message):
        load_exceptions(write(tmp_path, f"[[exceptions]]\n{body}\n"), policy, TODAY)


@pytest.mark.parametrize(
    "content, message",
    [
        ("version = 2", "version = 1"),
        ("version = 1", "aucune règle"),
        ('version = 1\n[[rules]]\nid = "a"\naction = "explode"', "champ manquant ou invalide"),
        ('version = 1\n[[rules]]\nid = "a"\naction = "block"\nmin_severity = "ENORME"', "sévérité inconnue"),
        ('version = 1\n[[rules]]\nid = "a"\naction = "block"\ncategories = ["dast"]', "dast"),
        (
            'version = 1\n[[rules]]\nid = "a"\naction = "warn"\n[[rules]]\nid = "a"\naction = "block"',
            "double",
        ),
        ("version = ", "f.toml"),
    ],
)
def test_invalid_policies_are_rejected(tmp_path, content, message):
    with pytest.raises(PolicyError, match=message):
        load_policy(write(tmp_path, content))
