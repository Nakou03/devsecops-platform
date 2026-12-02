import json

import pytest
from conftest import PROJECT, at, post, rebuild


def test_ingest_real_secgate_report(client, ingest_token, read_token, secgate_report):
    r = post(client, ingest_token, secgate_report)
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["created"] is True
    assert body["base_scan_id"] is None and body["new_count"] is None  # premier scan

    scan = client.get(f"/api/v1/scans/{body['scan_id']}", headers={"Authorization": f"Bearer {read_token}"})
    s = scan.json()
    assert s["total"] == len(secgate_report["findings"])
    assert s["blocking"] == secgate_report["summary"]["blocking"] > 0
    assert s["decision"] == "fail"
    assert s["run_url"] == f"https://github.com/{PROJECT}/actions/runs/123"
    assert s["by_tool"] == secgate_report["summary"]["by_tool"]


def test_same_report_twice_is_idempotent(client, ingest_token, secgate_report):
    first = post(client, ingest_token, secgate_report)
    again = post(client, ingest_token, secgate_report)
    assert (first.status_code, again.status_code) == (201, 200)
    assert again.json()["created"] is False
    assert again.json()["scan_id"] == first.json()["scan_id"]


def test_diff_counts_on_ingest(client, ingest_token, secgate_report):
    findings = secgate_report["findings"]
    post(
        client,
        ingest_token,
        rebuild(secgate_report, findings[:10], ref="refs/heads/main") | {"generated_at": at(0)},
    )
    second = rebuild(secgate_report, findings[5:12]) | {"generated_at": at(5)}
    body = post(client, ingest_token, second).json()
    assert (body["new_count"], body["fixed_count"]) == (2, 5)


@pytest.mark.parametrize(
    "mutate, fragment",
    [
        (lambda r: r.update(schema_version=2), "schema_version"),
        (lambda r: r["summary"].update(total=1), "résumé"),
        (lambda r: r.update(decision="pass"), "décision"),
        (lambda r: r["findings"].append(dict(r["findings"][0])), "résumé"),
        (lambda r: r["findings"][0].update(severity="URGENT"), "severity"),
        (lambda r: r["findings"][0].update(fingerprint="../../etc"), "fingerprint"),
        (lambda r: r["context"].update(sha="pas-un-sha"), "sha"),
        (lambda r: r.update(generated_at="2026-12-01T12:00:00"), "fuseau"),
    ],
)
def test_invalid_reports_are_rejected(client, ingest_token, secgate_report, mutate, fragment):
    report = json.loads(json.dumps(secgate_report))
    mutate(report)
    r = post(client, ingest_token, report)
    assert r.status_code == 422
    assert fragment in r.text


def test_duplicate_fingerprints_rejected(client, ingest_token, secgate_report):
    f = secgate_report["findings"][0]
    report = rebuild(secgate_report, [f, f])
    r = post(client, ingest_token, report)
    assert r.status_code == 422 and "double" in r.text


def test_validation_errors_do_not_echo_input(client, ingest_token, secgate_report):
    report = json.loads(json.dumps(secgate_report))
    report["findings"][0]["severity"] = "AKIA_SECRET_VALUE"
    r = post(client, ingest_token, report)
    assert r.status_code == 422 and "AKIA_SECRET_VALUE" not in r.text


def test_wrong_content_type(client, ingest_token, secgate_report):
    r = post(client, ingest_token, secgate_report, **{"Content-Type": "text/plain"})
    assert r.status_code == 415


def test_body_too_large(client, ingest_token, secgate_report, monkeypatch):
    monkeypatch.setenv("DEVSECOPS_MAX_BODY_BYTES", "1000")
    from app.config import get_settings

    get_settings.cache_clear()
    r = post(client, ingest_token, secgate_report)
    assert r.status_code == 413

    # Sans Content-Length (envoi en flux), la limite s'applique aussi.
    chunks = (json.dumps(secgate_report).encode()[i : i + 500] for i in range(0, 5000, 500))
    r = client.post(
        "/api/v1/scans",
        content=chunks,
        headers={"Authorization": f"Bearer {ingest_token}", "Content-Type": "application/json"},
    )
    assert r.status_code == 413


def test_too_many_findings(client, ingest_token, secgate_report, monkeypatch):
    monkeypatch.setenv("DEVSECOPS_MAX_FINDINGS_PER_SCAN", "3")
    from app.config import get_settings

    get_settings.cache_clear()
    assert post(client, ingest_token, secgate_report).status_code == 422


def test_empty_report_is_accepted(client, ingest_token, secgate_report):
    r = post(client, ingest_token, rebuild(secgate_report, []))
    assert r.status_code == 201
