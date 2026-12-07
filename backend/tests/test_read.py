"""Lecture et comparaison, sur le scénario de la démo : main vulnérable, puis une
PR qui corrige une partie des failles et en introduit une nouvelle."""

import pytest
from conftest import at, post, rebuild


def auth(token):
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
def scenario(client, ingest_token, secgate_report):
    findings = secgate_report["findings"]
    blocking = [f for f in findings if f["action"] == "block"]
    others = [f for f in findings if f["action"] != "block"][:20]
    new = dict(others[0], fingerprint="f" * 32, rule_id="nouvelle-regle", action="warn")

    main1 = rebuild(secgate_report, blocking + others, ref="refs/heads/main") | {"generated_at": at(0)}
    pr = rebuild(
        secgate_report, others + [new], ref="refs/pull/1/merge", event_name="pull_request", sha="b" * 40
    )
    pr |= {"generated_at": at(10)}
    main2 = rebuild(secgate_report, blocking + others[:15], ref="refs/heads/main", sha="c" * 40)
    main2 |= {"generated_at": at(20)}
    ids = [post(client, ingest_token, r).json()["scan_id"] for r in (main1, pr, main2)]
    return {"ids": ids, "blocking": blocking, "others": others, "new": new}


def test_projects_with_latest_scan(client, read_token, scenario):
    [p] = client.get("/api/v1/projects", headers=auth(read_token)).json()
    assert p["scan_count"] == 3
    assert p["latest_scan"]["id"] == scenario["ids"][2]
    assert client.get(f"/api/v1/projects/{p['id']}", headers=auth(read_token)).json() == p
    assert client.get("/api/v1/projects/99", headers=auth(read_token)).status_code == 404


def test_refs_and_scans(client, read_token, scenario):
    h = auth(read_token)
    assert client.get("/api/v1/projects/1/refs", headers=h).json() == ["refs/heads/main", "refs/pull/1/merge"]
    scans = client.get("/api/v1/projects/1/scans", headers=h, params={"ref": "refs/heads/main"}).json()
    assert [s["id"] for s in scans] == [scenario["ids"][2], scenario["ids"][0]]  # récent d'abord
    assert client.get("/api/v1/projects/99/scans", headers=h).status_code == 404


def test_pr_is_compared_to_default_branch(client, read_token, scenario):
    """Pas de scan précédent sur la PR : la référence est le dernier scan de main."""
    main1, pr, _ = scenario["ids"]
    d = client.get(f"/api/v1/scans/{pr}/diff", headers=auth(read_token)).json()
    assert d["base_scan_id"] == main1
    assert d["fixed_count"] == len(scenario["blocking"])  # ce que la PR corrige
    assert {f["action"] for f in d["fixed"]} == {"block"}
    assert d["new_count"] == 1 and d["new"][0]["rule_id"] == "nouvelle-regle"
    assert d["persistent_count"] == len(scenario["others"])
    assert d["truncated"] is False


def test_branch_is_compared_to_its_previous_scan(client, read_token, scenario):
    main1, _, main2 = scenario["ids"]
    s = client.get(f"/api/v1/scans/{main2}", headers=auth(read_token)).json()
    assert s["base_scan_id"] == main1  # pas la PR, plus récente mais sur une autre référence
    assert (s["new_count"], s["fixed_count"]) == (0, 5)


def test_explicit_base(client, read_token, scenario):
    main1, pr, main2 = scenario["ids"]
    d = client.get(f"/api/v1/scans/{main2}/diff", params={"base": pr}, headers=auth(read_token)).json()
    assert d["base_scan_id"] == pr
    assert d["new_count"] == len(scenario["blocking"])


def test_base_from_other_project_rejected(client, read_token, make_token, secgate_report, scenario):
    from app.models import Scope

    other = post(client, make_token(Scope.INGEST, "x/y"), secgate_report).json()["scan_id"]
    r = client.get(
        f"/api/v1/scans/{scenario['ids'][0]}/diff", params={"base": other}, headers=auth(read_token)
    )
    assert r.status_code == 400


def test_first_scan_has_no_base(client, read_token, scenario):
    main1 = scenario["ids"][0]
    s = client.get(f"/api/v1/scans/{main1}", headers=auth(read_token)).json()
    assert s["base_scan_id"] is None and s["new_count"] is None
    d = client.get(f"/api/v1/scans/{main1}/diff", headers=auth(read_token)).json()
    assert d["fixed"] == [] and d["new_count"] == s["total"]
    p = client.get(
        f"/api/v1/scans/{main1}/findings", params={"status": "persistent"}, headers=auth(read_token)
    )
    assert p.json()["total"] == 0


def test_findings_sorted_filtered_and_paginated(client, read_token, scenario):
    main2 = scenario["ids"][2]
    h = auth(read_token)
    page = client.get(f"/api/v1/scans/{main2}/findings", params={"limit": 5}, headers=h).json()
    order = ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
    sev = [order.index(f["severity"]) for f in page["items"]]
    assert sev == sorted(sev, reverse=True) and page["total"] > 5

    rest = client.get(f"/api/v1/scans/{main2}/findings", params={"limit": 5, "offset": 5}, headers=h).json()
    assert not {f["fingerprint"] for f in page["items"]} & {f["fingerprint"] for f in rest["items"]}

    high = client.get(f"/api/v1/scans/{main2}/findings", params={"min_severity": "HIGH"}, headers=h).json()
    assert all(f["severity"] in ("HIGH", "CRITICAL") for f in high["items"])
    blocking = client.get(f"/api/v1/scans/{main2}/findings", params={"action": "block"}, headers=h).json()
    assert blocking["total"] == len(scenario["blocking"])
    iac = client.get(
        f"/api/v1/scans/{main2}/findings", params={"category": "iac", "tool": "checkov"}, headers=h
    )
    assert all(f["tool"] == "checkov" for f in iac.json()["items"])


def test_first_seen_and_status(client, read_token, scenario):
    """Un constat persistant garde la date de sa première apparition."""
    main2 = scenario["ids"][2]
    items = client.get(
        f"/api/v1/scans/{main2}/findings", params={"limit": 500}, headers=auth(read_token)
    ).json()["items"]
    assert {f["status"] for f in items} == {"persistent"}
    assert {f["first_seen_at"][:16] for f in items} == {"2026-12-01T12:00"}

    pr = scenario["ids"][1]
    new = client.get(
        f"/api/v1/scans/{pr}/findings", params={"status": "new"}, headers=auth(read_token)
    ).json()
    assert [f["rule_id"] for f in new["items"]] == ["nouvelle-regle"]
    assert new["items"][0]["first_seen_at"].startswith("2026-12-01T12:10")


def test_trend(client, read_token, scenario):
    points = client.get("/api/v1/projects/1/trend", headers=auth(read_token)).json()
    assert [p["scan_id"] for p in points] == [scenario["ids"][0], scenario["ids"][2]]  # main, chronologique
    assert points[0]["blocking"] == len(scenario["blocking"])
    pr = client.get("/api/v1/projects/1/trend", params={"ref": "refs/pull/1/merge"}, headers=auth(read_token))
    assert [p["decision"] for p in pr.json()] == ["warn"]


def test_unknown_scan(client, read_token):
    assert client.get("/api/v1/scans/42", headers=auth(read_token)).status_code == 404


def test_pr_scanned_just_before_main(client, ingest_token, read_token, secgate_report):
    """Cas réel : les runs de la PR et de main tournent en parallèle, celui de la PR
    finit avant. La PR est quand même comparée à main."""
    findings = secgate_report["findings"]
    pr = rebuild(secgate_report, findings[:5], ref="refs/pull/1/merge") | {"generated_at": at(0)}
    main = rebuild(secgate_report, findings, ref="refs/heads/main") | {"generated_at": at(1)}
    pr_id = post(client, ingest_token, pr).json()["scan_id"]
    main_id = post(client, ingest_token, main).json()["scan_id"]
    s = client.get(f"/api/v1/scans/{pr_id}", headers=auth(read_token)).json()
    assert s["base_scan_id"] == main_id
    assert s["fixed_count"] == len(findings) - 5


def test_grouped_hides_semgrep_duplicates(client, ingest_token, read_token, secgate_report):
    """Une ligne signalée par plusieurs règles Semgrep n'apparaît qu'une fois."""
    scan_id = post(client, ingest_token, secgate_report).json()["scan_id"]
    h = auth(read_token)
    url = f"/api/v1/scans/{scan_id}/findings"
    every = client.get(url, params={"limit": 500}, headers=h).json()
    grouped = client.get(url, params={"limit": 500, "grouped": "true"}, headers=h).json()

    duplicates = [f for f in every["items"] if "duplicate_of" in f["extra"]]
    assert duplicates, "le rapport de test contient des doublons Semgrep"
    assert every["total"] == len(secgate_report["findings"])
    assert grouped["total"] == secgate_report["summary"]["distinct"] == every["total"] - len(duplicates)
    shown = {f["fingerprint"] for f in grouped["items"]}
    assert all(d["extra"]["duplicate_of"] in shown for d in duplicates)
    assert all("duplicate_of" not in f["extra"] for f in grouped["items"])

    # Avec un filtre de statut, rien n'est masqué.
    new = client.get(url, params={"status": "new", "grouped": "true", "limit": 500}, headers=h).json()
    assert new["total"] == every["total"]
