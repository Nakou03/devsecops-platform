"""Analyse de plusieurs images : identité de l'image, fusion SARIF, validation des entrées."""

import json
import os
import subprocess
from pathlib import Path

import pytest

from secgate.cli import EXIT_ERROR, EXIT_OK, main
from secgate.parsers import ReportError, load_report
from secgate.report import _location
from secgate.sarif import SarifError, merge

SCAN_SH = Path(__file__).resolve().parent.parent / "scripts" / "scan.sh"


def image_report(fixtures, tmp_path, dockerfile, name=None):
    report = json.loads((fixtures / "trivy-image.json").read_text())
    if dockerfile is not None:
        report["x-devsecops"] = {"dockerfile": dockerfile, "context": "."}
    path = tmp_path / (name or f"{dockerfile or 'none'}.json".replace("/", "-"))
    path.write_text(json.dumps(report))
    return path


def fingerprints(path):
    return {f.fingerprint for f in load_report(path)}


def test_two_images_of_same_base_do_not_collide(fixtures, tmp_path):
    """Deux images construites sur la même base : mêmes CVE, mais constats distincts."""
    api = fingerprints(image_report(fixtures, tmp_path, "backend/Dockerfile"))
    web = fingerprints(image_report(fixtures, tmp_path, "frontend/Dockerfile"))
    assert api and not api & web


def test_root_dockerfile_keeps_previous_fingerprints(fixtures, tmp_path):
    """Un projet à une seule image reste comparable à son historique."""
    before = fingerprints(fixtures / "trivy-image.json")
    assert fingerprints(image_report(fixtures, tmp_path, "Dockerfile")) == before


def test_image_shown_in_location(fixtures, tmp_path):
    findings = load_report(image_report(fixtures, tmp_path, "backend/Dockerfile"))
    assert {f.extra["image"] for f in findings} == {"backend/Dockerfile"}
    assert _location(findings[0]).endswith("(backend/Dockerfile)")
    assert "image" not in load_report(fixtures / "trivy-image.json")[0].extra


@pytest.mark.parametrize("origin", [{"dockerfile": ""}, {"dockerfile": 3}])
def test_invalid_origin_is_rejected(fixtures, tmp_path, origin):
    report = json.loads((fixtures / "trivy-image.json").read_text()) | {"x-devsecops": origin}
    path = tmp_path / "bad.json"
    path.write_text(json.dumps(report))
    with pytest.raises(ReportError):
        load_report(path)


def sarif(tool, rules, results):
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{"tool": {"driver": {"name": tool, "rules": rules}}, "results": results}],
    }


def test_merge_sarif():
    a = sarif("Trivy", [{"id": "CVE-1"}, {"id": "CVE-2"}], [{"ruleId": "CVE-2", "ruleIndex": 1}])
    b = sarif("Trivy", [{"id": "CVE-2"}, {"id": "CVE-3"}], [{"ruleId": "CVE-3", "ruleIndex": 1}])
    merged = merge([a, b])
    assert merged["version"] == "2.1.0" and len(merged["runs"]) == 1
    run = merged["runs"][0]
    assert [r["id"] for r in run["tool"]["driver"]["rules"]] == ["CVE-1", "CVE-2", "CVE-3"]
    assert run["results"] == [{"ruleId": "CVE-2"}, {"ruleId": "CVE-3"}]  # ruleIndex retiré
    assert a["runs"][0]["results"][0]["ruleIndex"] == 1  # entrées non modifiées


def test_merge_sarif_rejects_mixed_tools_and_empty():
    with pytest.raises(SarifError, match="outils différents"):
        merge([sarif("Trivy", [], []), sarif("Semgrep", [], [])])
    with pytest.raises(SarifError):
        merge([{"runs": []}])


def test_merge_sarif_cli(tmp_path, capsys):
    paths = []
    for i in range(2):
        paths.append(tmp_path / f"{i}.sarif")
        paths[-1].write_text(json.dumps(sarif("Trivy", [{"id": f"R{i}"}], [{"ruleId": f"R{i}"}])))
    out = tmp_path / "out.sarif"
    assert main(["merge-sarif", "-o", str(out), *map(str, paths)]) == EXIT_OK
    assert len(json.loads(out.read_text())["runs"][0]["results"]) == 2
    (tmp_path / "bad.sarif").write_text("{")
    assert main(["merge-sarif", "-o", str(out), str(tmp_path / "bad.sarif")]) == EXIT_ERROR


def run_scan_image(src, images=None):
    env = os.environ | {"HOME": str(src), "XDG_CACHE_HOME": str(src / "cache")}
    env.pop("IMAGES", None)
    if images is not None:
        env["IMAGES"] = images
    return subprocess.run(
        [str(SCAN_SH), "image", str(src), str(src / "reports")],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


@pytest.mark.parametrize(
    ("images", "message"),
    [
        ("../Dockerfile", "chemin refusé"),
        ("/etc/Dockerfile", "chemin refusé"),
        ("Dockerfile ../..", "chemin refusé"),
        ("absent/Dockerfile", "introuvable"),
        ("Dockerfile . en-trop", "ligne invalide"),
    ],
)
def test_scan_sh_rejects_bad_images_before_building(tmp_path, images, message):
    """Fail-closed sans lancer Docker : une image listée doit exister et rester dans le dépôt."""
    (tmp_path / "Dockerfile").write_text("FROM scratch\n")
    r = run_scan_image(tmp_path, images)
    assert r.returncode == 2 and message in r.stderr


@pytest.mark.parametrize("images", [None, "", " \n "])
def test_scan_sh_without_images_and_without_dockerfile(tmp_path, images):
    """Usage local (IMAGES non définie) ou entrée vide du workflow : pas d'erreur,
    l'analyse d'image est sautée quand le dépôt n'a pas de Dockerfile."""
    r = run_scan_image(tmp_path, images)
    assert r.returncode == 0, r.stderr
    assert "ignorée (pas de Dockerfile)" in r.stderr
