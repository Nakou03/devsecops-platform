import json
from pathlib import Path

import pytest

from secgate.models import Category, Severity
from secgate.parsers import ReportError, detect_tool, load_report


@pytest.mark.parametrize(
    "name, tool",
    [
        ("semgrep.json", "semgrep"),
        ("trivy-fs.json", "trivy"),
        ("trivy-image.json", "trivy"),
        ("gitleaks.json", "gitleaks"),
    ],
)
def test_detect_tool(fixtures, name, tool):
    assert detect_tool(json.loads((fixtures / name).read_text())) == tool


def test_semgrep(fixtures):
    findings = load_report(fixtures / "semgrep.json")
    assert len(findings) == 21
    by_rule = {f.rule_id: f for f in findings}

    shell = by_rule["rules.devsecops.python.flask-tainted-shell-command"]
    assert shell.category is Category.SAST
    assert shell.severity is Severity.HIGH  # ERROR -> HIGH
    assert shell.confidence == "HIGH"
    assert shell.cwe == ("CWE-78",)
    assert (shell.file, shell.line) == ("app/app.py", 41)

    # Les règles Semgrep sur Dockerfile / Terraform / Kubernetes relèvent de l'IaC.
    assert by_rule["dockerfile.security.missing-user.missing-user"].category is Category.IAC
    s3 = "terraform.lang.security.s3-public-read-bucket.s3-public-read-bucket"
    assert by_rule[s3].category is Category.IAC
    assert by_rule["yaml.kubernetes.security.run-as-non-root.run-as-non-root"].severity is Severity.LOW


def test_trivy_fs_is_sca(fixtures):
    findings = load_report(fixtures / "trivy-fs.json")
    assert findings and all(f.category is Category.SCA for f in findings)
    pyyaml = next(f for f in findings if f.rule_id == "CVE-2020-14343")
    assert pyyaml.severity is Severity.CRITICAL
    assert (pyyaml.package, pyyaml.installed_version, pyyaml.fixed_version) == ("PyYAML", "5.3.1", "5.4")
    assert pyyaml.cve == "CVE-2020-14343"
    assert pyyaml.file == "requirements.txt"
    assert pyyaml.fix_available


def test_trivy_image(fixtures):
    findings = load_report(fixtures / "trivy-image.json")
    assert findings and all(f.category is Category.IMAGE for f in findings)
    assert any(not f.fix_available for f in findings)  # vulnérabilités sans correctif conservées
    assert {f.extra["target"].split(" ")[0] for f in findings} <= {"demo-vulnerable-app:ci", "Python"}


def test_trivy_image_fingerprint_ignores_image_tag(fixtures, tmp_path):
    """Un nouveau tag d'image ne doit pas faire « apparaître » de nouvelles vulnérabilités."""
    report = json.loads((fixtures / "trivy-image.json").read_text())
    retagged = json.loads(json.dumps(report).replace("demo-vulnerable-app:ci", "demo-vulnerable-app:abc123"))
    other = tmp_path / "retagged.json"
    other.write_text(json.dumps(retagged))
    assert {f.fingerprint for f in load_report(fixtures / "trivy-image.json")} == {
        f.fingerprint for f in load_report(other)
    }


def test_gitleaks_never_keeps_secret_or_author(fixtures):
    [leak] = load_report(fixtures / "gitleaks.json")
    assert leak.category is Category.SECRET
    assert leak.severity is Severity.CRITICAL
    assert (leak.file, leak.line, leak.rule_id) == ("app/app.py", 18, "demo-fake-token")
    serialized = json.dumps(leak.to_dict())
    assert "9F2KQ7XW4LMZ8RT1VBN6YC3HJD5PAE0S" not in serialized  # valeur du jeton factice
    assert "Email" not in serialized and "Author" not in serialized


def test_empty_gitleaks_report(tmp_path):
    p = tmp_path / "gitleaks.json"
    p.write_text("[]")
    assert load_report(p) == []


def test_empty_trivy_report_without_results_key(tmp_path):
    """Régression : Trivy omet « Results » quand il n'y a aucun constat."""
    p = tmp_path / "trivy.json"
    p.write_text('{"SchemaVersion": 2, "ArtifactName": "/src", "ArtifactType": "repository"}')
    assert load_report(p) == []


def test_fingerprints_are_unique(fixtures):
    for name in ("semgrep.json", "trivy-fs.json", "trivy-image.json", "gitleaks.json"):
        fps = [f.fingerprint for f in load_report(fixtures / name)]
        assert len(fps) == len(set(fps)), name


def _shift_lines(report: dict, offset: int) -> dict:
    for r in report["results"]:
        r["start"]["line"] += offset
        r["end"]["line"] += offset
    return report


def test_semgrep_fingerprint_survives_line_shift(fixtures, demo_source, tmp_path):
    """Avec le code source, ajouter des lignes au-dessus d'un constat ne change pas son empreinte."""
    report = json.loads((fixtures / "semgrep.json").read_text())
    report["results"] = [
        r
        for r in report["results"]
        if r["path"] == "app/app.py"
        and r["start"]["line"] in (33, 41)
        and r["start"]["line"] == r["end"]["line"]
    ]
    before = tmp_path / "before.json"
    before.write_text(json.dumps(report))

    shifted_src = tmp_path / "shifted"
    (shifted_src / "app").mkdir(parents=True)
    original = (demo_source / "app" / "app.py").read_text()
    (shifted_src / "app" / "app.py").write_text("# nouvelle ligne\n# encore une\n" + original)
    after = tmp_path / "after.json"
    after.write_text(json.dumps(_shift_lines(report, 2)))

    fp_before = {f.fingerprint for f in load_report(before, source_root=demo_source)}
    fp_after = {f.fingerprint for f in load_report(after, source_root=shifted_src)}
    assert fp_before and fp_before == fp_after


@pytest.mark.parametrize(
    "content, message",
    [
        ("{pas du json", "lecture impossible"),
        ('{"foo": 1}', "non reconnu"),
    ],
)
def test_invalid_reports_raise(tmp_path, content, message):
    p = tmp_path / "r.json"
    p.write_text(content)
    with pytest.raises(ReportError, match=message):
        load_report(p)


def test_wrong_tool_for_report(fixtures):
    with pytest.raises(ReportError, match="pas un rapport semgrep"):
        load_report(fixtures / "gitleaks.json", tool="semgrep")


def test_missing_report(tmp_path: Path):
    with pytest.raises(ReportError):
        load_report(tmp_path / "absent.json")
