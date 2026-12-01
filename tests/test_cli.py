import json

from secgate.cli import EXIT_ERROR, EXIT_FAIL, EXIT_OK, main


def reports(fixtures):
    names = ("semgrep.json", "trivy-fs.json", "trivy-image.json", "gitleaks.json")
    return [arg for n in names for arg in ("-r", str(fixtures / n))]


def test_demo_reports_fail(fixtures, tmp_path, capsys):
    out, summary = tmp_path / "decision.json", tmp_path / "summary.md"
    code = main(
        [
            "evaluate",
            *reports(fixtures),
            "--output-json",
            str(out),
            "--summary-md",
            str(summary),
            "--today",
            "2026-12-01",
        ]
    )
    assert code == EXIT_FAIL

    data = json.loads(out.read_text())
    assert data["decision"] == "fail"
    assert data["summary"]["total"] == len(data["findings"]) == 46
    assert data["summary"]["blocking"] >= 4
    blocking = {f["rule_id"] for f in data["findings"] if f["action"] == "block"}
    assert {
        "CVE-2020-14343",
        "demo-fake-token",
        "rules.devsecops.python.flask-tainted-shell-command",
    } <= blocking
    assert "ÉCHEC" in summary.read_text()


def test_exceptions_turn_fail_into_pass(fixtures, tmp_path):
    """Scénario : accepter explicitement chaque constat bloquant fait passer la porte."""
    out = tmp_path / "d.json"
    main(["evaluate", *reports(fixtures), "--output-json", str(out), "--today", "2026-12-01"])
    blocking = [f for f in json.loads(out.read_text())["findings"] if f["action"] == "block"]

    exc = tmp_path / "exceptions.toml"
    exc.write_text(
        "".join(
            f'[[exceptions]]\nfingerprint = "{f["fingerprint"]}"\njustification = "test"\n'
            f'owner = "ci"\nexpires = 2026-12-15\n\n'
            for f in blocking
        )
    )
    code = main(
        [
            "evaluate",
            *reports(fixtures),
            "--exceptions",
            str(exc),
            "--output-json",
            str(out),
            "--today",
            "2026-12-01",
        ]
    )
    assert code == EXIT_OK
    assert json.loads(out.read_text())["decision"] == "warn"


def test_missing_exceptions_file_is_ignored(fixtures, tmp_path):
    code = main(
        ["evaluate", "-r", str(fixtures / "gitleaks.json"), "--exceptions", str(tmp_path / "absent.toml")]
    )
    assert code == EXIT_FAIL


def test_invalid_report_fails_closed(tmp_path, capsys):
    bad = tmp_path / "bad.json"
    bad.write_text("{}")
    assert main(["evaluate", "-r", str(bad)]) == EXIT_ERROR
    assert "erreur" in capsys.readouterr().err


def test_github_annotations(fixtures, capsys):
    main(["evaluate", "-r", f"gitleaks={fixtures / 'gitleaks.json'}", "--github-annotations"])
    out = capsys.readouterr().out
    assert "::error file=app/app.py,line=18,title=gitleaks%3A demo-fake-token::[CRITICAL]" in out


def test_annotations_skip_findings_without_file(fixtures, capsys):
    """Les paquets d'une image n'ont pas de fichier : pas d'annotation mal placée."""
    main(["evaluate", "-r", str(fixtures / "trivy-image.json"), "--github-annotations"])
    lines = [line for line in capsys.readouterr().out.splitlines() if line.startswith("::")]
    assert lines == []


def test_annotations_are_capped_per_level(fixtures, capsys):
    main(["evaluate", *reports(fixtures), "--github-annotations"])
    lines = capsys.readouterr().out.splitlines()
    errors = [line for line in lines if line.startswith("::error ")]
    warnings = [line for line in lines if line.startswith("::warning ")]
    assert 0 < len(errors) <= 10 and 0 < len(warnings) <= 10
    assert all("file=" in line for line in errors + warnings)
