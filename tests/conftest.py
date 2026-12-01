from pathlib import Path

import pytest

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture
def fixtures() -> Path:
    return FIXTURES


@pytest.fixture
def demo_source(tmp_path: Path) -> Path:
    """Reproduit les lignes de app/app.py citées par le rapport Semgrep."""
    src = tmp_path / "src"
    (src / "app").mkdir(parents=True)
    lines = [f"# ligne {i}" for i in range(1, 70)]
    lines[32] = "    cur.execute(f\"SELECT id, name FROM users WHERE name = '{name}'\")"
    lines[40] = '    out = subprocess.check_output(f"ping -c 1 {host}", shell=True)'
    (src / "app" / "app.py").write_text("\n".join(lines))
    return src
