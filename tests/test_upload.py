import json
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from secgate.cli import main
from secgate.upload import UploadError, check_url, fill_context


class _Api(BaseHTTPRequestHandler):
    status = 201
    response = {"scan_id": 7, "created": True, "base_scan_id": 3, "new_count": 1, "fixed_count": 12}
    received: list = []

    def do_POST(self):  # noqa: N802 - nom imposé par http.server
        body = self.rfile.read(int(self.headers["Content-Length"]))
        _Api.received.append((self.path, dict(self.headers), json.loads(body)))
        self.send_response(self.status)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps(self.response).encode())

    def log_message(self, *args):
        pass


@pytest.fixture
def api():
    _Api.received, _Api.status = [], 201
    server = HTTPServer(("127.0.0.1", 0), _Api)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}"
    server.shutdown()


@pytest.fixture
def report(tmp_path):
    p = tmp_path / "secgate.json"
    p.write_text(json.dumps({"schema_version": 1, "context": {"sha": None, "ref": None}, "findings": []}))
    return p


def test_upload_sends_report_with_token(api, report, monkeypatch, capsys):
    monkeypatch.setenv("SECGATE_API_TOKEN", "dso_test")
    assert main(["upload", str(report), "--url", api + "/"]) == 0
    [(path, headers, body)] = _Api.received
    assert path == "/api/v1/scans"
    assert headers["Authorization"] == "Bearer dso_test"
    assert body["schema_version"] == 1
    assert "1 nouveau(x), 12 corrigé(s)" in capsys.readouterr().out


def test_upload_fills_git_context(api, report, monkeypatch, tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    git = ["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@t"]
    subprocess.run([*git[:3], "init", "-q", "-b", "main"], check=True)
    subprocess.run([*git, "commit", "-q", "--allow-empty", "-m", "x"], check=True)
    monkeypatch.setenv("SECGATE_API_TOKEN", "dso_test")
    main(["upload", str(report), "--url", api, "--source-root", str(repo)])
    ctx = _Api.received[0][2]["context"]
    assert ctx["ref"] == "refs/heads/main" and len(ctx["sha"]) == 40 and ctx["event_name"] == "local"


def test_ci_context_is_kept(tmp_path):
    report = {"context": {"sha": "abc1234", "ref": "refs/pull/1/merge", "event_name": "pull_request"}}
    assert fill_context(report, tmp_path)["context"] == report["context"]


def test_outside_git_repo(tmp_path):
    ctx = fill_context({"context": {}}, tmp_path)["context"]
    assert ctx["sha"] is None and ctx["ref"] is None


def test_token_required(report, monkeypatch, capsys):
    monkeypatch.delenv("SECGATE_API_TOKEN", raising=False)
    assert main(["upload", str(report), "--url", "https://x.example"]) == 2
    assert "SECGATE_API_TOKEN" in capsys.readouterr().err


@pytest.mark.parametrize("url", ["http://devsecops.example.org", "ftp://localhost", "file:///etc/passwd"])
def test_plain_http_refused_outside_localhost(url):
    with pytest.raises(UploadError, match="HTTPS"):
        check_url(url)


@pytest.mark.parametrize(
    "url", ["https://devsecops.example.org", "http://localhost:8000", "http://127.0.0.1"]
)
def test_accepted_urls(url):
    assert check_url(url) == url


def test_api_error_is_reported(api, report, monkeypatch, capsys):
    _Api.status = 422
    monkeypatch.setenv("SECGATE_API_TOKEN", "dso_test")
    assert main(["upload", str(report), "--url", api]) == 2
    assert "422" in capsys.readouterr().err


def test_api_unreachable(report, monkeypatch, capsys):
    monkeypatch.setenv("SECGATE_API_TOKEN", "dso_test")
    assert main(["upload", str(report), "--url", "http://127.0.0.1:9"]) == 2
    assert "injoignable" in capsys.readouterr().err


def test_unreadable_report(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("SECGATE_API_TOKEN", "dso_test")
    assert main(["upload", str(tmp_path / "absent.json"), "--url", "http://localhost"]) == 2
