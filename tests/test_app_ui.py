import pytest
from fastapi.testclient import TestClient

from ghostcred.app.server import create_app
from ghostcred.app.store import Store

KEY = "sk-" + "aB3dE5fG7h" * 4
TOKEN = "t" * 32


@pytest.fixture
def env(tmp_path):
    root = tmp_path / "proj"
    root.mkdir()
    (root / ".env").write_text(f"OPENAI_API_KEY={KEY}\n")
    st = Store(str(tmp_path / "a.db"))
    app = create_app(st, [str(root)], TOKEN, global_configs=False)
    c = TestClient(app, base_url="http://127.0.0.1:8765", cookies={"ghostcred_token": app.state.session}, raise_server_exceptions=False)
    return app, st, c


def test_scan_then_list_shows_redacted(env):
    _, _, c = env
    assert c.post("/scan").status_code == 200
    body = c.get("/").text
    assert "openai_api_key" in body and "sk-aB3" in body
    assert KEY not in body


def test_detail_page_has_no_raw_secret(env):
    _, st, c = env
    c.post("/scan")
    fid = next(r["id"] for r in st.list_findings() if r["provider"] == "openai_api_key")
    page = c.get(f"/findings/{fid}")
    assert page.status_code == 200 and "OPENAI_API_KEY" in page.text
    assert KEY not in page.text


def test_detail_404(env):
    assert env[2].get("/findings/999").status_code == 404


def test_concurrent_scan_409(env):
    app, _, c = env
    app.state.scan_lock.acquire()
    try:
        assert c.post("/scan").status_code == 409
    finally:
        app.state.scan_lock.release()


def test_scan_error_returns_500_and_keeps_statuses(env, monkeypatch):
    app, st, c = env
    c.post("/scan")
    before = [dict(r) for r in st.list_findings()]

    def boom(*a, **k):
        raise RuntimeError("engine down")

    monkeypatch.setattr("ghostcred.app.server.run_scan", boom)
    assert c.post("/scan").status_code == 500
    assert [dict(r) for r in st.list_findings()] == before
    assert not app.state.scan_lock.locked()


def test_status_filter(env):
    _, _, c = env
    c.post("/scan")
    assert "openai_api_key" in c.get("/?status=new").text
    assert "openai_api_key" not in c.get("/?status=gone").text


def test_scan_errors_are_visible_html(env, monkeypatch):
    app, _, c = env
    monkeypatch.setattr("ghostcred.app.server.run_scan", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("x")))
    r = c.post("/scan")
    assert r.status_code == 500 and "Scan failed" in r.text
    app.state.scan_lock.acquire()
    try:
        r = c.post("/scan")
        assert r.status_code == 409 and "already running" in r.text
    finally:
        app.state.scan_lock.release()


def test_htmx_swaps_error_responses(env):
    assert "responseHandling" in env[2].get("/").text


def test_detail_shows_readable_dates(env):
    _, st, c = env
    c.post("/scan")
    fid = st.list_findings()[0]["id"]
    seen = int(st.get_finding(fid)["first_seen"])
    page = c.get(f"/findings/{fid}").text
    assert str(seen) not in page
    assert "UTC" in page
