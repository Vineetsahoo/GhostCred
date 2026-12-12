import pytest
from fastapi.testclient import TestClient

from ghostcred.app.server import create_app
from ghostcred.app.store import Store

TOKEN = "t" * 32
BASE = "http://127.0.0.1:8765"


@pytest.fixture
def app(tmp_path):
    return create_app(Store(str(tmp_path / "a.db")), [str(tmp_path)], TOKEN, global_configs=False)


def client(app, **kw):
    return TestClient(app, base_url=BASE, raise_server_exceptions=False, follow_redirects=False, **kw)


def test_no_token_403(app):
    assert client(app).get("/").status_code == 403


def test_wrong_token_403(app):
    assert client(app, cookies={"ghostcred_token": "x" * 32}).get("/").status_code == 403
    assert client(app).get("/?token=" + "x" * 32).status_code == 403


def test_bad_host_403_even_with_valid_cookie(app):
    c = client(app, cookies={"ghostcred_token": TOKEN})
    assert c.get("/", headers={"Host": "evil.example"}).status_code == 403
    assert c.get("/", headers={"Host": "localhost:8765"}).status_code == 200


def test_token_query_sets_cookie_and_redirects(app):
    r = client(app).get("/?token=" + TOKEN)
    assert r.status_code == 303 and r.headers["location"] == "/"
    cookie = r.headers["set-cookie"].lower()
    assert "ghostcred_token=" in cookie and "httponly" in cookie and "samesite=strict" in cookie
    assert TOKEN not in r.headers["location"]


def test_post_scan_needs_cookie(app):
    assert client(app).post("/scan").status_code == 403
    assert client(app, cookies={"ghostcred_token": TOKEN}).post("/scan").status_code == 200


def test_allow_any_host_still_needs_token(tmp_path):
    a = create_app(Store(str(tmp_path / "b.db")), [str(tmp_path)], TOKEN, global_configs=False, allow_any_host=True)
    c = client(a)
    assert c.get("/", headers={"Host": "box.lan:8765"}).status_code == 403
    c2 = client(a, cookies={"ghostcred_token": TOKEN})
    assert c2.get("/", headers={"Host": "box.lan:8765"}).status_code == 200
