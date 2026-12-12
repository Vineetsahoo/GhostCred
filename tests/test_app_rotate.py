import pytest
from fastapi.testclient import TestClient

from ghostcred.app.rotation_guides import guide_for
from ghostcred.app.server import create_app
from ghostcred.app.store import Store

KEY = "sk-" + "aB3dE5fG7h" * 4
TOKEN = "t" * 32
KNOWN = ["github_pat", "github_fine_grained_pat", "openai_api_key", "anthropic_api_key",
         "aws_access_key", "aws_secret_key"]


@pytest.fixture
def env(tmp_path):
    root = tmp_path / "proj"
    root.mkdir()
    (root / ".env").write_text(f"OPENAI_API_KEY={KEY}\n")
    st = Store(str(tmp_path / "a.db"))
    app = create_app(st, [str(root)], TOKEN, global_configs=False)
    c = TestClient(app, base_url="http://127.0.0.1:8765", cookies={"ghostcred_token": app.state.session},
                   raise_server_exceptions=False, follow_redirects=False)
    c.post("/scan")
    fid = next(r["id"] for r in st.list_findings() if r["provider"] == "openai_api_key")
    return root, st, c, fid


@pytest.mark.parametrize("provider", KNOWN)
def test_guide_known_providers_have_steps(provider):
    g = guide_for(provider)
    assert isinstance(g.steps, list) and g.steps and g.console_url.startswith("https://")


def test_unknown_provider_falls_back():
    g = guide_for("mystery_token")
    assert isinstance(g.steps, list) and g.steps and "mystery_token" in g.title
    assert g.cli_example == "" and g.console_url == ""


def test_non_revocable_provider_has_no_cli_example():
    assert guide_for("aws_access_key").cli_example == ""
    assert "$GHOSTCRED_SECRET" in guide_for("openai_api_key").cli_example


def test_rotate_page_has_placeholder_not_secret(env):
    _, _, c, fid = env
    page = c.get(f"/findings/{fid}/rotate")
    assert page.status_code == 200
    assert "$GHOSTCRED_SECRET" in page.text and "--dry-run" in page.text
    assert KEY not in page.text


def test_mark_rotated_sets_status(env):
    _, st, c, fid = env
    r = c.post(f"/findings/{fid}/rotated")
    assert r.status_code == 303 and r.headers["location"] == f"/findings/{fid}"
    assert st.conn.execute("SELECT status FROM findings WHERE id=?", (fid,)).fetchone()["status"] == "rotated"


def test_gone_finding_page_says_key_may_still_be_live(env):
    root, _, c, fid = env
    (root / ".env").write_text("")
    c.post("/scan")
    assert "may still be live" in c.get(f"/findings/{fid}").text
    assert "may still be live" in c.get(f"/findings/{fid}/rotate").text


def test_rotate_routes_404_for_unknown_id(env):
    c = env[2]
    assert c.get("/findings/999/rotate").status_code == 404
    assert c.post("/findings/999/rotated").status_code == 404
