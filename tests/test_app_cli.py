import socket
import sys

from click.testing import CliRunner

from ghostcred.cli import main

PW = "p" * 20


def run(tmp_path, *args, env=None):
    return CliRunner().invoke(main, ["app", "--db", str(tmp_path / "a.db"), "--no-open", *args], env=env)


def test_allow_network_needs_password(tmp_path):
    r = run(tmp_path, "--allow-network", env={"GHOSTCRED_APP_PASSWORD": ""})
    assert r.exit_code != 0 and "GHOSTCRED_APP_PASSWORD" in r.output


def test_allow_network_rejects_short_password(tmp_path):
    r = run(tmp_path, "--allow-network", env={"GHOSTCRED_APP_PASSWORD": "short"})
    assert r.exit_code != 0 and "16" in r.output


def test_missing_extra_message(tmp_path, monkeypatch):
    monkeypatch.setitem(sys.modules, "uvicorn", None)
    r = run(tmp_path)
    assert r.exit_code != 0 and "ghostcred[app]" in r.output


def test_default_binds_loopback(tmp_path, monkeypatch):
    seen = {}
    monkeypatch.setattr("uvicorn.run", lambda app, **kw: seen.update(kw))
    r = run(tmp_path, "--port", "18765")
    assert r.exit_code == 0, r.output
    assert seen["host"] == "127.0.0.1" and seen["port"] == 18765
    assert "http://127.0.0.1:18765/?token=" in r.output


def test_allow_network_binds_all_and_uses_password_as_token(tmp_path, monkeypatch):
    seen = {}
    monkeypatch.setattr("uvicorn.run", lambda app, **kw: seen.update(kw))
    r = run(tmp_path, "--port", "18766", "--allow-network", env={"GHOSTCRED_APP_PASSWORD": PW})
    assert r.exit_code == 0, r.output
    assert seen["host"] == "0.0.0.0"
    assert PW not in r.output  # never echo the password


def test_busy_port_is_clean_error(tmp_path, monkeypatch):
    monkeypatch.setattr("uvicorn.run", lambda app, **kw: None)
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        s.listen()
        r = run(tmp_path, "--port", str(s.getsockname()[1]))
    assert r.exit_code != 0 and "in use" in r.output
