import re

from ghostcred.app.store import Store


def test_salt_is_stable_across_reopen(tmp_path):
    db = str(tmp_path / "a.db")
    first = Store(db).salt()
    assert re.fullmatch(r"[0-9a-f]{32}", first)
    assert Store(db).salt() == first


def test_no_secret_column(tmp_path):
    cols = [r["name"] for r in Store(str(tmp_path / "a.db")).conn.execute("PRAGMA table_info(findings)")]
    assert cols and not any("secret" in c or "raw" in c for c in cols)


def test_db_file_is_private(tmp_path):
    db = tmp_path / "a.db"
    Store(str(db))
    assert (db.stat().st_mode & 0o777) == 0o600
