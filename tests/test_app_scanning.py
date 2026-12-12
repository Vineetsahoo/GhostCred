import dataclasses
import os

from ghostcred.app.scanning import FindingRecord, run_scan, slot_for

KEY = "sk-" + "aB3dE5fG7h" * 4


def test_run_scan_has_no_raw_secret(tmp_path):
    (tmp_path / ".env").write_text(f"OPENAI_API_KEY={KEY}\n")
    recs = run_scan([str(tmp_path)], salt="s", global_configs=False)
    assert recs and all(isinstance(r, FindingRecord) for r in recs)
    assert all(KEY not in str(dataclasses.asdict(r)) for r in recs)
    oa = next(r for r in recs if r.provider == "openai_api_key")
    assert oa.slot == "OPENAI_API_KEY"
    assert os.path.isabs(oa.path)


def test_run_scan_one_record_per_location(tmp_path):
    (tmp_path / "a.env").write_text(f"K={KEY}\n")
    (tmp_path / "b.env").write_text(f"K={KEY}\n")
    recs = run_scan([str(tmp_path)], salt="s", global_configs=False)
    assert len({r.path for r in recs}) == 2
    assert len({r.fingerprint for r in recs}) == 1


def test_slot_for_json_key(tmp_path):
    f = tmp_path / "c.json"
    f.write_text('{\n  "apiKey": "x"\n}\n')
    assert slot_for(str(f), 2) == "apiKey"


def test_slot_for_missing_file_is_empty(tmp_path):
    assert slot_for(str(tmp_path / "nope"), 1) == ""


import sqlite3  # noqa: E402

import pytest  # noqa: E402

from ghostcred.app.store import Store  # noqa: E402

SECRET = "sk-proj-" + "A1b2C3d4E5" * 4 + "=="


@pytest.mark.parametrize("line", [
    f"{SECRET}: invalid key",
    f'"{SECRET}": true',
    f"echo {SECRET}=x",
    f"{SECRET}",
])
def test_slot_never_contains_the_secret(tmp_path, line):
    f = tmp_path / "x.txt"
    f.write_text(line + "\n")
    slot = slot_for(str(f), 1, SECRET)
    assert slot == "" and "sk-proj" not in slot


def test_slot_still_found_with_secret_removed(tmp_path):
    f = tmp_path / ".env"
    f.write_text(f"OPENAI_API_KEY={SECRET}\n")
    assert slot_for(str(f), 1, SECRET) == "OPENAI_API_KEY"


def test_slot_rejects_other_secret_as_name(tmp_path):
    other = "ghp_" + "B" * 36
    f = tmp_path / "x.txt"
    f.write_text(f"{other}={SECRET}\n")
    assert slot_for(str(f), 1, SECRET) == ""


def test_stored_db_has_no_secret_for_hostile_lines(tmp_path):
    root = tmp_path / "p"
    root.mkdir()
    (root / "h.txt").write_text(f'"{SECRET}": true\necho {SECRET}=x\n')
    st = Store(str(tmp_path / "a.db"))
    st.apply_scan([str(root)], run_scan([str(root)], st.salt(), False), 1.0, 0.1)
    dump = "\n".join(str(tuple(r)) for r in st.conn.execute("SELECT * FROM findings"))
    assert "A1b2C3d4E5A1b2C3d4E5" not in dump


def test_missing_root_raises(tmp_path):
    with pytest.raises(FileNotFoundError):
        run_scan([str(tmp_path / "typo")], "s", False)
