import pytest

from ghostcred.app.scanning import FindingRecord
from ghostcred.app.store import Store


def rec(fp, path, slot="K", provider="openai_api_key"):
    return FindingRecord(fp, provider, "env", path, 1, slot, "sk-***", 0.0)


@pytest.fixture
def st(tmp_path):
    return Store(str(tmp_path / "t.db"))


def by(st, fp, path):
    return st.conn.execute("SELECT * FROM findings WHERE fingerprint=? AND path=?", (fp, path)).fetchone()


def test_first_scan_new_then_open(st):
    st.apply_scan(["/r"], [rec("a", "/r/.env")], 1.0, 0.1)
    assert by(st, "a", "/r/.env")["status"] == "new"
    st.apply_scan(["/r"], [rec("a", "/r/.env")], 2.0, 0.1)
    row = by(st, "a", "/r/.env")
    assert row["status"] == "open" and row["first_seen"] == 1.0 and row["last_seen"] == 2.0


def test_missing_in_scanned_root_goes_gone(st):
    st.apply_scan(["/r"], [rec("a", "/r/.env")], 1.0, 0.1)
    st.apply_scan(["/r"], [], 2.0, 0.1)
    assert by(st, "a", "/r/.env")["status"] == "gone"


def test_missing_in_unscanned_root_unchanged(st):
    st.apply_scan(["/r", "/q"], [rec("a", "/r/.env"), rec("b", "/q/.env")], 1.0, 0.1)
    st.apply_scan(["/r"], [], 2.0, 0.1)
    assert by(st, "a", "/r/.env")["status"] == "gone"
    assert by(st, "b", "/q/.env")["status"] == "new"


def test_same_secret_three_files_three_rows(st):
    st.apply_scan(["/r"], [rec("a", f"/r/{n}.env") for n in "xyz"], 1.0, 0.1)
    assert len(st.list_findings()) == 3
    st.apply_scan(["/r"], [rec("a", "/r/x.env")], 2.0, 0.1)
    assert {r["path"]: r["status"] for r in st.list_findings()} == {
        "/r/x.env": "open", "/r/y.env": "gone", "/r/z.env": "gone"}


def test_rotation_in_place_links_replaced_by(st):
    st.apply_scan(["/r"], [rec("old", "/r/.env", "OPENAI_API_KEY")], 1.0, 0.1)
    st.apply_scan(["/r"], [rec("new", "/r/.env", "OPENAI_API_KEY")], 2.0, 0.1)
    old, new = by(st, "old", "/r/.env"), by(st, "new", "/r/.env")
    assert old["status"] == "gone" and new["status"] == "new"
    assert old["replaced_by"] == new["id"]


def test_empty_slot_never_links(st):
    st.apply_scan(["/r"], [rec("old", "/r/.env", "")], 1.0, 0.1)
    st.apply_scan(["/r"], [rec("new", "/r/.env", "")], 2.0, 0.1)
    assert by(st, "old", "/r/.env")["replaced_by"] is None


def test_rotated_not_overwritten_by_gone_but_reopens_if_back(st):
    st.apply_scan(["/r"], [rec("a", "/r/.env")], 1.0, 0.1)
    fid = by(st, "a", "/r/.env")["id"]
    st.mark_rotated(fid)
    st.apply_scan(["/r"], [], 2.0, 0.1)
    assert by(st, "a", "/r/.env")["status"] == "rotated"
    st.apply_scan(["/r"], [rec("a", "/r/.env")], 3.0, 0.1)
    assert by(st, "a", "/r/.env")["status"] == "open"


def test_failed_scan_changes_nothing(st):
    st.apply_scan(["/r"], [rec("a", "/r/.env")], 1.0, 0.1)
    bad = rec(None, "/r/other.env")  # NOT NULL violation mid-apply
    with pytest.raises(Exception):
        st.apply_scan(["/r"], [bad], 2.0, 0.1)
    assert by(st, "a", "/r/.env")["status"] == "new"
    assert st.conn.execute("SELECT count(*) c FROM scans").fetchone()["c"] == 1


def test_list_findings_filters_by_status(st):
    st.apply_scan(["/r"], [rec("a", "/r/.env")], 1.0, 0.1)
    assert len(st.list_findings("new")) == 1 and st.list_findings("gone") == []


def grec(fp, path):
    return FindingRecord(fp, "openai_api_key", "shell_history", path, 1, "K", "sk-***", 0.0)


def test_global_findings_swept_only_when_globals_scanned(st):
    st.apply_scan(["/r"], [grec("g", "/home/u/.bash_history")], 1.0, 0.1, global_scanned=True)
    st.apply_scan(["/r"], [], 2.0, 0.1, global_scanned=False)
    assert by(st, "g", "/home/u/.bash_history")["status"] == "new"
    st.apply_scan(["/r"], [], 3.0, 0.1, global_scanned=True)
    assert by(st, "g", "/home/u/.bash_history")["status"] == "gone"


def test_store_methods_hold_the_lock(st):
    import threading
    done = threading.Event()
    with st.lock:
        t = threading.Thread(target=lambda: (st.list_findings(), done.set()))
        t.start()
        assert not done.wait(0.3)
    assert done.wait(2)
    t.join()
