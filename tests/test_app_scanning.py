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
