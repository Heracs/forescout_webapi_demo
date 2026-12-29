# tests/test_storage.py
import sys, os, json, tempfile, time
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# Set temp dir BEFORE importing storage, so _get_conn() uses test path
from fsc_web_demo import config as cfg
tmpdir = tempfile.mkdtemp()
cfg.DB_DIR = tmpdir
cfg.DB_PATH = os.path.join(tmpdir, "test.sqlite3")

from fsc_web_demo.storage import (
    init_db, get_setting, set_setting, get_all_settings, is_configured,
    add_request, get_pending_requests, get_all_requests, get_request_by_id,
    update_request_status, add_api_log, get_api_logs_by_request
)

def setup():
    """Reset tables between test groups."""
    init_db()
    import sqlite3
    conn = sqlite3.connect(cfg.DB_PATH)
    conn.execute("DELETE FROM api_logs")
    conn.execute("DELETE FROM requests")
    conn.execute("DELETE FROM settings")
    conn.commit()
    conn.close()

def test_settings():
    setup()
    assert get_setting("nonexistent") is None
    set_setting("test_key", "test_value")
    assert get_setting("test_key") == "test_value"
    # overwrite
    set_setting("test_key", "new_value")
    assert get_setting("test_key") == "new_value"
    # check obfuscated keys are stored obfuscated
    set_setting("webapi_password", "secret123")
    raw_val = get_all_settings()["webapi_password"]
    assert raw_val != "secret123", "password should be obfuscated in storage"
    assert get_setting("webapi_password") == "secret123", "get_setting should deobfuscate"
    # dexapi_password also obfuscated
    set_setting("dexapi_password", "dexsecret")
    raw2 = get_all_settings()["dexapi_password"]
    assert raw2 != "dexsecret"
    assert get_setting("dexapi_password") == "dexsecret"
    # get_all_settings returns all keys
    all_s = get_all_settings()
    assert "test_key" in all_s
    print("test_settings PASSED")

def test_is_configured():
    setup()
    assert is_configured() == False
    for k in ["forescout_server", "webapi_username", "webapi_password",
              "dexapi_username", "dexapi_password", "demo_list_names"]:
        set_setting(k, "test")
    assert is_configured() == True
    set_setting("forescout_server", "   ")
    assert is_configured() == False, "blank required settings should not count as configured"
    print("test_is_configured PASSED")

def test_requests():
    setup()
    rid = add_request("张三", "IT", "02:00:00:ab:cd:ef", "020000abcdef", "Employee", "Demo测试")
    assert rid is not None and rid > 0
    pending = get_pending_requests()
    assert any(r["id"] == rid for r in pending)
    # duplicate pending detection
    dup = add_request("李四", "HR", "02:00:00:ab:cd:ef", "020000abcdef", "Employee")
    assert dup is None, "duplicate pending should return None"
    r = get_request_by_id(rid)
    assert r["status"] == "pending"
    assert r["mac_normalized"] == "020000abcdef"
    assert r["mac_raw"] == "02:00:00:ab:cd:ef"
    assert r["purpose"] == "Demo测试"
    # approve — ensure timestamp changes
    time.sleep(1.1)
    update_request_status(rid, "approved")
    r2 = get_request_by_id(rid)
    assert r2["status"] == "approved"
    assert r2["updated_at"] != r["updated_at"]
    # re-submission after approved should work
    rid2 = add_request("王五", "Finance", "02:00:00:ab:cd:ef", "020000abcdef", "Employee")
    assert rid2 is not None and rid2 > 0, "re-submission after approved should succeed"
    # get_all_requests
    all_reqs = get_all_requests()
    assert any(r["id"] == rid for r in all_reqs)
    print("test_requests PASSED")

def test_api_logs():
    setup()
    # create a request first for valid FK
    rid = add_request("test", "QA", "00:00:00:00:00:01", "000000000001", "Supplier")
    add_api_log(rid, "mac_lookup", json.dumps({"status": "ok", "mac": "000000000001"}))
    logs = get_api_logs_by_request(rid)
    assert len(logs) == 1
    assert logs[0]["action"] == "mac_lookup"
    # nullable request_id
    add_api_log(None, "test_webapi", json.dumps({"test": "ok"}))
    print("test_api_logs PASSED")

def test_corrupted_obfuscation():
    """Verify corrupted obfuscated data returns None instead of crashing."""
    setup()
    import sqlite3
    conn = sqlite3.connect(cfg.DB_PATH)
    conn.execute("INSERT INTO settings (key, value) VALUES (?, ?)",
                 ("webapi_password", "!!!not-valid-base64!!!"))
    conn.commit()
    conn.close()
    # get_setting should return None for corrupted data
    assert get_setting("webapi_password") is None, "corrupted obfuscation should return None"
    print("test_corrupted_obfuscation PASSED")

def test_fk_enforcement():
    """Verify FK enforcement rejects orphaned api_logs via storage API."""
    setup()
    import sqlite3
    try:
        add_api_log(99999, "test", "{}")
        assert False, "FK should reject orphaned request_id"
    except sqlite3.IntegrityError:
        pass
    print("test_fk_enforcement PASSED")

if __name__ == "__main__":
    test_settings()
    test_is_configured()
    test_requests()
    test_api_logs()
    test_corrupted_obfuscation()
    test_fk_enforcement()
    print("All storage tests PASSED")
