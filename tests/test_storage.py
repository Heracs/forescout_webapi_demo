"""仅在临时目录中验证 SQLite 与单实例行为。"""
import os
import sqlite3
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
from pathlib import Path
from threading import Barrier
from unittest import TestCase
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from fsc_web_demo import actions, config, security, server, storage

raises = TestCase().assertRaises


@contextmanager
def temporary_database(initialize=True):
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "demo.sqlite3"
        with patch.multiple(config, DB_DIR=directory, DB_PATH=str(path)):
            if initialize:
                storage.init_db()
            yield path


def test_legacy_database_is_not_changed():
    with temporary_database(False) as path:
        with closing(sqlite3.connect(path)) as db:
            for name in ("settings", "requests", "api_logs"):
                db.execute(f"CREATE TABLE {name} (id INTEGER)")
        original = path.read_bytes()
        with raises(RuntimeError) as raised:
            storage.init_db()
        assert "新目录" in str(raised.exception)
        assert original == path.read_bytes()
        assert list(path.parent.iterdir()) == [path]


def create_v1(path, dex_user="user@example@account"):
    with closing(sqlite3.connect(path)) as db, db:
        for statement in storage._V1_SCHEMA:
            db.execute(statement)
        db.executemany("INSERT INTO settings VALUES (?,?)", [
            ("forescout_server", "https://lab.invalid:443/"),
            ("webapi_username", "reader"), ("webapi_password", security.obfuscate("test web")),
            ("dexapi_username", dex_user), ("dexapi_password", security.obfuscate("test dex")),
            ("demo_list_names", "demo")])
        db.execute("""INSERT INTO requests (applicant, department, mac_raw, mac_normalized, list_name)
                      VALUES ('test', 'IT', '020000000001', '020000000001', 'demo')""")
        db.execute("INSERT INTO api_logs (request_id, action, details) VALUES (1, 'test', 'old')")
        return [db.execute(f"SELECT * FROM {table}").fetchall() for table in ("requests", "api_logs")]


def test_v1_credentials_reused_in_place():
    with temporary_database(False) as path:
        history = create_v1(path)
        for _ in range(2):
            storage.init_db()
            with storage.connection() as db:
                assert len(storage.list_environments(db)) == 1
                env = storage.get_environment(db, storage.active_id(db))
                assert env["server"] == "lab.invalid" and env["webapi_username"] == "reader"
                assert env["dexapi_username"] == "user@example" and env["dexapi_account"] == "account"
                assert actions.saved_password(env, "webapi") == "test web"
                assert actions.saved_password(env, "dexapi") == "test dex"
                assert not env["adminapi_password"]
                assert set(dict(db.execute("SELECT * FROM settings"))) == {"demo_list_names", "active_environment_id"}
                for table, rows in zip(("requests", "api_logs"), history):
                    assert [tuple(r) for r in db.execute(f"SELECT * FROM legacy_{table}")] == rows
                    assert not db.execute(f"SELECT * FROM {table}").fetchall()
                assert not db.execute("PRAGMA foreign_key_check").fetchall()
            page = actions.page_data()
            assert "test web" not in str(page) and "test dex" not in str(page)
            assert page["active"]["webapi_password_set"] and page["active"]["dexapi_password_set"]


def test_v1_incomplete_account_and_interrupted_upgrade_keep_original():
    with temporary_database(False) as path:
        create_v1(path, dex_user="unknown")
        original = path.read_bytes()
        with raises(RuntimeError):
            storage.init_db()
        assert original == path.read_bytes()
    with temporary_database(False) as path:
        create_v1(path)
        original = path.read_bytes()
        with patch.object(storage, "set_active", side_effect=RuntimeError("interrupted")), raises(RuntimeError):
            storage.init_db()
        assert original == path.read_bytes()
        storage.init_db()
        assert actions.page_data()["active"]["webapi_password_set"]


def test_startup_errors_do_not_convert_old_database():
    with temporary_database(False) as path:
        create_v1(path)
        before = path.read_bytes()
        with patch.object(server, "ThreadingHTTPServer", side_effect=OSError("port in use")), raises(SystemExit):
            server.start_server("127.0.0.1", 0)
        assert path.read_bytes() == before
        with patch.object(server, "ThreadingHTTPServer"), patch.multiple(
                config, SSL_CERT_FILE=str(path.parent / "cert.pem"), SSL_KEY_FILE=str(path.parent / "key.pem")):
            with raises(SystemExit):
                server.start_server("127.0.0.1", 0, ssl_enabled=True)
            assert path.read_bytes() == before
            Path(config.SSL_CERT_FILE).write_text("invalid")
            Path(config.SSL_KEY_FILE).write_text("invalid")
            with raises(SystemExit):
                server.start_server("127.0.0.1", 0, ssl_enabled=True)
            assert path.read_bytes() == before
        with storage.instance_lock():
            storage.init_db()
            assert actions.page_data()["active"]["webapi_password_set"]


def test_v1_schema_and_settings_committed_only_in_wal():
    with temporary_database(False) as path, closing(sqlite3.connect(path)) as keeper:
        keeper.execute("PRAGMA journal_mode=WAL")
        for statement in storage._V1_SCHEMA:
            keeper.execute(statement)
        with keeper:
            keeper.executemany("INSERT INTO settings VALUES (?,?)", [
                ("forescout_server", "lab.invalid"), ("webapi_username", "reader"),
                ("webapi_password", security.obfuscate("test web"))])
        assert Path(str(path) + "-wal").stat().st_size > 0
        storage.init_db()
        storage.init_db()
        with storage.connection() as db:
            assert storage.active_id(db) == 1
            assert actions.saved_password(storage.get_environment(db, 1), "webapi") == "test web"
            assert db.execute("PRAGMA integrity_check").fetchone()[0] == "ok"


def test_unknown_schema_in_wal_leaves_existing_database_intact():
    with temporary_database() as path, closing(sqlite3.connect(path)) as db:
        db.execute("CREATE TABLE unknown (extra TEXT)")
        db.commit()
        assert Path(str(path) + "-wal").stat().st_size > 0
        before = list(db.iterdump())
        with raises(RuntimeError):
            storage.init_db()
        assert list(db.iterdump()) == before


def test_reopen_only_recovers_missing_unambiguous_selection():
    for count, saved in ((1, None), (1, 0), (1, 999), (2, None), (0, None)):
        with temporary_database():
            with storage.connection(write=True) as db:
                storage.save_environment(db, {"name": "Disabled", "enabled": 0})
                for i in range(count):
                    storage.save_environment(db, {"name": str(i)})
                if saved is not None:
                    storage.set_active(db, saved)
            storage.init_db()
            with storage.connection() as db:
                expected = 2 if count == 1 and saved is None else 0
                assert storage.active_id(db) == expected
                if saved is not None:
                    assert db.execute("SELECT value FROM settings WHERE key='active_environment_id'").fetchone()[0] == str(saved)


def test_orphaned_wal_is_not_reused():
    with temporary_database(False) as path:
        wal = Path(str(path) + "-wal")
        wal.write_bytes(b"test")
        with raises(RuntimeError):
            storage.init_db()
        assert not path.exists() and wal.read_bytes() == b"test"


def test_instance_lock_is_per_directory_and_released_on_error():
    with temporary_database(False) as path:
        with raises(ValueError):
            with storage.instance_lock():
                with raises(RuntimeError), storage.instance_lock():
                    pass
                with temporary_database(False), storage.instance_lock():
                    pass
                raise ValueError("模拟启动中断")
        with storage.instance_lock():
            assert not path.exists()


def test_schema_and_connection():
    with temporary_database() as path:
        storage.init_db()  # 再次启动时支持自身生成的结构
        with storage.connection() as db:
            assert db.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
            assert db.execute("PRAGMA foreign_keys").fetchone()[0] == 1
            tables = db.execute("SELECT name FROM sqlite_master WHERE type='table'")
            assert {row[0] for row in tables} - {"sqlite_sequence"} == {
                "settings", "environments", "requests", "api_logs"}
        with raises(sqlite3.ProgrammingError):
            db.execute("SELECT 1")
        if os.name == "posix":
            assert path.stat().st_mode & 0o777 == 0o600
            assert path.parent.stat().st_mode & 0o777 == 0o700


def test_environment_transaction():
    with temporary_database():
        with storage.connection(write=True) as db:
            assert storage.active_id(db) == 0
            a = storage.save_environment(db, {"name": "A", "server": "a.invalid"})
            storage.set_active(db, a)
        with raises(ValueError), storage.connection(write=True) as db:
            storage.save_environment(db, {"id": a, "name": "覆盖"})
            storage.set_active(db, 0)
            raise ValueError("模拟配置保存中断")
        with storage.connection(write=True) as db:
            assert storage.active_id(db) == a
            assert storage.get_environment(db, a)["name"] == "A"
            storage.save_environment(db, {"id": a, "enabled": 0, "version": 2})
            assert storage.active_id(db) == 0
            assert storage.get_environment(db, a)["server"] == "a.invalid"
            storage.delete_environment(db, a)
            b = storage.save_environment(db, {"name": "B"})
            assert b > a


def insert_request(db, env_id, status="pending", list_name="Demo-Employee"):
    return db.execute("""
        INSERT INTO requests (environment_id, applicant, department, mac_raw,
                              mac_normalized, list_name, status, created_at)
        VALUES (?, '申请人', '部门', '02:00:00:00:00:01', '020000000001', ?, ?, '2020-01-01')
    """, (env_id, list_name, status)).lastrowid


def test_unique_active_mac_list_per_environment():
    with temporary_database(), storage.connection(write=True) as db:
        a = storage.save_environment(db, {"name": "A"})
        b = storage.save_environment(db, {"name": "B"})
        first = insert_request(db, a)
        for status in ("pending", "approved", "processing", "unknown"):
            db.execute("UPDATE requests SET status=? WHERE id=?", (status, first))
            with raises(sqlite3.IntegrityError):
                insert_request(db, a)
        other_list = insert_request(db, a, "approved", list_name="Demo-Supplier")
        insert_request(db, b, "approved")
        assert storage.get_request(db, b, first) is None
        assert [r["id"] for r in storage.get_requests(db, a)] == [other_list, first]
        for status in ("revoked", "rejected", "api_failed"):
            db.execute("UPDATE requests SET status=? WHERE id=?", (status, first))
            first = insert_request(db, a)
            visible, = storage.get_requests(db, a)
            assert visible["id"] == other_list
            assert "mac_raw" not in visible and "updated_at" not in visible
        with raises(sqlite3.IntegrityError):
            storage.delete_environment(db, a)


def get_logs(db, env_id, rid):
    return db.execute("SELECT * FROM api_logs WHERE environment_id=? AND request_id IS ?",
                      (env_id, rid)).fetchall()


def test_log_ownership_and_cleanup():
    with temporary_database(), storage.connection(write=True) as db:
        a = storage.save_environment(db, {"name": "A"})
        b = storage.save_environment(db, {"name": "B"})
        rid = insert_request(db, a, "approved")
        sql = "INSERT INTO api_logs (environment_id, request_id, action) VALUES (?, ?, 'approve')"
        for params in ((b, rid), (a, 99999), (99999, None)):
            with raises(sqlite3.IntegrityError):
                db.execute(sql, params)
        db.execute(sql, (a, rid))
        assert get_logs(db, b, rid) == []
        log, = get_logs(db, a, rid)
        assert log["action"] == "approve" and log["details"] is None
        db.execute("INSERT INTO api_logs (environment_id, action, cleanup_pending) VALUES (?, 'test', 1)", (b,))
        info_a, info_b = storage.list_environments(db)
        assert info_a["has_open"] and info_a["has_records"] and not info_a["has_cleanup"]
        assert info_b["has_cleanup"] and not info_b["has_records"]
        storage.delete_environment(db, b)
        assert storage.get_environment(db, b) is not None
        db.execute("UPDATE api_logs SET cleanup_pending=0 WHERE environment_id=?", (b,))
        storage.delete_environment(db, b)
        assert get_logs(db, b, None) == []


def test_finished_checks_leave_no_history():
    with temporary_database(), storage.connection(write=True) as db:
        env = storage.save_environment(db, {"name": "A"})
        for target in config.DEMO_LISTS:
            log_id = storage.begin_list_check(db, env, target, "020000000001")
            storage.end_list_check(db, env, log_id)
        assert not storage.pending_cleanups(db, env)
        assert not db.execute("SELECT 1 FROM api_logs").fetchone()


def test_pending_cleanup_survives_interruption():
    with temporary_database():
        name = config.DEMO_LISTS[0]
        with storage.connection(write=True) as db:
            a = storage.save_environment(db, {"name": "A"})
            b = storage.save_environment(db, {"name": "B"})
            first = storage.begin_list_check(db, a, name, "020000000001")
            second = storage.begin_list_check(db, a, name, "020000000002")
        storage.init_db()
        with storage.connection(write=True) as db:
            assert storage.pending_cleanups(db, b) == []
            targets = [dict(id=first, list_name=name, mac="020000000001"),
                       dict(id=second, list_name=name, mac="020000000002")]
            assert storage.pending_cleanups(db, a) == targets
            assert not storage.confirm_cleanup(db, b, first)
            assert storage.confirm_cleanup(db, a, first)
            assert not storage.confirm_cleanup(db, a, first)
            assert storage.pending_cleanups(db, a) == targets[1:]
            storage.delete_environment(db, a)
            assert storage.get_environment(db, a) and storage.list_environments(db)[0]["has_cleanup"]
            assert storage.confirm_cleanup(db, a, second)
            assert not storage.pending_cleanups(db, a)
            assert not db.execute("SELECT 1 FROM api_logs WHERE summary LIKE '%0200000000%'").fetchone()
            assert not storage.list_environments(db)[0]["has_cleanup"]


def test_check_cleanup_updates_are_transactional():
    with temporary_database():
        with storage.connection(write=True) as db:
            a = storage.save_environment(db, {"name": "A"})
            b = storage.save_environment(db, {"name": "B"})
            log_id = storage.begin_list_check(db, a, config.DEMO_LISTS[2], "020000000003")
        with raises(sqlite3.Error), storage.connection(write=True) as db:
            storage.end_list_check(db, b, log_id)
        with raises(sqlite3.Error), storage.connection(write=True) as db:
            storage.end_list_check(db, a, log_id)
            storage.end_list_check(db, a, log_id)
        with storage.connection() as db:
            assert storage.pending_cleanups(db, a)[0]["id"] == log_id


def test_concurrent_submit_and_conditional_updates():
    with temporary_database():
        with storage.connection(write=True) as db:
            a = storage.save_environment(db, {"name": "A"})
            b = storage.save_environment(db, {"name": "B"})
        start = Barrier(2)

        def submit(raw):
            start.wait(timeout=5)
            with storage.connection(write=True) as db:
                return storage.add_request(db, a, "申请人", "部门", raw, "020000000001",
                                           "Demo-Employee", "用途")

        with ThreadPoolExecutor(max_workers=2) as workers:
            ids = list(workers.map(submit, ("02:00:00:00:00:01", "0200.0000.0001")))
        assert ids.count(None) == 1
        with storage.connection(write=True) as db:
            row, = storage.get_requests(db, a)
            rid = row["id"]
            assert rid in ids and row["purpose"] == "用途"
            with raises(sqlite3.IntegrityError):
                storage.add_request(db, 999, "申请人", "部门", "020000000001", "020000000001",
                                    "Demo-Employee", "用途")
            assert row["status"] == "processing" and row["current_action"] == "approve"
            assert not storage.transition(db, b, rid, "processing", "approved")
            assert not storage.transition(db, a, rid, "approved", "processing", "revoke")
            assert not storage.transition(db, a, rid, "processing", "revoked", expected_action="revoke")
            assert storage.get_request(db, a, rid)["current_action"] == "approve"


def test_direct_registration_archives_only_same_target_legacy_pending():
    with temporary_database(), storage.connection(write=True) as db:
        env = storage.save_environment(db, {"name": "A"})
        other = storage.save_environment(db, {"name": "B"})
        old = insert_request(db, env)
        other_env = insert_request(db, other)
        other_list = insert_request(db, env, list_name="Demo-IoT")
        assert not any(item["has_open"] for item in storage.list_environments(db))
        rid = storage.add_request(db, env, "演示用户", "IT", "020000000001", "020000000001",
                                  "Demo-Employee", "Demo测试")
        assert rid != old and storage.get_request(db, env, rid)["status"] == "processing"
        assert storage.get_request(db, env, old)["status"] == "rejected"
        assert storage.get_request(db, other, other_env)["status"] == "pending"
        assert storage.get_request(db, env, other_list)["status"] == "pending"


def test_failed_log_rolls_back_status():
    with temporary_database():
        with storage.connection(write=True) as db:
            a = storage.save_environment(db, {"name": "A"})
            rid = storage.add_request(db, a, "演示用户", "IT", "020000000001", "020000000001",
                                      "Demo-Employee", "Demo测试")
        with raises(sqlite3.IntegrityError), storage.connection(write=True) as db:
            assert storage.transition(db, a, rid, "processing", "approved", expected_action="approve")
            storage.log_request(db, a, rid, "approve", "success", None)
        with storage.connection(write=True) as db:
            row = storage.get_request(db, a, rid)
            assert row["status"] == "processing" and row["current_action"] == "approve"
            assert not get_logs(db, a, rid)
            assert storage.transition(db, a, rid, "processing", "approved", expected_action="approve")
            storage.log_request(db, a, rid, "approve", "success", "登记成功")
        with storage.connection() as db:
            row = storage.get_request(db, a, rid)
            assert row["status"] == "approved" and row["current_action"] is None
            log, = get_logs(db, a, rid)
            assert log["result"] == "success" and log["details"] is None


def test_recover_interrupted_operations_once():
    with temporary_database(), storage.instance_lock():
        interrupted = []
        with storage.connection(write=True) as db:
            for initial, action in (("pending", "approve"), ("approved", "revoke")):
                env_id = storage.save_environment(db, {"name": action})
                rid = insert_request(db, env_id, initial)
                assert storage.transition(db, env_id, rid, initial, "processing", action)
                interrupted.append((env_id, rid, action))
            other_env = interrupted[0][0]
            untouched = insert_request(db, other_env, list_name="Demo-IoT")
        with storage.connection(write=True) as db:
            assert storage.recover_processing(db) == 2
        with storage.connection(write=True) as db:
            assert storage.recover_processing(db) == 0
            pending = storage.get_request(db, other_env, untouched)
            assert pending["status"] == "pending" and pending["confirmation_id"] == ""
            assert get_logs(db, other_env, untouched) == []
            for env_id, rid, action in interrupted:
                row = storage.get_request(db, env_id, rid)
                assert row["status"] == "unknown" and row["current_action"] == action
                log, = get_logs(db, env_id, rid)
                assert log["result"] == "unknown" and log["summary"]
                assert row["confirmation_id"] == str(log["id"])
                assert row in storage.get_requests(db, env_id)


def test_confirmation_id_changes_on_another_unknown_revoke():
    with temporary_database(), storage.connection(write=True) as db:
        env_id = storage.save_environment(db, {"name": "A"})
        rid = insert_request(db, env_id, "approved")
        confirmations = set()
        for _ in range(2):
            assert not storage.get_request(db, env_id, rid)["confirmation_id"]
            assert storage.transition(db, env_id, rid, "approved", "processing", "revoke")
            assert storage.transition(db, env_id, rid, "processing", "unknown", "revoke", "revoke")
            storage.log_request(db, env_id, rid, "revoke", "unknown", "等待核对")
            confirmations.add(storage.get_request(db, env_id, rid)["confirmation_id"])
            assert storage.transition(db, env_id, rid, "unknown", "approved", expected_action="revoke")
            storage.log_request(db, env_id, rid, "confirm", "success", "列表中存在")
        assert len(confirmations) == 2 and "" not in confirmations


def dex_form(**changes):
    form = dict(active_id="0", active_version="0", environment_id="0", version="0",
                name="示例", server="example.invalid", dexapi_account="sample-account",
                dexapi_username="sample-user", dexapi_password=" + & = % ")
    form.update(changes)
    return form


def save_dex(**changes):
    actions.change_environment("save", dex_form(**changes))
    return dex_form(active_id="1", active_version="1", environment_id="1", version="1",
                    dexapi_password="")


def test_legacy_details_not_returned_and_past_retention_cleared():
    with temporary_database():
        save_dex()
        with storage.connection(write=True) as db:
            db.execute("INSERT INTO settings VALUES ('save_details','yes')")
            rid = insert_request(db, 1)
            storage.log_request(db, 1, rid, "approve", "success", "旧摘要")
            log = storage.begin_list_check(db, 1, config.DEMO_LISTS[0], "020000000001")
            db.execute("UPDATE api_logs SET details='legacy content'")
            db.execute("UPDATE api_logs SET created_at=datetime('now','localtime','-8 days') WHERE id=?", (log,))
        storage.init_db()
        page = actions.page_data(include_requests=True)
        assert "save_details" not in page and "legacy content" not in str(page)
        with storage.connection() as db:
            entry, = get_logs(db, 1, rid)
            assert entry["summary"] == "旧摘要" and entry["details"] == "legacy content"
            assert db.execute("SELECT details FROM api_logs WHERE id=?", (log,)).fetchone()[0] is None
            assert storage.pending_cleanups(db, 1)[0]["mac"] == "020000000001"


def test_connection_summary_and_time():
    with temporary_database():
        form = save_dex()
        result = dict(success=True, message="认证成功", data={}, api_calls=[])
        missing = dict(success=False, message="列表不存在", data={"list_status": "missing"}, api_calls=[])
        with patch("fsc_web_demo.forescout.test_fsapi_auth", return_value=result) as send, \
                patch("fsc_web_demo.forescout.fsapi_add_list_value", return_value=missing) as add:
            answer = actions.test_connection("dexapi", form)
            assert answer["data"]["persisted"] is True
            send.assert_called_once_with("example.invalid", "sample-account", "sample-user",
                                         " + & = % ", fingerprint="")
            assert add.call_count == 4
        active = actions.page_data()["active"]
        assert active["dexapi_tested_at"] and active["dexapi_summary"]
        assert active["dexapi_tested_at"] == answer["data"]["tested_at"]
        assert active["dexapi_summary"] == answer["data"]["summary"]
        assert not active["webapi_tested_at"] and not active["webapi_summary"]
        with storage.connection() as db:
            assert not db.execute("SELECT 1 FROM api_logs").fetchone()


PIN = "a1" * 32


def test_unsaved_target_or_credentials_cannot_overwrite_summary():
    with temporary_database():
        form = save_dex()
        with storage.connection(write=True) as db:
            storage.save_environment(db, dict(id=1, cert_fingerprint=PIN, dexapi_summary="old"))
        result = dict(success=True, message="认证成功", data={}, api_calls=[])
        missing = dict(success=False, message="列表不存在", data={"list_status": "missing"}, api_calls=[])
        with patch("fsc_web_demo.forescout.test_fsapi_auth", return_value=result) as send, \
                patch("fsc_web_demo.forescout.fsapi_add_list_value", return_value=missing) as add:
            for changed, pin in (
                (dict(form, server="other.invalid", dexapi_password="new"), ""),
                (dict(form, version="0", environment_id="0", dexapi_password="new"), ""),
                (dict(form, dexapi_username="other", dexapi_password="new"), PIN)
            ):
                assert actions.test_connection("dexapi", changed)["data"]["persisted"] is False
                assert send.call_args.kwargs["fingerprint"] == pin
            for changed in (dict(form, server="other.invalid"), dict(form, dexapi_account="other"),
                            dict(form, version="9", dexapi_password="entered")):
                with raises(actions.ActionError):
                    actions.test_connection("dexapi", changed)
            assert send.call_count == 3 and add.call_count == 12
        assert actions.page_data()["active"]["dexapi_summary"] == "old"
        with storage.connection() as db:
            assert not db.execute("SELECT 1 FROM api_logs").fetchone()


def test_changes_during_webapi_connection_discard_results():
    with temporary_database():
        form = save_dex(webapi_username="reader", webapi_password="sample-password")
        form.update(webapi_username="reader", webapi_password="")

        def switch(*args, **kwargs):
            # 只读的 Web API 测试不阻塞环境切换，旧结果不可覆盖新配置。
            actions.change_environment("save", dex_form(name="乙", active_id="1", active_version="1"))
            return dict(success=True, message="认证成功", data={}, api_calls=[])

        with patch("fsc_web_demo.forescout.test_webapi", side_effect=switch), \
                raises(actions.ActionError) as conflict:
            actions.test_connection("webapi", form)
        assert conflict.exception.status == 409
        with storage.connection() as db:
            assert storage.active_id(db) == 2
            for env_id in (1, 2):
                assert not storage.get_environment(db, env_id)["webapi_summary"]
            assert not db.execute("SELECT 1 FROM api_logs").fetchone()


def test_saved_failure_only_updates_connection_summary():
    with temporary_database():
        form = save_dex(save_details="yes")
        assert "save_details" not in actions.page_data()
        message = "example.invalid sample-user 192.0.2.7 020000000123"
        call = dict(outcome="failed", path="/fsapi/niCore/Lists", fsapi_code="FSAPI_ERROR",
                    fsapi_message=message, response=message, http_status=200)
        result = dict(success=False, message="认证未通过", api_calls=[call], data={})
        with patch("fsc_web_demo.forescout.test_fsapi_auth", return_value=result):
            answer = actions.test_connection("dexapi", form)
        assert answer["data"]["persisted"] and answer["api_calls"][0]["fsapi_message"] == message
        with storage.connection() as db:
            assert not db.execute("SELECT 1 FROM api_logs").fetchone()
            assert storage.get_environment(db, 1)["dexapi_summary"] == "认证未通过"


def test_webapi_response_hides_token_and_preserves_partial_failure():
    with temporary_database():
        form = save_dex(save_details="yes", webapi_username="sample-reader", webapi_password="private-web")
        form.update(webapi_username="sample-reader", webapi_password="")
        response = dict(elapsed_ms=1, sent=True, error="", too_large=False)
        replies = [dict(response, status=200, body=b"synthetic.example.token"),
                   dict(response, status=403, body=b"private-error")]
        with patch("fsc_web_demo.security.https_request", side_effect=replies) as send:
            result = actions.test_connection("webapi", form)
        assert not result["success"] and result["data"]["persisted"]
        assert send.call_count == 2
        assert [call["outcome"] for call in result["api_calls"]] == ["success", "failed"]
        with storage.connection() as db:
            assert not db.execute("SELECT 1 FROM api_logs").fetchone()
            summary = storage.get_environment(db, 1)["webapi_summary"]
            assert summary == result["message"]
            for item in ("synthetic.example", "private-web", "private-error", "sample-reader", "example.invalid"):
                assert item not in str(result) and item not in summary


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
            print(name, "PASSED")
