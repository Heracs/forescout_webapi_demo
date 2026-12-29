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
from fsc_web_demo import actions, config, storage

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
        other_list = insert_request(db, a, list_name="Demo-Supplier")
        insert_request(db, b)
        assert storage.get_request(db, b, first) is None
        assert [r["id"] for r in storage.get_requests(db, a)] == [other_list, first]
        for status in ("revoked", "rejected", "api_failed"):
            db.execute("UPDATE requests SET status=? WHERE id=?", (status, first))
            first = insert_request(db, a)
        with raises(sqlite3.IntegrityError):
            storage.delete_environment(db, a)


def test_log_ownership_and_cleanup():
    with temporary_database(), storage.connection(write=True) as db:
        a = storage.save_environment(db, {"name": "A"})
        b = storage.save_environment(db, {"name": "B"})
        rid = insert_request(db, a)
        sql = "INSERT INTO api_logs (environment_id, request_id, action) VALUES (?, ?, 'approve')"
        for params in ((b, rid), (a, 99999), (99999, None)):
            with raises(sqlite3.IntegrityError):
                db.execute(sql, params)
        db.execute(sql, (a, rid))
        assert storage.get_logs(db, b, rid) == []
        log, = storage.get_logs(db, a, rid)
        assert log["action"] == "approve" and "details" not in log
        db.execute("INSERT INTO api_logs (environment_id, action, cleanup_pending) VALUES (?, 'test', 1)", (b,))
        info_a, info_b = storage.list_environments(db)
        assert info_a["has_open"] and info_a["has_records"] and not info_a["has_cleanup"]
        assert info_b["has_cleanup"] and not info_b["has_records"]
        storage.delete_environment(db, b)
        assert storage.get_environment(db, b) is not None
        db.execute("UPDATE api_logs SET cleanup_pending=0 WHERE environment_id=?", (b,))
        storage.delete_environment(db, b)
        assert storage.get_logs(db, b, None) == []


def test_check_results_scoped_to_list_environment_and_configuration():
    with temporary_database(), storage.connection(write=True) as db:
        a = storage.save_environment(db, {"name": "A"})
        b = storage.save_environment(db, {"name": "B"})
        name, other = config.DEMO_LISTS[:2]
        mac = "020000000001"
        for env, target, result in ((a, name, "available"), (a, other, "denied"),
                                    (b, name, "exists"), (a, name, "missing")):
            log_id = storage.begin_list_check(db, env, target, mac)
            storage.finish_list_check(db, env, log_id, result, "测试结果", False)
        assert storage.list_checks(db, a) == {name: "missing", other: "denied"}
        assert not storage.pending_cleanups(db, a)
        assert mac not in str(storage.get_logs(db, a, None))
        storage.invalidate_list_checks(db, a)
        assert storage.list_checks(db, a) == {}
        assert storage.list_checks(db, b) == {name: "exists"}
        assert sum(row["summary"] == "测试结果" for row in storage.get_logs(db, a, None)) == 3
        log_id = storage.begin_list_check(db, a, name, mac)
        storage.finish_list_check(db, a, log_id, "available", "可用", False)
        assert storage.list_checks(db, a) == {name: "available"}


def test_pending_cleanup_survives_interruption_and_detail_expiry():
    with temporary_database():
        name = config.DEMO_LISTS[0]
        with storage.connection(write=True) as db:
            a = storage.save_environment(db, {"name": "A"})
            b = storage.save_environment(db, {"name": "B"})
            first = storage.begin_list_check(db, a, name, "020000000001")
            storage.finish_list_check(db, a, first, "review", "需核对", True, "[]")
            db.execute("UPDATE api_logs SET details=NULL")
            storage.invalidate_list_checks(db, a)
            second = storage.begin_list_check(db, a, name, "020000000002")
        storage.init_db()
        with storage.connection(write=True) as db:
            assert storage.list_checks(db, a) == {name: "review"}
            assert storage.pending_cleanups(db, b) == []
            targets = [dict(id=first, list_name=name, mac="020000000001"),
                       dict(id=second, list_name=name, mac="020000000002")]
            assert storage.pending_cleanups(db, a) == targets
            assert not storage.confirm_cleanup(db, b, first)
            assert storage.confirm_cleanup(db, a, first)
            assert not storage.confirm_cleanup(db, a, first)
            assert storage.pending_cleanups(db, a) == targets[1:]
            assert storage.list_checks(db, a) == {name: "review"}
            storage.delete_environment(db, a)
            assert storage.get_environment(db, a) and storage.list_environments(db)[0]["has_cleanup"]
            assert storage.confirm_cleanup(db, a, second)
            assert not storage.pending_cleanups(db, a)
            assert storage.list_checks(db, a) == {name: "unchecked"}
            assert "0200000000" not in str(storage.get_logs(db, a, None))
            assert not storage.list_environments(db)[0]["has_cleanup"]


def test_check_cleanup_updates_are_transactional():
    with temporary_database():
        with storage.connection(write=True) as db:
            a = storage.save_environment(db, {"name": "A"})
            b = storage.save_environment(db, {"name": "B"})
            log_id = storage.begin_list_check(db, a, config.DEMO_LISTS[2], "020000000003")
        with raises(sqlite3.Error), storage.connection(write=True) as db:
            storage.finish_list_check(db, b, log_id, "available", "清理完成", False)
        with raises(sqlite3.Error), storage.connection(write=True) as db:
            storage.finish_list_check(db, a, log_id, "available", "清理完成", False)
            storage.finish_list_check(db, a, log_id, "missing", "错误覆盖", False)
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
            assert not storage.transition(db, b, rid, "pending", "rejected")
            assert storage.transition(db, a, rid, "pending", "processing", "approve")
            assert not storage.transition(db, a, rid, "pending", "rejected")
            assert not storage.transition(db, a, rid, "processing", "revoked", expected_action="revoke")
            assert storage.get_request(db, a, rid)["current_action"] == "approve"


def test_failed_log_rolls_back_status():
    with temporary_database():
        with storage.connection(write=True) as db:
            a = storage.save_environment(db, {"name": "A"})
            rid = insert_request(db, a)
            assert storage.transition(db, a, rid, "pending", "processing", "approve")
        with raises(sqlite3.IntegrityError), storage.connection(write=True) as db:
            assert storage.transition(db, a, rid, "processing", "approved", expected_action="approve")
            storage.log_request(db, a, rid, "approve", "success", None)
        with storage.connection(write=True) as db:
            row = storage.get_request(db, a, rid)
            assert row["status"] == "processing" and row["current_action"] == "approve"
            assert not storage.get_logs(db, a, rid)
            assert storage.transition(db, a, rid, "processing", "approved", expected_action="approve")
            storage.log_request(db, a, rid, "approve", "success", "批准成功", "[]")
        with storage.connection() as db:
            row = storage.get_request(db, a, rid)
            assert row["status"] == "approved" and row["current_action"] is None
            log, = storage.get_logs(db, a, rid)
            assert log["result"] == "success" and "details" not in log
            assert db.execute("SELECT details FROM api_logs").fetchone()[0] == "[]"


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
            assert storage.get_logs(db, other_env, untouched) == []
            for env_id, rid, action in interrupted:
                row = storage.get_request(db, env_id, rid)
                assert row["status"] == "unknown" and row["current_action"] == action
                log, = storage.get_logs(db, env_id, rid)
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


def test_history_retains_summaries_and_cleanup_only_after_seven_days():
    with temporary_database():
        form = save_dex(save_details="yes")
        with storage.connection(write=True) as db:
            a = 1
            b = storage.save_environment(db, {"name": "另一环境"})
            rid = insert_request(db, a)
            storage.log_request(db, a, rid, "reject", "success", "本地拒绝")
            storage.log_request(db, a, rid, "approve", "success", "只有摘要")
            log = storage.begin_list_check(db, a, config.DEMO_LISTS[0], "020000000001")
            storage.finish_list_check(db, a, log, "review", "核对原列表", True, '[{"step":"添加"}]')
            db.execute("UPDATE api_logs SET created_at=datetime('now','localtime','-7 days') WHERE id=?", (log,))
            other = storage.begin_list_check(db, b, config.DEMO_LISTS[0], "020000000002")
        with raises(actions.ActionError):
            actions.history_detail(dict(form, active_version="2"), log)
        with raises(actions.ActionError):
            actions.history_detail(form, other)
        detail = actions.history_detail(form, log)
        assert detail["data"]["detail_state"] == "expired" and not detail["api_calls"]
        entry, = actions.history(form)["data"]["logs"]
        assert entry["detail_state"] == "expired" and "核对原列表" in entry["summary"]
        assert "020000000001" not in str(entry) and "details" not in entry
        logs = actions.history(form, rid)["data"]["logs"]
        assert [r["detail_state"] for r in logs] == ["unsaved", "local"]
        with storage.connection() as db:
            assert not db.execute("SELECT details FROM api_logs WHERE id=?", (log,)).fetchone()[0]
            assert storage.pending_cleanups(db, a)[0]["mac"] == "020000000001"


def test_unreadable_history_returns_no_body():
    with temporary_database():
        form = save_dex(save_details="yes")
        for bad in ('[{"response":"PRIVATE"}]', 'PRIVATE', '{"safe_calls":[]}',
                    '{"safe_calls":[{"path":null,"request_headers":{},"response":"PRIVATE"}]}',
                    '{"safe_calls":[{"request":"PRIVATE","response":"PRIVATE"}]}'):
            with storage.connection(write=True) as db:
                storage.record_test(db, 1, 1, "dexapi", "仅保留摘要", "success", bad)
            log = actions.history(form)["data"]["logs"][0]
            result = actions.history_detail(form, log["id"])
            assert not result["api_calls"] and result["data"]["detail_state"] == "unsaved"
            assert "PRIVATE" not in str(log) + str(result)


def test_connection_summary_and_time():
    with temporary_database():
        form = save_dex()
        assert actions.page_data()["save_details"] is False
        result = dict(success=True, message="认证成功", data={}, api_calls=[
            dict(path="/fsapi/niCore/Lists", outcome="success", http_status=200)])
        with patch("fsc_web_demo.forescout.test_fsapi_auth", return_value=result) as send:
            answer = actions.test_connection("dexapi", form)
            assert answer["data"]["persisted"] is True
            send.assert_called_once_with("example.invalid", "sample-account", "sample-user",
                                         " + & = % ", fingerprint="")
        active = actions.page_data()["active"]
        assert active["dexapi_tested_at"] and active["dexapi_summary"]
        assert active["dexapi_tested_at"] == answer["data"]["tested_at"]
        assert active["dexapi_summary"] == answer["data"]["summary"]
        assert not active["webapi_tested_at"] and not active["webapi_summary"]
        with storage.connection() as db:
            log, = db.execute("SELECT * FROM api_logs")
            assert log["environment_id"] == 1 and log["details"] is None


PIN = "a1" * 32


def test_pin_requires_confirmation_and_fresh_verification():
    with temporary_database(), patch("fsc_web_demo.security.certificate_fingerprint",
                                     return_value=PIN) as inspect:
        new = dex_form()
        assert actions.certificate("inspect", new)["data"]["fingerprint"] == PIN
        with raises(actions.ActionError):
            actions.certificate("trust", dict(new, confirm="yes", fingerprint=PIN))
        form = save_dex()
        with storage.connection(write=True) as db:
            storage.save_environment(db, dict(id=1, webapi_summary="verified", dexapi_summary="ok"))
        with raises(actions.ActionError):
            actions.certificate("trust", dict(form, fingerprint=PIN))
        with raises(actions.ActionError):
            actions.certificate("trust", dict(form, confirm="yes", fingerprint="b2" * 32))
        assert actions.page_data()["active"]["cert_fingerprint"] == ""
        actions.certificate("trust", dict(form, confirm="yes", fingerprint=PIN))
        assert inspect.call_count == 3
        active = actions.page_data()["active"]
        assert active["version"] == 2 and active["cert_fingerprint"] == PIN
        assert not active["dexapi_summary"] and not active["webapi_summary"]
        with raises(actions.ActionError):
            actions.certificate("clear", dict(form, confirm="yes"))
        form.update(version="2", active_version="2")
        with actions.write_lock, raises(actions.ActionError):
            actions.certificate("clear", dict(form, confirm="yes"))
        actions.certificate("clear", dict(form, confirm="yes"))
        assert actions.page_data()["active"]["cert_fingerprint"] == ""
        assert inspect.call_count == 3


def test_unsaved_target_or_credentials_cannot_overwrite_summary():
    with temporary_database():
        form = save_dex()
        with storage.connection(write=True) as db:
            storage.save_environment(db, dict(id=1, cert_fingerprint=PIN, dexapi_summary="old"))
        result = dict(success=True, message="认证成功", data={}, api_calls=[])
        with patch("fsc_web_demo.forescout.test_fsapi_auth", return_value=result) as send:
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
            assert send.call_count == 3
        assert actions.page_data()["active"]["dexapi_summary"] == "old"
        with storage.connection() as db:
            assert not storage.get_logs(db, 1, None)


def test_changes_during_connection_discard_results():
    with temporary_database():
        form = save_dex()
        def switch(*args, **kwargs):
            # 测试期间可以写库、切换环境。迟到的结果不能覆盖新配置。
            actions.change_environment("save", dex_form(name="乙", active_id="1", active_version="1"))
            return dict(success=True, message="认证成功", data={}, api_calls=[])
        with patch("fsc_web_demo.forescout.test_fsapi_auth", side_effect=switch), \
                raises(actions.ActionError) as conflict:
            actions.test_connection("dexapi", form)
        assert conflict.exception.status == 409
        with storage.connection() as db:
            assert storage.active_id(db) == 2
            for env_id in (1, 2):
                assert not storage.get_environment(db, env_id)["dexapi_summary"]
                assert not storage.get_logs(db, env_id, None)


def test_saved_failure_and_optional_details():
    with temporary_database():
        form = save_dex(save_details="yes")
        assert actions.page_data()["save_details"] is True
        message = "example.invalid sample-user 192.0.2.7 020000000123"
        call = dict(outcome="failed", path="/fsapi/niCore/Lists", fsapi_code="FSAPI_ERROR",
                    fsapi_message=message, response=message, http_status=200)
        result = dict(success=False, message="认证未通过", api_calls=[call], data={})
        with patch("fsc_web_demo.forescout.test_fsapi_auth", return_value=result):
            answer = actions.test_connection("dexapi", form)
        assert answer["data"]["persisted"] and answer["api_calls"][0]["fsapi_message"] == message
        with storage.connection() as db:
            log, = db.execute("SELECT * FROM api_logs")
            assert log["result"] == "failed" and "FSAPI_ERROR" in log["details"]
            for item in message.split():
                assert item not in log["details"]
        actions.change_environment("save", form)
        assert actions.page_data()["save_details"] is False


def test_webapi_log_hides_token_and_preserves_partial_failure():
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
            row, = db.execute("SELECT * FROM api_logs")
            assert row["result"] == "failed" and "/api/hostfields" in row["details"]
            for item in ("synthetic.example", "private-web", "private-error", "sample-reader", "example.invalid"):
                assert item not in str(result) and item not in str(dict(row))


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
            print(name, "PASSED")
