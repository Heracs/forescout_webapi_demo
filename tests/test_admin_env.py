"""Admin API 环境与配置测试，只使用临时库和模拟响应。"""
from concurrent.futures import ThreadPoolExecutor
from threading import Event
from unittest import TestCase
from unittest.mock import patch

import test_admin_api as api
from fsc_web_demo import actions, config, events, forescout, security, storage
from test_security import WEB, form_for, sandbox


ADMIN = dict(name="Admin", server="lab.invalid", adminapi_username="lab-reader",
             adminapi_password=" + sample & = % ")


def _saved():
    actions.change_environment("save", dict(form_for(), **ADMIN))
    return dict(ADMIN, **form_for(actions.page_data()["active"]), adminapi_password="")


def _tree(*args, **kwargs):
    return dict(success=True, message="2 nodes", data={"node": {"name": "Test network"}},
                api_calls=[{"response": "synthetic-token"}])


def test_admin_only_reopen_and_reuse_saved_password():
    with sandbox(), patch.object(forescout, "admin_segments", side_effect=_tree) as send:
        form = _saved()
        storage.init_db()
        active = actions.page_data()["active"]
        assert active["adminapi_password_set"] and "adminapi_password" not in active
        assert not active["webapi_password_set"] and not active["dexapi_password_set"]
        assert security.obfuscate(ADMIN["adminapi_password"]) not in str(active)
        assert actions.network_segments(form)["success"]
        send.assert_called_once_with(ADMIN["server"], ADMIN["adminapi_username"],
                                     ADMIN["adminapi_password"], fingerprint="", scope=(active["id"], active["version"]))
        for changes in (dict(server="other.invalid"), dict(adminapi_username="other"),
                        dict(environment_id="0", version="0")):
            with TestCase().assertRaises(actions.ActionError):
                actions.test_connection("adminapi", dict(form, **changes))
        assert send.call_count == 1
        actions.change_environment("save", dict(form, name="Renamed"))
        with storage.connection() as db:
            env = storage.get_environment(db, 1)
            assert security.deobfuscate(env["adminapi_password"]) == ADMIN["adminapi_password"]


def test_admin_test_persists_only_summary_and_resets_after_account_change():
    with sandbox(), patch.object(forescout, "admin_segments", side_effect=_tree):
        form = _saved()
        assert actions.test_connection("adminapi", form)["data"]["persisted"]
        changed = dict(form, adminapi_username="other", adminapi_password="other-pass")
        assert not actions.test_connection("adminapi", changed)["data"]["persisted"]
        active = actions.page_data()["active"]
        assert active["adminapi_summary"] == "2 nodes" and active["adminapi_tested_at"]
        with storage.connection() as db:
            dump = "\n".join(db.iterdump())
            for secret in ("Test network", "synthetic-token", ADMIN["adminapi_password"], "other-pass"):
                assert secret not in dump
        actions.change_environment("save", changed)
        active = actions.page_data()["active"]
        assert not active["adminapi_summary"] and not active["adminapi_tested_at"]


def test_admin_old_environment_unconfigured_and_delete_cleans_settings():
    with sandbox(), patch.object(forescout, "admin_segments", side_effect=_tree) as send:
        with storage.connection(write=True) as db:
            old = storage.save_environment(db, dict(WEB, name="Original", server="old.invalid",
                                                    webapi_password=security.obfuscate(WEB["webapi_password"])))
            storage.set_active(db, old)
            schema = list(db.execute("SELECT sql FROM sqlite_master"))
        storage.init_db()
        before = actions.page_data()["active"]
        assert not before["adminapi_password_set"] and before["webapi_password_set"]
        _saved()
        admin = actions.page_data()["active"]
        actions.change_environment("switch", form_for(before))
        with TestCase().assertRaisesRegex(actions.ActionError, "Admin API"):
            actions.network_segments(form_for())
        send.assert_not_called()
        actions.change_environment("delete", dict(form_for(admin), confirm="yes"))
        with storage.connection() as db:
            assert not db.execute("SELECT 1 FROM settings WHERE key LIKE 'adminapi%'").fetchone()
            assert list(db.execute("SELECT sql FROM sqlite_master")) == schema
            assert storage.active_id(db) == old


def test_admin_credentials_are_scoped_and_clearable():
    with sandbox(), patch.object(forescout, "admin_segments", side_effect=_tree) as send:
        _saved()
        first = actions.page_data()["active"]
        other = dict(ADMIN, name="Other", adminapi_password="second-pass")
        actions.change_environment("save", dict(form_for(), **other, **WEB))
        second = actions.page_data()["active"]
        actions.network_segments(form_for())
        assert send.call_args.args[2] == "second-pass"
        actions.change_environment("save", dict(form_for(second), name="Other", server=other["server"],
                                                adminapi_username="", adminapi_password="", **WEB))
        assert not actions.page_data()["active"]["adminapi_password_set"]
        actions.change_environment("switch", form_for(first))
        actions.network_segments(form_for())
        assert send.call_args.args[2] == ADMIN["adminapi_password"]


def test_admin_discards_stale_tree_and_test_results():
    def switch(*args, **kwargs):
        actions.change_environment("save", dict(form_for(), name="Other", server="other.invalid", **WEB))
        return _tree()

    for read in (actions.network_segments, lambda form: actions.test_connection("adminapi", form)):
        with sandbox(), patch.object(forescout, "admin_segments", side_effect=switch) as send:
            form = _saved()
            for _ in range(2):
                with TestCase().assertRaises(actions.ActionError) as conflict:
                    read(form)
                assert conflict.exception.status == 409
            assert send.call_count == 1
            with storage.connection() as db:
                assert not storage.get_environment(db, 1)["adminapi_summary"]


def test_segment_cleanup_after_mapping_and_environment_save_requires_fresh_preview():
    def step(tree, op="", *responses, **kwargs):
        with api.transport(api.LOGIN, api.tree_reply(tree), *responses):
            return actions.network_segments(form_for(), operation=op, **kwargs)

    with sandbox(), patch("time.sleep"):
        actions.change_environment("save", dict(form_for(), **ADMIN, **WEB))
        revision = step(api.ROOT, "create", value=api.CIDR)["data"]["revision"]
        result = step(api.ROOT, "create", api.UPDATED, api.tree_reply(api.CREATED), value=api.CIDR, revision=revision)
        assert result["success"] and result["data"]["can_remove"]
        revision = step(api.CREATED, "remove")["data"]["revision"]
        fields = dict(success=True, data=dict(properties=[dict(tag=tag) for tag in config.DEMO_TAGS.values()]))
        with patch.object(forescout, "webapi_dex_fields", return_value=fields):
            assert events.run(form_for(), "fields", {"auto": "yes"})["data"]["mapping"] == config.DEMO_TAGS
        assert not step(api.CREATED, "remove", revision=revision)["success"]
        assert step(api.CREATED)["data"]["can_remove"]
        actions.change_environment("save", dict(form_for(actions.page_data()["active"]), **ADMIN, **WEB))
        first = actions.page_data()["active"]
        actions.change_environment("save", dict(form_for(), **dict(ADMIN, name="Other")))
        assert not step(api.CREATED)["data"]["can_remove"]
        actions.change_environment("switch", form_for(first))
        revision = step(api.CREATED, "remove")["data"]["revision"]
        result = step(api.CREATED, "remove", api.UPDATED, api.tree_reply(api.ROOT), revision=revision)
        assert result["success"] and result["data"]["can_create"]


def test_segment_slow_refresh_blocks_overlapping_change_without_blocking_other_settings():
    started, release = Event(), Event()

    def slow_read(*args, **kwargs):
        started.set()
        assert release.wait(5)
        return _tree()

    with sandbox(), ThreadPoolExecutor(max_workers=1) as pool:
        form = _saved()
        with patch.object(forescout, "admin_segments", side_effect=slow_read) as send:
            result = pool.submit(actions.network_segments, form)
            try:
                assert started.wait(5) and not actions.write_lock.locked()
                with TestCase().assertRaises(actions.ActionError) as conflict:
                    actions.network_segments(form, operation="create", value=api.CIDR, revision="a" * 64)
                assert conflict.exception.status == 409
                send.assert_called_once()
            finally:
                release.set()
            assert result.result()["success"]
            assert actions.network_segments(form)["success"]
