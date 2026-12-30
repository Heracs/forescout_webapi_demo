# tests/test_security.py
"""密码处理、凭据复用及环境隔离测试。"""
import sys, os
import hashlib
import ssl
import tempfile
from contextlib import contextmanager
from unittest import TestCase
from unittest.mock import patch
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from fsc_web_demo import actions, config, forescout, storage, security
from fsc_web_demo.security import obfuscate, deobfuscate


def test_obfuscate_roundtrip():
    plain = "dummy-secret"
    enc = obfuscate(plain)
    assert enc != plain, "obfuscated should differ from plain"
    dec = deobfuscate(enc)
    assert dec == plain, "deobfuscate should restore original"
    print("test_obfuscate_roundtrip PASSED")


def test_copy_excludes_auth_headers():
    for path, auth in ((forescout.DEX_PATH, "Basic synthetic"), ("/api/hostfields", "sample.jwt.value")):
        headers = {"Accept": "application/hal+json", "Authorization": auth}
        copied = forescout.share_call({"path": path, "request_headers": headers})
        assert copied["request_headers"] == {"Accept": headers["Accept"]}
        assert auth not in str(copied)


def test_demo_self_signed_certificate_first_use_and_rotation():
    error = ssl.SSLCertVerificationError("self signed")
    error.verify_code = 18
    with patch.dict(security._demo_peers, clear=True), patch("http.client.HTTPSConnection") as https:
        conn = https.return_value
        conn.connect.side_effect = [error, None, None, None]
        conn.sock.getpeercert.side_effect = [b"demo", b"demo", b"changed"]
        response = conn.getresponse.return_value
        response.status, response.length, response.read.return_value = 200, 0, b""
        args = ("demo.invalid", "POST", "/api/login", {}, b"sample", 10)
        assert security.https_request(*args)["sent"]
        assert security.https_request(*args)["sent"]
        assert not security.https_request(*args)["sent"]
        assert conn.request.call_count == 2 and conn.close.call_count == 4


def test_tls_verification_precedes_request():
    with patch("http.client.HTTPSConnection") as https:
        conn = https.return_value
        conn.connect.side_effect = ssl.SSLCertVerificationError("private-detail")
        result = security.https_request("demo.invalid", "POST", "/api/login", {}, b"sample", 10)
        assert not result["sent"] and result["error"] and "private-detail" not in str(result)
        context = https.call_args.kwargs["context"]
        assert context.verify_mode == ssl.CERT_REQUIRED and context.check_hostname
        conn.request.assert_not_called()
        conn.connect.side_effect = None
        conn.sock.getpeercert.return_value = b"other"
        result = security.https_request("demo.invalid", "POST", "/api/login", {}, b"sample", 10,
                                        hashlib.sha256(b"pinned").hexdigest())
        assert not result["sent"] and "证书" in result["error"]
        conn.request.assert_not_called()
        assert conn.close.call_count == 2


def test_pin_uses_verified_socket_without_redirect():
    with patch("http.client.HTTPSConnection") as https:
        conn = https.return_value
        conn.sock.getpeercert.return_value = b"pinned"
        response = conn.getresponse.return_value
        response.status, response.length = 302, 0
        response.read.return_value = b""
        result = security.https_request("demo.invalid", "POST", "/api/login", {}, b"sample", 10,
                                        hashlib.sha256(b"pinned").hexdigest())
        https.assert_called_once()
        assert https.call_args.args[:2] == ("demo.invalid", 443)
        assert not conn.auto_open and result["sent"] and result["status"] == 302
        conn.request.assert_called_once()
        conn.close.assert_called_once()


def test_response_size_and_interrupted_transfer():
    with patch("http.client.HTTPSConnection") as https:
        conn = https.return_value
        response = conn.getresponse.return_value
        response.status, response.length = 200, None
        response.read.return_value = b"X" * (1024 * 1024 + 1)
        args = ("demo.invalid", "POST", "/fsapi/niCore/Lists", {}, b"sample", 10)
        result = security.https_request(*args)
        response.read.assert_called_once_with(1024 * 1024 + 1)
        assert result["too_large"] and result["sent"]
        response.length, response.read.return_value = 500, b"short"
        result = security.https_request(*args)
        assert result["error"] and result["sent"] and not result["body"]
        conn.getresponse.side_effect = TimeoutError("private")
        result = security.https_request(*args)
        assert result["sent"] and "超时" in result["error"] and "private" not in str(result)
        assert conn.request.call_count == 3


def test_copy_masks_login_form_and_token():
    copied = forescout.share_call(dict(path="/api/login", request="username=reader&password=sample",
                                      response="synthetic.jwt.value"))
    assert copied["request"] == "username=********&password=********"
    assert copied["response"] and "synthetic" not in str(copied)


def test_normalize_server():
    assert actions.normalize_server("  HTTPS://Lab.Invalid:443/ ") == "lab.invalid"
    assert actions.normalize_server("192.0.2.1:443") == "192.0.2.1"
    for target in ("", "http://lab.invalid", "lab.invalid:8443", "lab.invalid/api/login",
                   "lab.invalid?x=1", "user@lab.invalid", "bad..domain", "192.0.2.999",
                   "127.1", "lab.invalid#fragment", "[::1]", "lab.invalid\\other"):
        with TestCase().assertRaises(actions.ActionError):
            actions.normalize_server(target)


@contextmanager
def sandbox():
    with tempfile.TemporaryDirectory() as directory, patch.multiple(
            config, DB_DIR=directory, DB_PATH=os.path.join(directory, "demo.sqlite3")):
        storage.init_db()
        yield


def form_for(target=None):
    active = actions.page_data()["active"] or {}
    target = target or {}
    return dict(active_id=str(active.get("id", 0)), active_version=str(active.get("version", 0)),
                environment_id=str(target.get("id", 0)), version=str(target.get("version", 0)))


DEX = dict(name="环境 A", server="lab.invalid", dexapi_account="account",
           dexapi_username="operator", dexapi_password=" + & = % ")
WEB = dict(webapi_username="reader", webapi_password="web-secret")


def test_credentials_are_scoped_and_passwords_hidden():
    with sandbox():
        actions.change_environment("save", dict(form_for(), **DEX, **WEB))
        page = actions.page_data()
        active = page["active"]
        with storage.connection() as db:
            raw = storage.get_environment(db, active["id"])
        for key in ("webapi_password", "dexapi_password"):
            assert active[key + "_set"] and key not in active
            assert raw[key] not in str(page) and deobfuscate(raw[key]) not in str(page)
        form = dict(form_for(active), **DEX, **WEB)
        form.update(webapi_password="", dexapi_password="")
        for field in ("webapi_username", "dexapi_account", "dexapi_username", "server"):
            changed = dict(form, **{field: "other.invalid"})
            with TestCase().assertRaises(actions.ActionError):
                actions.change_environment("save", changed)
            for service in ("webapi", "dexapi"):
                if field == "server" or field.startswith(service):
                    with TestCase().assertRaises(actions.ActionError):
                        actions.resolve_credentials(changed, raw, service)
                else:
                    values = actions.resolve_credentials(changed, raw, service)
                    assert values[service + "_password"] == raw[service + "_password"]
        assert actions.page_data() == page
        with TestCase().assertRaises(actions.ActionError):
            actions.resolve_credentials(dict(form, environment_id="0"), raw, "dexapi")
        with TestCase().assertRaises(actions.ActionError):
            actions.resolve_credentials(form, dict(raw, dexapi_password="!!" + raw["dexapi_password"]), "dexapi")
        actions.change_environment("save", dict(form, server="https://Lab.Invalid:443/"))
        with storage.connection() as db:
            saved = storage.get_environment(db, active["id"])
        assert deobfuscate(saved["dexapi_password"]) == DEX["dexapi_password"]
        assert deobfuscate(saved["webapi_password"]) == WEB["webapi_password"]


def test_credential_changes_invalidate_only_related_tests():
    with sandbox():
        actions.change_environment("save", dict(form_for(), **DEX, **WEB))
        env_id = actions.page_data()["active"]["id"]
        with storage.connection(write=True) as db:
            storage.save_environment(db, dict(id=env_id, cert_fingerprint="pin",
                webapi_summary="ok", webapi_tested_at="t", dexapi_summary="ok", dexapi_tested_at="t"))
        form = dict(form_for(actions.page_data()["active"]), **DEX, **WEB)
        form.update(webapi_password="", dexapi_account="changed")
        actions.change_environment("save", form)
        active = actions.page_data()["active"]
        assert not active["dexapi_summary"] and not active["dexapi_tested_at"]
        assert active["webapi_summary"] == "ok" and active["webapi_tested_at"] == "t"
        assert active["cert_fingerprint"] == "pin"
        form.update(form_for(active), server="other.invalid", webapi_password="fresh")
        actions.change_environment("save", form)
        active = actions.page_data()["active"]
        assert not active["cert_fingerprint"] and not active["webapi_summary"] and not active["webapi_tested_at"]


def test_environment_switch_and_stale_version():
    with sandbox():
        actions.change_environment("save", dict(form_for(), **DEX))
        a = actions.page_data()["active"]
        assert a["dexapi_password_set"] and not a["webapi_password_set"]
        stale = dict(form_for(a), **DEX)
        actions.change_environment("save", dict(form_for(), name="环境 B", server="b.invalid", **WEB))
        b = actions.page_data()["active"]
        assert b["id"] != a["id"] and b["webapi_password_set"] and not b["dexapi_password_set"]
        with TestCase().assertRaises(actions.ActionError):
            actions.change_environment("save", stale)
        with actions.write_lock, TestCase().assertRaises(actions.ActionError):
            actions.change_environment("switch", form_for(a))
        actions.change_environment("switch", form_for(a))
        with TestCase().assertRaises(actions.ActionError):
            actions.change_environment("save", stale)
        page = actions.page_data()
        assert page["active"]["id"] == a["id"]
        actions.change_environment("disable", form_for(page["active"]))
        page = actions.page_data()
        assert page["active"] is None
        disabled = next(e for e in page["environments"] if e["id"] == a["id"])
        with TestCase().assertRaises(actions.ActionError):
            actions.change_environment("switch", form_for(disabled))
        actions.change_environment("enable", form_for(disabled))
        with TestCase().assertRaises(actions.ActionError):
            actions.change_environment("delete", form_for(b))
        actions.change_environment("delete", dict(form_for(b), confirm="yes"))
        assert len(actions.page_data()["environments"]) == 1


def test_environment_transaction_rollback():
    with sandbox():
        actions.change_environment("save", dict(form_for(), **DEX))
        before = actions.page_data()
        form = dict(form_for(before["active"]), **DEX)
        with patch.object(storage, "set_active", side_effect=RuntimeError), TestCase().assertRaises(RuntimeError):
            actions.change_environment("save", dict(form, name="new", server="other.invalid"))
        assert actions.page_data() == before


def test_environment_with_history_or_cleanup_is_protected():
    for insert in (
        "INSERT INTO api_logs(environment_id, action, cleanup_pending) VALUES (?, 'test', 1)",
        """INSERT INTO requests(environment_id, applicant, department, mac_raw, mac_normalized, list_name, status)
           VALUES (?, 'A', 'IT', '020000000001', '020000000001', 'Demo-Employee', 'rejected')"""
    ):
        with sandbox():
            actions.change_environment("save", dict(form_for(), **DEX))
            active = actions.page_data()["active"]
            form = dict(form_for(active), **DEX)
            with storage.connection(write=True) as db:
                db.execute(insert, (active["id"],))
            with TestCase().assertRaises(actions.ActionError):
                actions.change_environment("save", dict(form, server="other.invalid"))
            with TestCase().assertRaises(actions.ActionError):
                actions.change_environment("delete", dict(form, confirm="yes"))
            assert actions.page_data()["active"]["server"] == active["server"]


def test_clear_one_group():
    with sandbox():
        actions.change_environment("save", dict(form_for(), **DEX, **WEB))
        form = dict(form_for(actions.page_data()["active"]), **DEX)
        form.update(webapi_username="", webapi_password="", dexapi_password="")
        actions.change_environment("save", form)
        active = actions.page_data()["active"]
        assert not active["webapi_username"] and not active["webapi_password_set"]
        assert active["dexapi_password_set"]


if __name__ == "__main__":
    from fsc_web_demo.i18n import use_language
    with use_language("zh-CN"):
        for name, test in list(globals().items()):
            if name.startswith("test_"):
                test()
        print("All security tests PASSED")
