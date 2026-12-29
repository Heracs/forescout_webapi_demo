"""在内存中走完整的 HTTP 路由，不监听端口或访问业务库。"""
import json
import sqlite3
import sys
import tempfile
import xml.etree.ElementTree as ET
from contextlib import contextmanager, redirect_stdout
from io import BytesIO, StringIO
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from unittest import TestCase
from urllib.parse import urlencode

sys.path[:0] = [str(Path(__file__).resolve().parent), str(Path(__file__).resolve().parents[1])]
import run_tests
from fsc_web_demo import actions, config, security, server, storage


HOST = "127.0.0.1:8000"
FORM = "application/x-www-form-urlencoded; charset=UTF-8"
MAC_PATH = "/api/scenario/mac-list"


def request(path, body=b"", method="POST", **headers):
    fields = {"Host": HOST, "Content-Length": str(len(body))}
    if method == "POST":
        fields["Origin"] = "http://" + HOST
    if body:
        fields["Content-Type"] = FORM
    fields.update(headers)
    lines = [f"{method} {path} HTTP/1.1"]
    lines.extend(f"{k}: {v}" for k, v in fields.items() if v is not None)
    handler = server.FSCRequestHandler.__new__(server.FSCRequestHandler)
    handler.server = SimpleNamespace(server_port=8000)
    handler.connection = None
    handler.rfile = BytesIO(("\r\n".join(lines) + "\r\n\r\n").encode() + body)
    handler.wfile = BytesIO()
    with patch("http.client.HTTPSConnection") as network:
        handler.handle_one_request()
        network.assert_not_called()
    head, content = handler.wfile.getvalue().split(b"\r\n\r\n", 1)
    assert f"content-length: {len(content)}".encode() in head.lower().split(b"\r\n")
    if method == "POST" and "Content-Length" not in headers:
        assert handler.rfile.read() == b""
    return int(head.split()[1]), head.lower(), content


def post(path, body=b"", expected=200, **headers):
    status, head, content = request(path, body, **headers)
    assert status == expected, (path, status, expected)
    assert b"application/json" in head
    data = json.loads(content)
    if status >= 400:
        assert data["success"] is False
    return data


def test_static_assets():
    for asset, mime in (("app.css", b"text/css"), ("app.js", b"text/javascript")):
        status, head, content = request("/static/" + asset, method="GET")
        assert status == 200 and mime in head and b"utf-8" in head
        assert content.decode("utf-8").strip()
    for path in ("/static/", "/static/../server.py", "/static/unknown.js"):
        assert request(path, method="GET")[0] == 404


@contextmanager
def database():
    with tempfile.TemporaryDirectory() as tmp, patch.multiple(
            config, DB_DIR=tmp, DB_PATH=str(Path(tmp) / "test.sqlite3")):
        storage.init_db()
        yield


def environment(name="甲", active_id=0, active_version=0):
    return dict(name=name, server="https://Lab.invalid:443/", webapi_username="演示 用户",
                webapi_password=" + & = % ", dexapi_account="sample", dexapi_username="demo",
                dexapi_password="sample-dex", active_id=active_id, active_version=active_version,
                environment_id=0, version=0)


def test_parse_form_urlencoded_body():
    fields = environment()
    with database():
        result = post("/setup/save", urlencode(fields).encode())
        assert result["success"] is True
        with storage.connection() as db:
            saved = storage.get_environment(db, storage.active_id(db))
        assert saved["webapi_username"] == fields["webapi_username"]
        assert saved["server"] == "lab.invalid"
        for key in ("webapi_password", "dexapi_password"):
            assert security.deobfuscate(saved[key]) == fields[key]
            assert fields[key] not in str(result) and saved[key] not in str(result)
        assert "password" not in str(result)


def test_second_instance_stops_before_initialization():
    with database(), storage.instance_lock(), patch.object(storage, "init_db") as init, \
            patch.object(server, "ThreadingHTTPServer") as listener:
        with TestCase().assertRaises(SystemExit):
            server.start_server("127.0.0.1", 0)
        init.assert_not_called()
        listener.assert_not_called()


def test_one_connection_and_no_secrets_per_page():
    fields = environment()
    with database():
        post("/setup/save", urlencode(fields).encode())
        for path in ("/setup", "/setup?new=1", "/demo/mac-list/request", "/demo/security-event",
                     "/admin/mac-list/requests", "/demo/mac-list/admin"):
            with patch.object(storage, "_get_conn", wraps=storage._get_conn) as connect:
                code, _, content = request(path, method="GET")
                assert code == 200
                assert connect.call_count == 1, (path, connect.call_count)
            for key in ("webapi_password", "dexapi_password"):
                assert fields[key] not in content.decode()
                assert security.obfuscate(fields[key]) not in content.decode()


def test_save_error_json():
    with database(), patch.object(storage, "set_active", side_effect=sqlite3.OperationalError("PRIVATE_TEST")):
        data = post("/setup/save", urlencode(environment()).encode(), expected=500)
        assert "PRIVATE_TEST" not in str(data)
        assert actions.page_data()["environments"] == []


def test_invalid_forms_do_not_save():
    with patch.object(storage, "_get_conn") as save:
        for mime in ("multipart/form-data; boundary=demo", "application/json",
                     "application/x-www-form-urlencoded; charset=latin-1"):
            post("/setup/save", b"server=lab.invalid", 415, **{"Content-Type": mime})
        for body in (b"", b"server=%FF", b"server", b"server=%ZZ", b"server=a&server=b"):
            post("/setup/save", body, 400)
        for length in ("-1", "bad", "999"):
            post("/setup/save", b"server=lab.invalid", 400, **{"Content-Length": length})
        post("/setup/save", b"server=lab.invalid", 413, **{"Content-Length": "65537"})
        save.assert_not_called()


def test_reject_foreign_requests():
    with patch.object(storage, "_get_conn") as save:
        for headers in ({"Host": "other.invalid:8000"}, {"Host": "127.0.0.1:8001"},
                        {"Origin": "http://other.invalid"}, {"Origin": "null"},
                        {"Origin": None, "Sec-Fetch-Site": "cross-site"},
                        {"Origin": None, "Referer": "https://other.invalid/"}):
            post("/setup/save", b"server=lab.invalid", 403, **headers)
        save.assert_not_called()


def test_invalid_action_and_route():
    with patch.object(storage, "_get_conn") as lookup:
        for rid in ("bad", "0", "-1", "9" * 25):
            post(f"{MAC_PATH}/{rid}/approve", expected=400)
        post("/api/unknown", expected=404)
        lookup.assert_not_called()


def seed_request(status):
    post("/setup/save", urlencode(environment()).encode())
    with storage.connection(write=True) as db:
        db.execute("""INSERT INTO requests
            (id,environment_id,applicant,department,mac_raw,mac_normalized,list_name,status)
            VALUES (7,1,'示例','IT','020000000001','020000000001','Demo-Employee',?)""", (status,))
        db.execute("""INSERT INTO api_logs(environment_id,request_id,action,summary,details)
                      VALUES (1,7,'approve','summary-A','private-detail')""")


ENV_HEADERS = {"X-Environment-Id": "1", "X-Environment-Version": "1"}


def check_invalid_state(action, status):
    with database():
        seed_request(status)
        result = post(f"{MAC_PATH}/7/{action}", expected=409, **ENV_HEADERS)
        assert result["message"] and result["data"]["status"] == status
        assert result["api_calls"] == []


def test_approve_requires_pending_status():
    check_invalid_state("approve", "approved")


def test_reject_requires_pending_status():
    check_invalid_state("reject", "approved")


def test_revoke_requires_approved_status():
    check_invalid_state("revoke", "pending")


def test_invalid_mac_application_never_creates_records():
    form = dict(active_id=1, active_version=1, applicant="申请人", department="IT",
                mac="020000000001", list_name="Demo-Employee")
    with database(), patch.object(security, "https_request") as send:
        post("/setup/save", urlencode(environment()).encode())
        for key, value in (("applicant", "  "), ("department", "\t"), ("list_name", "other"),
                           ("mac", "invalid"), ("mac", "01:00:00:00:00:00")):
            post(MAC_PATH + "/submit", urlencode(dict(form, **{key: value})).encode(), 400)
        post(MAC_PATH + "/submit", urlencode(dict(form, active_version=0)).encode(), 409)
        assert not actions.page_data(include_requests=True)["requests"]
        send.assert_not_called()


def test_mac_flow_with_dex_only():
    fields = dict(environment(), webapi_username="", webapi_password="")
    form = dict(active_id=1, active_version=1, applicant="  示例 ", department=" IT ",
                mac="02:00:00:00:00:AB", list_name="Demo-Employee", purpose="  ")
    body = urlencode(form).encode()
    replies = [response(f"<FSAPI><STATUS><CODE>FSAPI_OK</CODE><MESSAGE>Successfully {verb} values "
                        "to the [1] lists.</MESSAGE></STATUS></FSAPI>".encode())
               for verb in ("added", "deleted")]
    with database(), patch.object(security, "https_request", side_effect=replies) as send:
        post("/setup/save", urlencode(fields).encode())
        submit = MAC_PATH + "/submit"
        row = post(submit, body)["data"]["request"]
        assert (row["applicant"], row["department"], row["purpose"]) == ("示例", "IT", "Demo测试")
        assert row["status"] == "pending" and row["mac_normalized"] == "0200000000ab"
        base = f"{MAC_PATH}/{row['id']}"
        duplicate = urlencode(dict(form, mac="0200.0000.00ab")).encode()
        post(submit, duplicate, 409)
        post(base + "/approve", expected=409)
        post(base + "/approve", b"list_name=other", 400, **ENV_HEADERS)
        post(base + "/approve", expected=409, **ENV_HEADERS, **{"x-environment-id": "2"})
        send.assert_not_called()
        approved = post(base + "/approve", **ENV_HEADERS)
        assert approved["success"] and approved["data"]["status"] == "approved"
        assert "revoke" in approved["data"]["row_html"] and "sample-dex" not in str(approved)
        stale = post(base + "/reject", expected=409, **ENV_HEADERS)
        assert stale["data"]["status"] == "approved"
        post(submit, duplicate, 409)
        for path in ("/admin/mac-list/requests", "/demo/mac-list/admin"):
            assert (base + "/revoke").encode() in request(path, method="GET")[2]
        assert post(base + "/revoke", **ENV_HEADERS)["data"]["status"] == "revoked"
        logs = json.loads(request(base + "/logs", method="GET")[2])["data"]["logs"]
        assert [log["action"] for log in logs[:2]] == ["revoke", "approve"]
        rid = post(submit, duplicate)["data"]["rid"]
        assert rid != row["id"]
        rejected = post(f"{MAC_PATH}/{rid}/reject", **ENV_HEADERS)
        assert rejected["data"]["status"] == "rejected" and not rejected["api_calls"]
        assert send.call_count == 2
        for call, verb in zip(send.call_args_list, ("add_list_values", "delete_list_values")):
            assert call.args[1:3] == ("POST", "/fsapi/niCore/Lists")
            xml = ET.fromstring(call.args[4])
            assert xml.find("TRANSACTION").get("TYPE") == verb
            assert xml.find(".//LIST").get("NAME") == form["list_name"]
            assert xml.findtext(".//VALUE") == row["mac_normalized"]


def test_restart_recovers_once_and_confirmation_is_local():
    with database(), patch.object(server, "ThreadingHTTPServer"), redirect_stdout(StringIO()), \
            patch.object(security, "https_request") as send:
        seed_request("processing")
        with storage.connection(write=True) as db:
            db.execute("UPDATE requests SET current_action='approve' WHERE id=7")
        base = MAC_PATH + "/7"
        def status():
            code, _, content = request(base + "/status", method="GET", **ENV_HEADERS)
            assert code == 200
            return json.loads(content)["data"]["request"]
        assert status()["status"] == "processing"
        server.start_server("127.0.0.1", 0)
        recovered = status()
        assert recovered["status"] == "unknown" and recovered["current_action"] == "approve"
        server.start_server("127.0.0.1", 0)
        assert status() == recovered
        post(base + "/approve", expected=409, **ENV_HEADERS)
        form = dict(action="approve", decision="present", managed="yes",
                    confirmation_id=recovered["confirmation_id"])
        post(base + "/confirm", urlencode(form).encode(), **ENV_HEADERS)
        assert status()["status"] == "approved"
        post(base + "/confirm", urlencode(form).encode(), 409, **ENV_HEADERS)
        send.assert_not_called()


def test_configuration_change_blocks_old_requests():
    with database(), patch.object(security, "https_request") as send:
        seed_request("pending")
        fields = dict(environment(active_id=1, active_version=1), environment_id=1, version=1)
        post("/setup/save", urlencode(fields).encode())
        assert request(MAC_PATH + "/7/status", method="GET", **ENV_HEADERS)[0] == 409
        for verb in ("approve", "reject"):
            post(f"{MAC_PATH}/7/{verb}", expected=409, **ENV_HEADERS)
        rows = actions.page_data(include_requests=True)["requests"]
        assert len(rows) == 1 and rows[0]["status"] == "pending"
        send.assert_not_called()


def test_switch_blocks_old_forms_and_hides_records():
    with database():
        seed_request("approved")
        path = MAC_PATH + "/7/logs"
        code, _, content = request(path, method="GET")
        assert code == 200 and b"summary-A" in content and b"private-detail" not in content
        create = urlencode(environment("乙", 1, 1)).encode()
        post("/setup/save", create)
        post("/setup/save", create, expected=409)
        post(MAC_PATH + "/7/revoke", expected=409, **ENV_HEADERS)
        assert request(path, method="GET")[0] == 404
        records = json.loads(request(MAC_PATH + "/requests", method="GET")[2])
        assert records["data"]["requests"] == []
        with storage.connection() as db:
            assert storage.get_request(db, 1, 7)["status"] == "approved"
            assert storage.active_id(db) == 2


def response(body, status=200):
    return dict(status=status, body=body, sent=True, elapsed_ms=1, error="", too_large=False)


def test_webapi_field_denial_and_local_error():
    fields = environment()
    path = "/api/setup/test-webapi"
    with database(), patch.object(security, "https_request", side_effect=[
            response(b"abc.def.ghi"), response(b"forbidden", 403)]) as send:
        data = post(path, urlencode(fields).encode())
        assert not data["success"] and not data["data"]["persisted"]
        login, query = data["api_calls"]
        assert login["outcome"] == "success" and query["http_status"] == 403
        assert "权限" in query["message"] and "abc.def.ghi" not in str(data)
        assert not actions.page_data()["environments"]
        local = post(path, urlencode(dict(fields, webapi_password="")).encode(), 400)
        assert local["api_calls"] == [] and local["data"] == {} and send.call_count == 2


def test_saved_dex_zero_target_and_trust():
    fields = environment()
    fields.update(webapi_username="", webapi_password="")
    saved = dict(fields, active_id=1, active_version=1, environment_id=1, version=1, dexapi_password="")
    cert = "/api/setup/certificate/"
    pin = "ab" * 32
    response_xml = b"<FSAPI><STATUS><CODE>FSAPI_OK</CODE><MESSAGE>Successfully added values to the [0] lists.</MESSAGE></STATUS></FSAPI>"
    with database(), patch.object(security, "certificate_fingerprint", return_value=pin) as inspect, \
            patch.object(security, "https_request", return_value=response(response_xml)) as send:
        post("/setup/save", urlencode(fields).encode())
        data = post(cert + "inspect", urlencode(saved).encode())
        assert data["data"]["fingerprint"] == pin and not data["api_calls"]
        post(cert + "trust", urlencode(dict(saved, fingerprint=pin)).encode(), 400)
        post(cert + "trust", urlencode(dict(saved, fingerprint=pin, confirm="yes")).encode())
        assert inspect.call_count == 2
        send.assert_not_called()
        endpoint = "/api/setup/test-dexfsapi"
        post(endpoint, urlencode(saved).encode(), 409)
        saved.update(active_version=2, version=2)
        data = post(endpoint, urlencode(saved).encode())
        assert data["success"] and data["data"]["persisted"]
        send.assert_called_once()
        assert send.call_args.args[-1] == pin and b"<LISTS />" in send.call_args.args[4]
        assert "sample-dex" not in str(data)
        assert actions.page_data()["active"]["dexapi_summary"] == data["data"]["summary"]
        post(cert + "clear", urlencode(dict(saved, confirm="yes")).encode())
        assert not actions.page_data()["active"]["cert_fingerprint"]


DEX_TEST = "/api/setup/test-dexfsapi"
CHECK_LIST = "/api/setup/check-list"
CONFIRM_CLEANUP = "/api/setup/confirm-cleanup"


def dex_reply(message="Successfully added values to the [0] lists.", code="FSAPI_OK"):
    return response(f"<FSAPI><STATUS><CODE>{code}</CODE><MESSAGE>{message}</MESSAGE></STATUS></FSAPI>".encode())


def saved_dex():
    fields = dict(environment(), webapi_username="", webapi_password="")
    post("/setup/save", urlencode(fields).encode())
    return dict(fields, active_id=1, active_version=1, environment_id=1, version=1,
                dexapi_password="", check_lists="yes")


def step_body(check_id, name, version=1):
    return urlencode(dict(active_id=1, active_version=version, check_id=check_id, list_name=name)).encode()


def test_optional_dex_requires_explicit_current_authentication():
    with database(), patch.object(security, "https_request", return_value=dex_reply()) as send:
        # 未保存、新建或只做认证均无选测资格。
        form = dict(environment(), check_lists="yes")
        assert not post(DEX_TEST, urlencode(form).encode())["data"].get("check_id")
        saved = saved_dex()
        for fields in (dict(saved, dexapi_password="different"), dict(saved, check_lists="no")):
            result = post(DEX_TEST, urlencode(fields).encode())
            assert result["success"] and not result["data"].get("check_id")
        send.return_value = response(b"", 401)
        denied = post(DEX_TEST, urlencode(saved).encode())
        assert not denied["success"] and not denied["data"].get("check_id")
        post(CHECK_LIST, step_body("old", config.DEMO_LISTS[0]), 409)
        assert send.call_count == 4 and all(b"<LISTS />" in c.args[4] for c in send.call_args_list)


def test_four_lists_send_exactly_four_matching_pairs():
    pair = [dex_reply("Successfully added values to the [1] lists."),
            dex_reply("Successfully deleted values from the [1] lists.")]
    with database(), patch.object(security, "https_request", side_effect=[dex_reply()] + pair * 4) as send:
        auth = post(DEX_TEST, urlencode(saved_dex()).encode())["data"]
        assert auth["lists"] == list(config.DEMO_LISTS)
        token = auth["check_id"]
        for extra in (b"&mac=020000000001", b"&server=other.invalid"):
            post(CHECK_LIST, step_body(token, auth["lists"][0]) + extra, 400)
        post(CHECK_LIST, step_body(token, auth["lists"][1]), 409)
        assert send.call_count == 1
        for name in auth["lists"]:
            step = post(CHECK_LIST, step_body(token, name))
            assert step["success"] and step["data"]["status"] == "available"
            assert len(step["api_calls"]) == 2 and "sample-dex" not in str(step)
            post(CHECK_LIST, step_body(token, name), 409)
        assert send.call_count == 9
        assert all(c.args[1:3] == ("POST", "/fsapi/niCore/Lists") for c in send.call_args_list)
        xml = [ET.fromstring(c.args[4]) for c in send.call_args_list]
        assert xml[0].find(".//LIST") is None
        macs = set()
        for name, add, delete in zip(config.DEMO_LISTS, xml[1::2], xml[2::2]):
            assert add.find("TRANSACTION").get("TYPE") == "add_list_values"
            assert delete.find("TRANSACTION").get("TYPE") == "delete_list_values"
            assert add.find(".//LIST").get("NAME") == delete.find(".//LIST").get("NAME") == name
            mac = add.findtext(".//VALUE")
            assert mac == delete.findtext(".//VALUE") and len(mac) == 12 and int(mac[:2], 16) & 3 == 2
            macs.add(mac)
        assert len(macs) == 4
        page = actions.page_data()
        assert not page["pending_cleanups"] and page["active"]["dexapi_summary"] == auth["summary"]
        assert page["list_checks"] == dict.fromkeys(config.DEMO_LISTS, "available")


def test_list_check_stops_after_switch_and_only_missing_is_disabled():
    with database(), patch.object(security, "https_request", side_effect=[
            dex_reply(), dex_reply("Unknown list", "FSAPI_BAD_REQUEST_DATA"), response(b"", 403)]) as send:
        auth = post(DEX_TEST, urlencode(saved_dex()).encode())["data"]
        first, second, third, _ = config.DEMO_LISTS
        token = auth["check_id"]
        assert post(CHECK_LIST, step_body(token, first))["data"]["status"] == "missing"
        assert post(CHECK_LIST, step_body(token, second))["data"]["status"] == "denied"
        html = request("/demo/mac-list/request", method="GET")[2].decode()
        assert f'<option value="{first}" disabled>' in html and "员工设备登记" in html
        for name in config.DEMO_LISTS[1:]:
            assert f'<option value="{name}">' in html
        post("/setup/save", urlencode(environment("乙", 1, 1)).encode())
        assert not actions.page_data()["list_checks"]
        post(CHECK_LIST, step_body(token, third), 409)
        switch = dict(active_id=2, active_version=1, environment_id=1, version=1)
        post("/setup/switch", urlencode(switch).encode())
        post(CHECK_LIST, step_body(token, third, version=2), 409)
        assert send.call_count == 3
        # 切回原环境仍显示最近结果，修改 DEX 账号后不再沿用旧结论。
        assert actions.page_data()["list_checks"] == {first: "missing", second: "denied"}
        updated = dict(environment(active_id=1, active_version=2), environment_id=1,
                       version=2, dexapi_username="updated")
        post("/setup/save", urlencode(updated).encode())
        assert not actions.page_data()["list_checks"]


def test_cleanup_warning_survives_restart_and_confirm_never_sends():
    with database(), patch.object(security, "https_request", side_effect=[
            dex_reply(), dex_reply("Successfully added values to the [1] lists."), response(b"", 403)]) as send:
        saved = saved_dex()
        auth = post(DEX_TEST, urlencode(saved).encode())["data"]
        name = config.DEMO_LISTS[0]
        failed = post(CHECK_LIST, step_body(auth["check_id"], name))
        cleanup = failed["data"]["cleanup"]
        assert not failed["success"] and cleanup["list_name"] == name
        assert cleanup["mac"] == ET.fromstring(send.call_args.args[4]).findtext(".//VALUE")
        with patch.object(server, "ThreadingHTTPServer"), redirect_stdout(StringIO()):
            server.start_server("127.0.0.1", 0)
        assert actions.page_data()["pending_cleanups"] == [cleanup]
        assert cleanup["mac"].encode() in request("/setup", method="GET")[2]
        post("/setup/delete", urlencode(dict(saved, confirm="yes")).encode(), 409)
        post("/setup/save", urlencode(dict(saved, server="other.invalid", dexapi_password="new")).encode(), 409)
        params = dict(active_id=1, active_version=1, log_id=cleanup["id"])
        post(CONFIRM_CLEANUP, urlencode(params).encode(), 400)
        params.update(confirm="yes")
        post(CONFIRM_CLEANUP, urlencode(dict(params, active_version=2)).encode(), 409)
        confirmed = post(CONFIRM_CLEANUP, urlencode(params).encode())
        assert confirmed["success"] and not confirmed["api_calls"]
        page = actions.page_data()
        assert not page["pending_cleanups"] and page["active"]["dexapi_summary"] == auth["summary"]
        assert send.call_count == 3


def test_live_branch_with_synthetic_config_only():
    # 仅向实机入口传入临时文件。传输和业务库都不可接触真实环境。
    output = StringIO()
    with tempfile.TemporaryDirectory() as tmp, redirect_stdout(output), \
            patch.object(storage, "_get_conn") as db, patch.object(security, "https_request") as send:
        path = Path(tmp) / "synthetic.env"
        assert run_tests.run_live(path) == 0 and "SKIP" in output.getvalue()
        credentials = ("FORESCOUT_SERVER=mock.invalid\nFORESCOUT_DEX_USERNAME=sample@team\n"
                       "FORESCOUT_DEX_PASSWORD=dummy-value\nFORESCOUT_CERT_SHA256=")
        path.write_text(credentials + "invalid", encoding="utf-8")
        assert run_tests.run_live(path) == 1
        send.assert_not_called()
        path.write_text(credentials + "ab" * 32 + "\nFORESCOUT_WEBAPI_USERNAME=simulated-user\n"
                        "FORESCOUT_WEBAPI_PASSWORD=test-pass\nFORESCOUT_TEST_MAC=020000abcdef\n",
                        encoding="utf-8")
        send.side_effect = [response(b"abc.def.ghi"), response(b'{"hostFields":[{"name":"ip"}]}'),
                            response(b'{"host":{"mac":"020000abcdef"}}'),
                            response(b'<FSAPI><STATUS><CODE>FSAPI_OK</CODE></STATUS></FSAPI>')]
        assert run_tests.run_live(path) == 0
        assert [c.args[2].split("?")[0] for c in send.call_args_list] == [
            "/api/login", "/api/hostfields", "/api/hosts/mac/020000abcdef", "/fsapi/niCore/Lists"]
        assert all(c.args[-1] == "ab" * 32 for c in send.call_args_list)
        assert b"<LISTS />" in send.call_args.args[4] and b"<LIST " not in send.call_args.args[4]
        for marker in ("abc.def", "simulated-user", "test-pass", "dummy-value", "mock.invalid", "020000abcdef"):
            assert marker not in output.getvalue()
        db.assert_not_called()


def read_api(path, expected=200, headers=ENV_HEADERS):
    code, head, content = request(path, method="GET", **headers)
    assert code == expected, (path, code, expected)
    assert b"application/json" in head and b"no-store" in head
    result = json.loads(content)
    assert result["success"] == (code < 400)
    return result


def test_preview_uses_real_request_without_credentials_or_writes():
    with database(), patch.object(security, "https_request") as send:
        empty = dict.fromkeys(ENV_HEADERS, "0")
        web = read_api("/api/preview/webapi", headers=empty)
        assert [c["path"] for c in web["api_calls"]] == ["/api/login", "/api/hostfields"]
        dex = read_api("/api/preview/dexapi", headers=empty)["api_calls"][0]
        assert b"<LISTS />" in dex["request"].encode()
        seed_request("pending")
        base = MAC_PATH + "/7"
        before = actions.page_data(include_requests=True)
        with patch.object(actions, "deobfuscate", side_effect=AssertionError("预览无需密码")):
            read_api(base + "/preview/approve", 409, headers={})
            read_api(base + "/preview/revoke", 409)
            preview = read_api(base + "/preview/approve")
        assert preview["data"]["preview"] and not preview["api_calls"][0]["sent"]
        assert before == actions.page_data(include_requests=True) and len(actions.request_logs(7)) == 1
        send.assert_not_called()
        send.side_effect = [dex_reply("Added to [1] lists."), response(b"", 403)]
        for verb in ("approve", "revoke"):
            if verb == "revoke":
                preview = read_api(base + "/preview/revoke")
            call, = preview["api_calls"]
            assert call["outcome"] == "preview" and call["http_status"] is None
            assert "020000000001" in call["request"] and "020000000001" not in call["copy_request"]
            assert "Demo-Employee" in call["copy_request"]
            result = post(base + "/" + verb, **ENV_HEADERS)
            actual, = result["api_calls"]
            assert call["request"] == actual["request"] == send.call_args.args[4].decode()
            assert actual["request_headers"] == call["request_headers"]
            assert result["data"]["status"] == "approved"
            assert result["success"] == (verb == "approve")
            for marker in ("sample-dex", "lab.invalid", "Authorization", "Basic "):
                assert marker not in str(preview) and marker not in str(result)
        assert send.call_count == 2


def test_lazy_history_scoped_and_expires_without_losing_summary():
    with database(), patch.object(security, "https_request", return_value=dex_reply("Added to [1] lists.")) as send:
        seed_request("pending")
        with storage.connection(write=True) as db:
            storage.set_save_details(db, True)
        base = MAC_PATH + "/7"
        post(base + "/approve", **ENV_HEADERS)
        logs = read_api(base + "/logs")["data"]["logs"]
        assert "private-detail" not in str(logs) and "<FSAPI" not in str(logs)
        assert logs[0]["detail_state"] == "available"
        detail = "/api/logs/" + str(logs[0]["id"])
        read_api(detail, 409, headers={})
        stored = read_api(detail)
        assert "add_list_values" in str(stored) and "020000000001" not in str(stored)
        assert not read_api("/api/setup/logs")["data"]["logs"]
        with storage.connection(write=True) as db:
            db.execute("UPDATE api_logs SET created_at=datetime('now','localtime','-7 days') WHERE id=?",
                       (logs[0]["id"],))
        expired = read_api(detail)
        assert expired["data"]["detail_state"] == "expired" and not expired["api_calls"]
        history = read_api(base + "/logs")["data"]["logs"]
        assert any(row["id"] == logs[0]["id"] and row["summary"] == logs[0]["summary"] for row in history)
        post("/setup/save", urlencode(environment("乙", 1, 1)).encode())
        read_api(detail, 409)
        other = dict(ENV_HEADERS, **{"X-Environment-Id": "2"})
        read_api(detail, 404, headers=other)
        read_api(base + "/logs", 404, headers=other)
        send.assert_called_once()


def test_fields_and_summary_only_test_history():
    fields = dict(environment(), active_id=1, active_version=1, environment_id=1, version=1,
                  webapi_password="")
    with database(), patch.object(security, "https_request", side_effect=[
            response(b"abc.def.ghi"), response(b'{"hostFields":[{"name":"ip"},{"name":"mac"}]}')]) as send:
        post("/setup/save", urlencode(environment()).encode())
        result = post("/api/setup/test-webapi", urlencode(fields).encode())
        assert result["api_calls"][1]["fields"] == ["ip", "mac"]
        log, = read_api("/api/setup/logs")["data"]["logs"]
        assert log["detail_state"] == "unsaved" and "hostFields" not in str(log)
        detail = read_api(f"/api/logs/{log['id']}")
        assert detail["data"]["detail_state"] == "unsaved" and not detail["api_calls"]
        assert "abc.def.ghi" not in str(result) + str(log) + str(detail)
        assert send.call_count == 2


def test_history_starts_with_expired_and_unreadable_bodies_hidden():
    with database(), patch.object(server, "ThreadingHTTPServer"), redirect_stdout(StringIO()), \
            patch.object(security, "https_request") as send:
        seed_request("pending")
        with storage.connection(write=True) as db:
            db.execute("""INSERT INTO api_logs(environment_id,action,summary,details,created_at)
                          VALUES(1,'test_dexapi','历史摘要','old-secret',
                          datetime('now','localtime','-8 days'))""")
        server.start_server("127.0.0.1", 0)
        with storage.connection() as db:
            assert not db.execute("SELECT details FROM api_logs WHERE request_id IS NULL").fetchone()[0]
        log, = read_api("/api/setup/logs")["data"]["logs"]
        assert log["summary"] == "历史摘要" and log["detail_state"] == "expired"
        old = read_api("/api/logs/1")
        assert old["data"]["detail_state"] == "unsaved" and not old["api_calls"]
        assert "private-detail" not in str(old)
        for path in ("/api/logs/-1", MAC_PATH + "/bad/preview/approve"):
            read_api(path, 400)
        read_api(MAC_PATH + "/7/preview/reject", 404)
        post(MAC_PATH + "/7/preview/approve", expected=404)
        send.assert_not_called()


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
            print(name, "PASSED")
