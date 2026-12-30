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
    fields = {"Host": HOST, "Content-Length": str(len(body)), "Accept-Language": "zh-CN"}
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


def test_host_query_page_routes_are_passive():
    with database(), patch.object(security, "https_request") as send:
        page = "/demo/host-query"
        assert "未完成初始化配置" in request(page, method="GET")[2].decode()
        post("/setup/save", urlencode(environment()).encode())
        status, headers, html = request(page, method="GET")
        assert status == 200 and b"no-store" in headers and b'id="host-query-form"' in html
        assert request("/scenario/host-query", method="GET")[2] == html
        assert request("/api/scenario/host-query", method="GET")[0] == 404
        send.assert_not_called()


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
            post(f"{MAC_PATH}/{rid}/revoke", expected=400)
        post("/api/unknown", expected=404)
        for path in (MAC_PATH + "/requests", MAC_PATH + "/7/logs", "/scenario/policy-recheck"):
            assert request(path, method="GET")[0] == 404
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


def registration(**changes):
    form = dict(active_id=1, active_version=1, mac="02:00:00:00:00:01", list_name="Demo-Employee")
    return urlencode(dict(form, **changes)).encode()


def test_old_pending_does_not_send_or_block_registration():
    with database(), patch.object(security, "https_request", return_value=PAIR[0]) as send:
        seed_request("pending")
        assert b"020000000001" not in request("/admin/mac-list/requests", method="GET")[2]
        for verb in ("approve", "reject"):
            post(f"{MAC_PATH}/7/{verb}", expected=404, **ENV_HEADERS)
        post(f"{MAC_PATH}/7/revoke", expected=409, **ENV_HEADERS)
        send.assert_not_called()
        row = post(MAC_PATH + "/register", registration(department=" 研发 ", purpose=" 摄像头 "))["data"]["request"]
        assert row["id"] != 7 and row["status"] == "approved"
        assert (row["applicant"], row["department"], row["purpose"]) == ("演示用户", "研发", "摄像头")
        with storage.connection() as db:
            assert storage.get_request(db, 1, 7)["applicant"] == "示例"
        send.assert_called_once()


def test_invalid_mac_registration_never_creates_records():
    with database(), patch.object(security, "https_request") as send:
        saved_dex()
        # 旧页面仅承诺保存本地申请，不允许触发新版直接写入。
        post(MAC_PATH + "/submit", registration(), 404)
        for value in ("", "invalid", "01:00:00:00:00:00"):
            post(MAC_PATH + "/register", registration(mac=value), 400)
        for value in ("", "other"):
            post(MAC_PATH + "/register", registration(list_name=value), 400)
        post(MAC_PATH + "/register", registration(active_version=0), 409)
        assert not actions.page_data(include_requests=True)["requests"]
        send.assert_not_called()


def test_mac_flow_with_dex_only():
    with database(), patch.object(security, "https_request", side_effect=PAIR + [PAIR[0]]) as send:
        saved_dex()
        submit = MAC_PATH + "/register"
        result = post(submit, registration())
        row = result["data"]["request"]
        assert result["success"] and row["status"] == "approved" and row["mac_normalized"] == "020000000001"
        assert (row["applicant"], row["department"], row["purpose"]) == ("演示用户", "IT", "Demo测试")
        assert "sample-dex" not in str(result) and result["api_calls"][0]["outcome"] == "success"
        remove = f"{MAC_PATH}/{row['id']}/revoke"
        post(submit, registration(mac="0200.0000.0001"), 409)
        post(remove, expected=409)
        post(remove, b"list_name=other", 400, **ENV_HEADERS)
        post(remove, expected=409, **ENV_HEADERS, **{"x-environment-id": "2"})
        send.assert_called_once()
        for path in ("/admin/mac-list/requests", "/demo/mac-list/admin"):
            page = request(path, method="GET")[2].decode()
            assert remove in page and "删除" in page and "审批" not in page
        deleted = post(remove, **ENV_HEADERS)
        assert deleted["success"] and deleted["data"]["status"] == "revoked"
        assert not deleted["data"]["row_html"]
        assert remove.encode() not in request("/admin/mac-list/requests", method="GET")[2]
        post(remove, expected=409, **ENV_HEADERS)
        assert send.call_count == 2
        for call, verb in zip(send.call_args_list, ("add_list_values", "delete_list_values")):
            assert call.args[1:3] == ("POST", "/fsapi/niCore/Lists")
            xml = ET.fromstring(call.args[4])
            assert xml.find("TRANSACTION").get("TYPE") == verb
            assert xml.find(".//LIST").get("NAME") == row["list_name"]
            assert xml.findtext(".//VALUE") == row["mac_normalized"]
        again = post(submit, registration(applicant="  ", department="\t", purpose="  "))["data"]["request"]
        assert again["id"] != row["id"] and again["status"] == "approved"
        assert (again["applicant"], again["department"], again["purpose"]) == ("演示用户", "IT", "Demo测试")
        assert send.call_count == 3


def test_legacy_registered_mac_stays_visible_until_deleted():
    with database(), patch.object(security, "https_request", side_effect=[response(b"", 403), PAIR[1]]) as send:
        seed_request("approved")
        remove = MAC_PATH + "/7/revoke"
        failed = post(remove, **ENV_HEADERS)
        assert not failed["success"] and failed["data"]["status"] == "approved"
        assert remove in failed["data"]["row_html"]
        assert remove.encode() in request("/admin/mac-list/requests", method="GET")[2]
        assert post(remove, **ENV_HEADERS)["success"]
        assert remove.encode() not in request("/admin/mac-list/requests", method="GET")[2]
        assert send.call_count == 2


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
        post(base + "/revoke", expected=409, **ENV_HEADERS)
        form = dict(action="approve", decision="present", managed="yes",
                    confirmation_id=recovered["confirmation_id"])
        post(base + "/confirm", urlencode(form).encode(), **ENV_HEADERS)
        assert status()["status"] == "approved"
        post(base + "/confirm", urlencode(form).encode(), 409, **ENV_HEADERS)
        send.assert_not_called()


def test_configuration_change_blocks_old_requests():
    with database(), patch.object(security, "https_request") as send:
        seed_request("approved")
        fields = dict(environment(active_id=1, active_version=1), environment_id=1, version=1)
        post("/setup/save", urlencode(fields).encode())
        assert request(MAC_PATH + "/7/status", method="GET", **ENV_HEADERS)[0] == 409
        post(MAC_PATH + "/7/revoke", expected=409, **ENV_HEADERS)
        post(MAC_PATH + "/register", registration(mac="020000000002"), 409)
        rows = actions.page_data(include_requests=True)["requests"]
        assert len(rows) == 1 and rows[0]["status"] == "approved"
        send.assert_not_called()


def test_switch_blocks_old_forms_and_hides_records():
    with database():
        seed_request("approved")
        path = "/admin/mac-list/requests"
        assert b"020000000001" in request(path, method="GET")[2]
        create = urlencode(environment("乙", 1, 1)).encode()
        post("/setup/save", create)
        post("/setup/save", create, expected=409)
        post(MAC_PATH + "/7/revoke", expected=409, **ENV_HEADERS)
        assert b"020000000001" not in request(path, method="GET")[2]
        assert not actions.page_data(include_requests=True)["requests"]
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


DEX_TEST = "/api/setup/test-dexfsapi"
CONFIRM_CLEANUP = "/api/setup/confirm-cleanup"


def dex_reply(message="Successfully added values to the [0] lists.", code="FSAPI_OK"):
    return response(f"<FSAPI><STATUS><CODE>{code}</CODE><MESSAGE>{message}</MESSAGE></STATUS></FSAPI>".encode())


PAIR = [dex_reply("Successfully added values to the [1] lists."),
        dex_reply("Successfully deleted values from the [1] lists.")]


def saved_dex():
    fields = dict(environment(), webapi_username="", webapi_password="")
    post("/setup/save", urlencode(fields).encode())
    return dict(fields, active_id=1, active_version=1, environment_id=1, version=1, dexapi_password="")


def test_removed_setup_actions_are_not_exposed():
    with database(), patch.object(security, "https_request") as send:
        for suffix in ("certificate/inspect", "certificate/trust", "certificate/clear", "check-list"):
            post("/api/setup/" + suffix, b"active_id=0", 404)
        for path in ("/api/setup/logs", "/api/logs/1"):
            read_api(path, 404)
        send.assert_not_called()


def test_dex_failed_authentication_never_writes():
    with database(), patch.object(security, "https_request", return_value=response(b"", 401)) as send:
        saved = saved_dex()
        post(DEX_TEST, urlencode(dict(saved, active_version=2)).encode(), 409)
        denied = post(DEX_TEST, urlencode(saved).encode())
        assert not denied["success"] and not denied["data"].get("checks")
        send.assert_called_once()
        assert b"<LISTS />" in send.call_args.args[4]


def test_dex_before_first_save_can_authenticate_without_any_demo_list():
    missing = dex_reply("Unknown list", "FSAPI_BAD_REQUEST_DATA")
    with database(), patch.object(security, "https_request", side_effect=[dex_reply()] + [missing] * 4) as send:
        result = post(DEX_TEST, urlencode(environment()).encode())
        assert result["success"] and not result["data"]["persisted"]
        checks = result["data"]["checks"]
        assert [row["list_name"] for row in checks] == list(config.DEMO_LISTS)
        assert all(row["status"] == "missing" and not row["cleanup"] for row in checks)
        assert send.call_count == 5 and not actions.page_data()["environments"]


def test_dex_button_automatically_checks_four_matching_pairs():
    replies = [dex_reply(), PAIR[0], dex_reply("Done"),
               PAIR[0], dex_reply("Successfully deleted values from the [0] lists."),
               PAIR[0], response(b"<FSAPI><STATUS><CODE>FSAPI_OK</CODE></STATUS></FSAPI>"),
               PAIR[0], dex_reply("Successfully deleted values from [1] list(s).")]
    with database(), patch.object(security, "https_request", side_effect=replies) as send:
        result = post(DEX_TEST, urlencode(saved_dex()).encode())
        assert result["success"] and result["data"]["persisted"] and "sample-dex" not in str(result)
        checks = result["data"]["checks"]
        assert [row["list_name"] for row in checks] == list(config.DEMO_LISTS)
        assert all(row["status"] == "available" and not row["cleanup"] for row in checks)
        assert send.call_count == len(result["api_calls"]) == 9
        assert all(c["outcome"] == "success" and "删除成功" in c["message"] for c in result["api_calls"][2::2])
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
        assert not page["pending_cleanups"] and page["active"]["dexapi_summary"] == result["message"]
        with storage.connection() as db:
            assert not db.execute("SELECT 1 FROM api_logs").fetchone()


def test_missing_list_only_warns_and_other_checks_continue():
    replies = [dex_reply(), dex_reply("Unknown list", "FSAPI_BAD_REQUEST_DATA"), response(b"", 403)] + PAIR * 2 + [PAIR[0]]
    with database(), patch.object(security, "https_request", side_effect=replies) as send:
        result = post(DEX_TEST, urlencode(saved_dex()).encode())
        checks = result["data"]["checks"]
        assert result["success"] and actions.page_data()["active"]["dexapi_summary"] == result["message"]
        assert [row["status"] for row in checks] == ["missing", "denied", "available", "available"]
        assert [row["list_name"] for row in checks] == list(config.DEMO_LISTS)
        assert send.call_count == 7 and not actions.page_data()["pending_cleanups"]
        html = request("/demo/mac-list/request", method="GET")[2].decode()
        for name in config.DEMO_LISTS:
            assert f'<option value="{name}">' in html
        assert post(MAC_PATH + "/register", registration())["success"]
        assert send.call_count == 8


def test_cleanup_warning_survives_restart_and_confirm_never_sends():
    replies = [dex_reply(), PAIR[0], response(b"", 403)] + PAIR * 3
    with database(), patch.object(security, "https_request", side_effect=replies) as send:
        saved = saved_dex()
        result = post(DEX_TEST, urlencode(saved).encode())
        first = result["data"]["checks"][0]
        cleanup = first["cleanup"]
        assert result["success"] and first["status"] == "review"
        assert cleanup["list_name"] == config.DEMO_LISTS[0]
        assert cleanup["mac"] == ET.fromstring(send.call_args_list[2].args[4]).findtext(".//VALUE")
        with patch.object(server, "ThreadingHTTPServer"), redirect_stdout(StringIO()):
            server.start_server("127.0.0.1", 0)
        assert actions.page_data()["pending_cleanups"] == [cleanup]
        html = request("/setup", method="GET")[2].decode()
        box = html.split('<details id="pending-cleanups"', 1)[1].split("</details>", 1)[0]
        assert cleanup["mac"] in box and " open" not in box.split(">", 1)[0]
        post("/setup/delete", urlencode(dict(saved, confirm="yes")).encode(), 409)
        post("/setup/save", urlencode(dict(saved, server="other.invalid", dexapi_password="new")).encode(), 409)
        params = dict(active_id=1, active_version=1, log_id=cleanup["id"])
        post(CONFIRM_CLEANUP, urlencode(params).encode(), 400)
        params.update(confirm="yes")
        post(CONFIRM_CLEANUP, urlencode(dict(params, active_version=2)).encode(), 409)
        confirmed = post(CONFIRM_CLEANUP, urlencode(params).encode())
        assert confirmed["success"] and not confirmed["api_calls"]
        assert not actions.page_data()["pending_cleanups"] and send.call_count == 9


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
        login = response(b"abc.def.ghi")
        host = response(b'{"host":{"mac":"020000abcdef","ip":"192.168.1.100",'
                        b'"fields":{"app":[{"value":"private-software"}]}}}')
        catalog = response(b'{"hostFields":[{"name":"ip"}]}')
        dex = response(b'<FSAPI><STATUS><CODE>FSAPI_OK</CODE></STATUS></FSAPI>')
        send.side_effect = [login, catalog, login, host, login, host, dex]
        assert run_tests.run_live(path) == 0
        assert [c.args[2] for c in send.call_args_list] == [
            "/api/login", "/api/hostfields", "/api/login", "/api/hosts/mac/020000abcdef",
            "/api/login", "/api/hosts/ip/192.168.1.100", "/fsapi/niCore/Lists"]
        assert output.getvalue().count("PASS Host Query") == 2
        assert all(c.args[-1] == "ab" * 32 for c in send.call_args_list)
        assert b"<LISTS />" in send.call_args.args[4] and b"<LIST " not in send.call_args.args[4]
        changed = response(b'{"host":{"mac":"020000000001","ip":"192.168.1.100","fields":{}}}')
        send.side_effect = [login, catalog, login, host, login, changed, dex]
        assert run_tests.run_live(path) == 1 and "FAIL Host Query ip" in output.getvalue()
        no_ip = response(b'{"host":{"mac":"020000abcdef","fields":{}}}')
        send.side_effect = [login, catalog, login, no_ip, dex]
        assert run_tests.run_live(path) == 0 and "SKIP Host Query ip" in output.getvalue()
        for marker in ("abc.def", "simulated-user", "test-pass", "dummy-value", "mock.invalid",
                       "020000abcdef", "192.168.1.100", "private-software", "020000000001"):
            assert marker not in output.getvalue()
        db.assert_not_called()


def read_api(path, expected=200, headers=ENV_HEADERS):
    code, head, content = request(path, method="GET", **headers)
    assert code == expected, (path, code, expected)
    assert b"application/json" in head and b"no-store" in head
    result = json.loads(content)
    assert result["success"] == (code < 400)
    return result


def test_setup_preview_does_not_write_or_expose_credentials():
    with database(), patch.object(security, "https_request") as send:
        empty = dict.fromkeys(ENV_HEADERS, "0")
        web = read_api("/api/preview/webapi", headers=empty)
        assert [c["path"] for c in web["api_calls"]] == ["/api/login", "/api/hostfields"]
        dex = read_api("/api/preview/dexapi", headers=empty)["api_calls"][0]
        assert b"<LISTS />" in dex["request"].encode()
        assert dex["outcome"] == "preview" and not dex["sent"]
        send.assert_not_called()


def test_request_history_has_no_detail_even_with_old_settings():
    with database(), patch.object(security, "https_request", return_value=PAIR[1]) as send:
        seed_request("approved")
        with storage.connection(write=True) as db:
            db.execute("INSERT OR REPLACE INTO settings VALUES ('save_details', 'yes')")
        base = MAC_PATH + "/7"
        assert post(base + "/revoke", **ENV_HEADERS)["success"]
        read_api(base + "/logs", 404)
        read_api(MAC_PATH + "/requests", 404)
        status = read_api(base + "/status")["data"]
        assert status["status"] == "revoked" and not status["row_html"]
        assert not {"applicant", "department", "purpose", "mac_raw"} & status["request"].keys()
        assert "private-detail" not in str(status) and "summary-A" not in str(status)
        assert not actions.page_data(include_requests=True)["requests"]
        with storage.connection() as db:
            assert db.execute("SELECT details FROM api_logs ORDER BY id DESC LIMIT 1").fetchone()[0] is None
        post("/setup/save", urlencode(environment("乙", 1, 1)).encode())
        other = dict(ENV_HEADERS, **{"X-Environment-Id": "2"})
        read_api(base + "/status", 404, headers=other)
        send.assert_called_once()


def test_webapi_fields_are_visible_but_not_archived():
    fields = dict(environment(), active_id=1, active_version=1, environment_id=1, version=1,
                  webapi_password="")
    with database(), patch.object(security, "https_request", side_effect=[
            response(b"abc.def.ghi"), response(b'{"hostFields":[{"name":"ip"},{"name":"mac"}]}')]) as send:
        post("/setup/save", urlencode(environment()).encode())
        result = post("/api/setup/test-webapi", urlencode(fields).encode())
        assert result["api_calls"][1]["fields"] == ["ip", "mac"]
        assert "abc.def.ghi" not in str(result) and send.call_count == 2
        assert actions.page_data()["active"]["webapi_summary"] == result["message"]
        with storage.connection() as db:
            assert not db.execute("SELECT 1 FROM api_logs").fetchone()


def test_invalid_preview_route_never_sends():
    with database(), patch.object(security, "https_request") as send:
        for verb in ("approve", "reject", "revoke"):
            read_api(f"{MAC_PATH}/7/preview/{verb}", 404)
        post(MAC_PATH + "/7/preview/approve", expected=404)
        send.assert_not_called()


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
            print(name, "PASSED")
