"""使用合成数据和替代传输，保留实际协议构造、解析与脱敏。"""
import base64
import json
import sqlite3
import sys
import tempfile
import threading
import unittest
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import patch
from urllib.parse import parse_qs, quote_plus

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from fsc_web_demo import actions, config, forescout, security, storage

SERVER = "lab.invalid"
ACCOUNT = "lab-account"
USER = "sample-user"
PASSWORD = " sample+secret &% "
TOKEN = b"eyJdemoheader.eyJpayload.demo-signature"
MAC = "020000abcdef"
LIST = "Demo-Employee"
PIN = "a" * 64
DEX = (SERVER, ACCOUNT, USER, PASSWORD)
WEB = (SERVER, USER, PASSWORD)
AUTH = base64.b64encode(f"{USER}@{ACCOUNT}:{PASSWORD}".encode()).decode()


def reply(body, status=200, sent=True, error="", too_large=False):
    return dict(status=status, body=body, sent=sent, elapsed_ms=42, error=error, too_large=too_large)


def xml(message="Successfully added values to the [0] lists.", code="FSAPI_OK"):
    node = ET.Element("FSAPI", TYPE="response")
    status = ET.SubElement(node, "STATUS")
    ET.SubElement(status, "CODE").text = code
    ET.SubElement(status, "MESSAGE").text = message
    return ET.tostring(node, encoding="utf-8")


def transport(*responses):
    return patch.object(security, "https_request", side_effect=responses)


def check_safe(result):
    assert set(result) == {"success", "message", "data", "api_calls"}
    text = json.dumps(result, ensure_ascii=False)
    for value in (SERVER, USER, ACCOUNT, PASSWORD, TOKEN.decode(), AUTH[:12],
                  security.obfuscate(PASSWORD), "Authorization", "Basic "):
        assert value not in text
    for call in result["api_calls"]:
        assert call["elapsed_ms"] == 42
        assert {"api", "step", "method", "path", "size_bytes", "http_status",
                "outcome", "sent", "request", "response", "message"} <= call.keys()


def test_dex_zero_target_and_authentication():
    with transport(reply(xml())) as send:
        result = forescout.test_fsapi_auth(*DEX, PIN)
    send.assert_called_once()
    server, method, path, headers, body, timeout, fingerprint = send.call_args.args
    assert (server, method, path, timeout, fingerprint) == (SERVER, "POST", "/fsapi/niCore/Lists", 10, PIN)
    assert headers["Authorization"] == "Basic " + AUTH
    root = ET.fromstring(body)
    assert root.attrib == {"TYPE": "request", "API_VERSION": "2.0"}
    assert root.find("TRANSACTION").attrib == {"TYPE": "add_list_values"}
    assert [e.tag for e in root.iter()] == ["FSAPI", "TRANSACTION", "LISTS"]
    assert result["success"] and result["api_calls"][0]["request"] == body.decode()
    check_safe(result)


def test_dex_rejects_errors_without_fallback():
    for response in (reply(b"HTML", 401), reply(b"forbidden", 403),
                     reply(xml("Unknown list", "FSAPI_BAD_REQUEST_DATA"), 400),
                     reply(xml("Unknown list", "FSAPI_BAD_REQUEST_DATA")),
                     reply(xml("Successfully added values to the [1] lists.")),
                     reply(xml("Successfully deleted values from the [0] lists.")),
                     reply(xml(), 302), reply(b"<FSAPI/>"), reply(b"<malformed")):
        with transport(response) as send:
            result = forescout.test_fsapi_auth(*DEX)
        send.assert_called_once()
        assert b"<LIST " not in send.call_args.args[4]
        call = result["api_calls"][0]
        assert not result["success"] and call["outcome"] == "failed"
        assert call["http_status"] == response["status"]


def test_build_fsapi_list_payload_escapes_xml_values():
    payload = forescout._build_fsapi_list_payload("add_list_values", 'A "B" & C', "a<b&c")
    root = ET.fromstring(payload)
    assert root.find(".//LIST").get("NAME") == 'A "B" & C'
    assert root.findtext(".//VALUE") == "a<b&c"


def test_dex_add_and_delete():
    for operation, action, message in (
            (forescout.fsapi_add_list_value, "add_list_values", "Added to [1] lists."),
            (forescout.fsapi_delete_list_value, "delete_list_values", "Deleted from [1] lists.")):
        with transport(reply(xml(message))) as send:
            result = operation(*DEX, LIST, MAC, PIN)
        send.assert_called_once()
        args = send.call_args.args
        assert args[5:] == (20, PIN)
        root = ET.fromstring(args[4])
        assert root.find("TRANSACTION").get("TYPE") == action
        assert root.find(".//LIST").get("NAME") == LIST
        assert root.findtext(".//VALUE") == MAC
        assert result["success"] and result["api_calls"][0]["fsapi_message"] == message
        check_safe(result)


def test_dex_timeout_and_write_outcomes():
    for response, outcome in (
            (reply(b"", None, sent=False, error="证书未信任"), "not_executed"),
            (reply(b"", None, error="请求超时"), "unknown"),
            (reply(xml(), too_large=True), "unknown"),
            (reply(b"<FSAPI/>"), "unknown"),
            (reply(b"<FSAPI><STATUS><CODE>FSAPI_OK</CODE></STATUS>"), "unknown"),
            (reply(b"<root><STATUS><CODE>FSAPI_OK</CODE></STATUS></root>"), "unknown"),
            (reply(xml()), "unknown"),  # 零目标回执不能证明已添加一个列表值。
            (reply(xml("Already exists")), "failed"),
            (reply(xml("Not allowed", "FSAPI_BAD_PERMISSIONS")), "failed"),
            (reply(b"bad gateway", 502), "unknown"),
            (reply(b"forbidden", 403), "failed")):
        with transport(response) as send:
            result = forescout.fsapi_add_list_value(*DEX, LIST, MAC)
        send.assert_called_once()
        call = result["api_calls"][0]
        assert call["outcome"] == outcome and not result["success"]
        assert call["sent"] == response["sent"] and call["http_status"] == response["status"]


def test_dex_full_xml_before_preview_and_limit():
    body = xml("测试" * 3000)
    with transport(reply(body)):
        result = forescout.test_fsapi_auth(*DEX)
    call = result["api_calls"][0]
    assert result["success"] and call["size_bytes"] == len(body)
    assert call["fsapi_code"] == "FSAPI_OK"
    assert len(call["response"].encode()) <= config.PREVIEW_LIMIT
    body = xml("测试" * 2000, "FSAPI_BAD_REQUEST_DATA")
    with transport(reply(body)):
        result = forescout.test_fsapi_auth(*DEX)
    call = result["api_calls"][0]
    assert not result["success"] and len(call["response"].encode()) <= config.ERROR_LIMIT
    oversize = config.DEX_RESPONSE_LIMIT + 1
    for response in (dict(reply(b"", too_large=True), size_bytes=oversize),
                     reply(xml().ljust(oversize))):
        with transport(response):
            result = forescout.test_fsapi_auth(*DEX)
        assert not result["success"] and "上限" in result["message"]
        assert result["api_calls"][0]["size_bytes"] == oversize


def test_untrusted_responses_never_echo_secrets():
    for marker in (USER, ACCOUNT, PASSWORD, TOKEN.decode(), "Authorization: Basic " + AUTH,
                   security.obfuscate(PASSWORD)):
        for body in (xml("Refused " + marker + " !", "FSAPI_BAD_REQUEST_DATA"),
                     b"bad xml " + marker.encode()):
            with transport(reply(body)):
                check_safe(forescout.test_fsapi_auth(*DEX))
        with transport(reply(marker.encode(), 401)):
            check_safe(forescout.test_webapi(*WEB))


def test_dex_conflicting_response_is_never_success():
    other = xml().replace(b"</FSAPI>", b'<TRANSACTION TYPE="delete_list_values"/></FSAPI>')
    named = xml().replace(b"</FSAPI>", b'<LISTS><LIST NAME="sample"/></LISTS></FSAPI>')
    for body in (other, named, xml("Values were not added."), xml("未添加列表值")):
        with transport(reply(body)):
            assert not forescout.test_fsapi_auth(*DEX)["success"]


def test_dex_status_masks_fragments_but_keeps_ordinary_messages():
    for fragment in (quote_plus(PASSWORD), PASSWORD.strip(), AUTH[:12]):
        with transport(reply(xml(fragment))):
            result = forescout.test_fsapi_auth(*DEX)
        assert fragment not in str(result)
    ordinary = "Connected to web.example.invalid 192.0.2.10"
    with transport(reply(xml(ordinary))):
        result = forescout.test_fsapi_auth(SERVER, "F", "A", "z")
    assert result["api_calls"][0]["fsapi_code"] == "FSAPI_OK"
    assert result["api_calls"][0]["fsapi_message"] == ordinary


def test_webapi_login_and_field_count():
    fields = json.dumps({"hostFields": [{"name": "field-" + str(i)} for i in range(2049)]}).encode()
    with transport(reply(TOKEN), reply(fields)) as send:
        result = forescout.test_webapi(*WEB, PIN)
    assert send.call_count == 2
    first, second = [entry.args for entry in send.call_args_list]
    assert first[:3] == (SERVER, "POST", "/api/login")
    assert parse_qs(first[4].decode()) == {"username": [USER], "password": [PASSWORD]}
    assert first[5:] == (10, PIN)
    assert second[:3] == (SERVER, "GET", "/api/hostfields")
    assert second[3]["Authorization"] == TOKEN.decode()
    assert second[4:] == (None, 15, PIN)
    assert result["success"] and result["data"]["field_count"] == 2049
    assert [c["http_status"] for c in result["api_calls"]] == [200, 200]
    call = result["api_calls"][1]
    assert len(call["fields"]) == 2049 and call["fields"][-1] == "field-2048"
    assert json.loads(call["response"])["shown"] == 100
    check_safe(result)


def test_webapi_field_names_and_safe_copy():
    values = ["ip", "os_name", USER, SERVER, quote_plus(PASSWORD), TOKEN.decode(),
              security.obfuscate(PASSWORD), "192.0.2.49", MAC, "02:00:00:AB:CD:EF"]
    body = json.dumps({"hostFields": [{"name": name, "description": PASSWORD} for name in values]}).encode()
    with transport(reply(TOKEN), reply(body)):
        result = forescout.test_webapi(*WEB)
    check_safe(result)
    login, fields = result["api_calls"]
    assert login["request_headers"] == {"Content-Type": "application/x-www-form-urlencoded"}
    assert fields["request_headers"] == {"Accept": "application/hal+json"}
    assert fields["fields"][:2] == ["ip", "os_name"] and len(fields["fields"]) == len(values)
    assert json.loads(fields["response"])["hostFields"][1] == {"name": "os_name"}
    for marker in values[2:]:
        assert marker not in fields["copy_response"] and marker not in actions._log_details([fields])
    assert quote_plus(PASSWORD) not in str(result)


def test_webapi_persisted_calls_use_same_filtered_copies():
    with mac_demo(details=True) as (ctx, _), transport(
            reply(TOKEN), reply(b'{"hostFields":[{"name":"example_name"}]}')):
        calls = forescout.test_webapi(*WEB)["api_calls"]
        with storage.connection(write=True) as db:
            storage.record_test(db, 1, 1, "webapi", "成功", "success", actions._log_details(calls))
        log, = actions.history(ctx)["data"]["logs"]
        restored = actions.history_detail(ctx, log["id"])
        check_safe(restored)
        assert "example_name" not in str(restored)
        login, fields = restored["api_calls"]
        assert login["request"] == login["copy_request"] == calls[0]["copy_request"]
        assert fields["response"] == fields["copy_response"] == calls[1]["copy_response"]
        assert json.loads(fields["response"]) == {"field_count": 1}


def test_bounded_field_preview_and_non_unicode_text():
    names = ["\ud800", "正常名称"] + ["长" * 300] * 200
    body = json.dumps({"hostFields": [{"name": name} for name in names]}).encode()
    with transport(reply(TOKEN), reply(body)):
        result = forescout.test_webapi(*WEB)
    json.dumps(result, ensure_ascii=False).encode()
    fields = result["api_calls"][1]
    assert fields["fields"][1] == "正常名称" and len(fields["fields"]) == len(names)
    assert len(fields["response"].encode()) <= config.PREVIEW_LIMIT
    assert json.loads(fields["response"])["field_count"] == len(names)


def test_setup_preview_requires_no_credentials_or_network():
    with tempfile.TemporaryDirectory() as tmp, patch.multiple(
            config, DB_DIR=tmp, DB_PATH=Path(tmp) / "demo.sqlite3"), patch.object(
                security, "https_request") as send, patch.object(actions, "deobfuscate") as decode:
        storage.init_db()
        ctx = dict(active_id="0", active_version="0")
        web = actions.preview(ctx, "webapi")["api_calls"]
        dex = actions.preview(ctx, "dexapi")["api_calls"]
        assert [c["path"] for c in web] == ["/api/login", "/api/hostfields"]
        assert len(dex) == 1 and "<LISTS />" in dex[0]["request"]
        for call in web + dex:
            assert call["outcome"] == "preview" and not call["sent"]
            assert call["http_status"] is call["elapsed_ms"] is call["size_bytes"] is None
            assert "Authorization" not in str(call) and not call["response"]
        decode.assert_not_called()
        send.assert_not_called()
    with transport(reply(TOKEN), reply(b'{"hostFields":[{"name":"ip"}]}'), reply(xml())):
        actual = forescout.test_webapi(*WEB)["api_calls"] + forescout.test_fsapi_auth(*DEX)["api_calls"]
    for before, after in zip(web + dex, actual):
        assert all(before[k] == after[k] for k in ("method", "path", "request_headers", "request"))


def test_webapi_login_fail():
    for response in (reply(b"", None, False, error="TLS 失败"), reply(TOKEN, 401),
                     reply(b"  "), reply(b"{}"), reply(b"<html>bad</html>"),
                     reply(b"abc.def.ghi\r\nInjected: x"), reply(b"\xff")):
        with transport(response) as send:
            result = forescout.test_webapi(*WEB)
        send.assert_called_once()
        assert not result["success"] and len(result["api_calls"]) == 1
        check_safe(result)


def test_webapi_login_success_but_fields_fail():
    for response in (reply(b"denied", 403), reply(b"{"), reply(b"{}"),
                     reply(b'{"hostFields":{}}'), reply(b'{"hostFields":[]}'),
                     reply(b'{"hostFields":[{}]}'), reply(b'{"hostFields":[{"name":" "}]}')):
        with transport(reply(TOKEN), response) as send:
            result = forescout.test_webapi(*WEB)
        assert send.call_count == 2 and not result["success"]
        login, query = result["api_calls"]
        assert login["outcome"] == "success" and query["outcome"] == "failed"
        if query["http_status"] == 403:
            assert "字段查询无权限" in result["message"]
        check_safe(result)


def test_webapi_lookup_mac():
    host = b'{"host":{"mac":"02:00:00:AB:CD:EF","ip":"192.0.2.5"}}'
    missing = b'{"message":"Unable to find endpoint with MAC address \'020000abcdef\'"}'
    for response, matched in ((reply(host), True), (reply(missing, 404), False),
                              (reply(b"Not found", 404), None), (reply(b"{}", 403), None),
                              (reply(b"{}", 401), None), (reply(b"{"), None),
                              (reply(b'{"host":{"mac":"020000000000"}}'), None),
                              (reply(b"", None, error="请求超时"), None)):
        with transport(response) as send:
            result = forescout.webapi_lookup_mac(SERVER, TOKEN.decode(), MAC)
        send.assert_called_once()
        assert send.call_args.args[2].split("?")[0] == "/api/hosts/mac/" + MAC
        assert result["data"].get("matched") is matched
        assert result["success"] == (matched is True)
        check_safe(result)
    with transport(reply(TOKEN), reply(b'{"hostFields":[{"name":"ip"}]}'), reply(missing, 404)):
        result = forescout.test_webapi(*WEB, mac=MAC)
    assert result["success"] and result["data"]["lookup"]["matched"] is False


def test_dex_field_candidates_use_only_unique_string_tags():
    risk = dict(name="fsapi_Demo_Risk_Level", type="string", label="Demo Risk Level")
    repeated = dict(risk, name="fsapi_Duplicate", label="Other")
    rows = [dict(risk, description=PASSWORD), repeated, repeated,
            dict(risk, name="unrelated"), dict(risk, name="fsapi_Empty", label=TOKEN.decode()),
            dict(risk, name="fsapi_NotString", type="number"), dict(risk, name="fsapi_Bad,Tag")]
    body = json.dumps({"hostFields": rows}).encode()
    with transport(reply(TOKEN), reply(body)) as send:
        result = forescout.webapi_dex_fields(*WEB, PIN)
    check_safe(result)
    assert result["success"] and result["data"]["properties"] == [
        dict(name=risk["name"], label=risk["label"], tag="Demo_Risk_Level")]
    assert send.call_count == 2 and send.call_args.args[2] == "/api/hostfields"
    assert send.call_args.args[-1] == PIN
    assert "Demo" not in actions._log_details(result["api_calls"])
    for items in ([], [{"name": "ip"}]):
        with transport(reply(TOKEN), reply(json.dumps({"hostFields": items}).encode())):
            result = forescout.webapi_dex_fields(*WEB)
        assert result["success"] and result["data"]["properties"] == []


def test_host_lookup_ip_and_mac_selected_fields_and_safe_history():
    ip = "192.0.2.5"
    fields = {"fsapi_Risk": {"timestamp": 123456, "value": "HIGH", "extra": PASSWORD},
              "fsapi_Event": {"value": "C2 通信"}, "other": {"value": TOKEN.decode()}}
    body = json.dumps({"host": dict(ip=ip, mac=MAC, fields=fields, links=[SERVER])}).encode()
    for mode, address in (("ip", ip), ("mac", "02:00:00:AB:CD:EF")):
        with transport(reply(TOKEN), reply(body)) as send:
            result = forescout.webapi_host(*WEB, mode, address, ["Risk", "Event", "Source"], PIN)
        check_safe(result)
        assert send.call_count == 2
        query = send.call_args.args
        target = ip if mode == "ip" else MAC
        assert query[2] == f"/api/hosts/{mode}/{target}?fields=ip,mac,fsapi_Risk,fsapi_Event,fsapi_Source"
        assert query[3]["Authorization"] == TOKEN.decode() and query[4:] == (None, 15, PIN)
        assert result["success"] and result["data"] == dict(ip=ip, mac=MAC, values={"Risk": "HIGH", "Event": "C2 通信"})
        call = result["api_calls"][-1]
        shown = json.loads(call["response"])["host"]["fields"]
        assert shown == {"fsapi_Risk": dict(value="HIGH", timestamp=123456), "fsapi_Event": dict(value="C2 通信")}
        shared = forescout.share_call(dict(call, message=f"查询 {MAC} Risk HIGH {ip}"))
        assert forescout.share_call(shared) == shared and call["copy_response"] == shared["response"]
        assert not any(value in str(shared) for value in (ip, MAC, "Risk", "HIGH", "C2 通信", "123456"))


def test_host_missing_fields_and_sensitive_values():
    ip = "192.0.2.8"
    for fields in ({}, {"fsapi_Event": {"value": TOKEN.decode()}}):
        body = json.dumps({"host": dict(ip=ip, fields=fields)}).encode()
        with transport(reply(TOKEN), reply(body)):
            result = forescout.webapi_host(*WEB, "ip", ip, ["Event"])
        assert result["success"] and result["data"]["ip"] == ip
        if not fields:
            assert "未读取" in result["message"] and result["data"]["values"] == {}
        check_safe(result)


def test_locate_and_recheck_rejects_unknown_or_changed_target():
    ip = "192.0.2.5"
    host = dict(ip=ip, mac=MAC)
    with transport(reply(TOKEN), reply(json.dumps({"host": host}).encode())) as send:
        result = forescout.webapi_host(*WEB, "mac", MAC, expected_ip=ip)
    assert send.call_count == 2 and send.call_args.args[2].endswith("?fields=ip,mac")
    assert result["success"] and result["data"]["ip"] == ip
    for invalid in [dict(mac=MAC), dict(host, ip="192.0.2.9"), dict(host, ip=["192.0.2.5"]),
                    dict(host, mac="020000000002"), dict(ip=ip), dict(host, ip="224.0.0.1")]:
        with transport(reply(TOKEN), reply(json.dumps({"host": invalid}).encode())):
            result = forescout.webapi_host(*WEB, "mac", MAC, expected_ip=ip)
        assert not result["success"] and not result["data"]
        assert not result["api_calls"][-1]["response"]


def test_host_rejects_invalid_input_before_login():
    invalid = ["0.0.0.0", "127.0.0.1", "224.0.1.2", "255.255.255.255", "::1", "192.0.2.5?extra"]
    with transport() as send:
        for address in invalid:
            assert not forescout.webapi_host(*WEB, "ip", address)["success"]
        for tags in (["wrong,field"], ["X", "X"], [""], ["a", "b", "c", "d"], "tag", [None]):
            assert not forescout.webapi_host(*WEB, "mac", MAC, tags)["success"]
        assert not forescout.webapi_host(*WEB, "mac", "ff:ff:ff:ff:ff:ff")["success"]
        send.assert_not_called()


def test_host_query_failure_or_wrong_structure():
    responses = [reply(b"", 403), reply(b"", 404), reply(b"{}"), reply(b"", too_large=True),
                 reply(b'{"host":{"ip":"192.0.2.8","ip":"192.0.2.5","fields":{}}}'),
                 reply(b'{"host":{"ip":"192.0.2.8","fields":{}}}'),
                 reply(b'{"host":{"ip":"192.0.2.5","fields":{"fsapi_Risk":[]}}}')]
    for response in responses:
        with transport(reply(TOKEN), response):
            result = forescout.webapi_host(*WEB, "ip", "192.0.2.5", ["Risk"])
        assert not result["success"] and not result["data"]
        check_safe(result)
    with transport(reply(b"", 401)) as send:
        assert not forescout.webapi_host(*WEB, "mac", MAC)["success"]
    send.assert_called_once()


@contextmanager
def mac_demo(details=False):
    with tempfile.TemporaryDirectory() as tmp, patch.multiple(
            config, DB_DIR=tmp, DB_PATH=Path(tmp) / "demo.sqlite3"):
        storage.init_db()
        with storage.connection(write=True) as db:
            env_id = storage.save_environment(db, dict(name="模拟", server=SERVER,
                dexapi_account=ACCOUNT, dexapi_username=USER,
                dexapi_password=security.obfuscate(PASSWORD), cert_fingerprint=PIN))
            storage.set_active(db, env_id)
            storage.set_save_details(db, details)
        form = dict(active_id=str(env_id), active_version="1", applicant=" 张三 ", department=" IT ",
                    list_name=LIST, mac="02:00:00:AB:CD:EF", purpose="  ")
        rid = actions.submit_request(form)["data"]["rid"]
        yield form, rid


def test_mac_demo_dex_only():
    with mac_demo() as (context, rid), transport(
            reply(xml("Added to [1] lists.")), reply(xml("Deleted from [1] lists."))) as send:
        for verb, status in (("approve", "approved"), ("revoke", "revoked")):
            result = actions.process_request(context, rid, verb, {})
            check_safe(result)
            assert result["success"] and result["data"]["status"] == status
            row = result["data"]["request"]
            assert row["applicant"] == "张三" and row["department"] == "IT"
            assert row["purpose"] == "Demo测试" and row["current_action"] is None
        assert send.call_count == 2
        for sent, verb in zip(send.call_args_list, ("add_list_values", "delete_list_values")):
            assert sent.args[:3] == (SERVER, "POST", forescout.DEX_PATH)
            assert sent.args[3]["Authorization"] == "Basic " + AUTH
            assert sent.args[4].decode() == forescout._build_fsapi_list_payload(verb, LIST, MAC)
            assert sent.args[6] == PIN
        assert actions.submit_request(context)["data"]["rid"] != rid


def test_mac_preview_state_and_safe_history():
    markers = [MAC, "192.0.2.33", "private.invalid", "<b>unsafe</b>"]
    with mac_demo(details=True) as (ctx, rid), transport(
            reply(xml("Added " + " ".join(markers))), reply(xml("Deleted from [1] lists."))) as send:
        for n, verb in enumerate(("approve", "revoke")):
            before = actions.request_status(ctx, rid)
            with patch.object(actions, "deobfuscate") as decode:
                preview = actions.preview(ctx, verb, rid)
                decode.assert_not_called()
            assert actions.request_status(ctx, rid) == before
            assert len(actions.request_logs(rid)) == n and send.call_count == n
            call, = preview["api_calls"]
            assert MAC in call["request"] and MAC not in call["copy_request"]
            assert call["request_headers"] == {"Content-Type": "application/xml"}
            real = actions.process_request(ctx, rid, verb, {})["api_calls"][0]
            assert call["request"] == real["request"] == send.call_args.args[4].decode()
            with unittest.TestCase().assertRaises(actions.ActionError):
                actions.preview(ctx, verb, rid)
            entry = actions.history(ctx, rid)["data"]["logs"][0]
            assert entry["detail_state"] == "available" and "details" not in entry
            old = actions.history_detail(ctx, entry["id"])
            assert old["api_calls"][0]["request"] == real["copy_request"]
            assert "FSAPI_OK" in old["api_calls"][0]["response"]
            for marker in markers:
                assert marker not in str(old) and marker not in real["copy_response"]
        assert send.call_count == 2


def test_mac_demo_reject_before_approve():
    with mac_demo() as (context, rid), transport() as send:
        result = actions.process_request(context, rid, "reject", {})
        assert result["data"]["status"] == "rejected" and "未调用 Forescout API" in result["message"]
        with unittest.TestCase().assertRaises(actions.ActionError) as error:
            actions.process_request(context, rid, "approve", {})
        assert error.exception.data == result["data"]
        send.assert_not_called()


def test_mac_demo_write_in_progress():
    entered, release = threading.Event(), threading.Event()

    def waiting(*args):
        entered.set()
        assert release.wait(5)
        return reply(xml("Done"))

    with mac_demo() as (context, rid), patch.object(security, "https_request", side_effect=waiting) as send:
        for verb, target in (("approve", "approved"), ("revoke", "revoked")):
            entered.clear()
            release.clear()
            with ThreadPoolExecutor(1) as pool:
                result = pool.submit(actions.process_request, context, rid, verb, {})
                try:
                    assert entered.wait(5)
                    state = actions.request_status(context, rid)["data"]
                    assert state["status"] == "processing" and state["request"]["current_action"] == verb
                    for other in (verb, "reject"):
                        with unittest.TestCase().assertRaises(actions.ActionError) as error:
                            actions.process_request(context, rid, other, {})
                        assert error.exception.status == 409 and error.exception.data == state
                    with unittest.TestCase().assertRaises(actions.ActionError):
                        actions.submit_request(dict(context, mac=MAC))
                    with unittest.TestCase().assertRaises(actions.ActionError) as busy:
                        actions.change_environment("disable", dict(context, environment_id="1", version="1"))
                    assert busy.exception.status == 409
                finally:
                    release.set()
                assert result.result()["data"]["status"] == target
        assert send.call_count == 2


def test_mac_demo_already_present():
    for code in ("FSAPI_OK", "FSAPI_BAD_REQUEST_DATA"):
        with mac_demo() as (context, rid), transport(reply(xml("Value already exists", code))) as send:
            result = actions.process_request(context, rid, "approve", {})
            assert not result["success"] and result["data"]["status"] == "api_failed"
            assert "已存在" in result["message"] and "已存在" in actions.request_logs(rid)[0]["summary"]
            with unittest.TestCase().assertRaises(actions.ActionError):
                actions.process_request(context, rid, "revoke", {})
            send.assert_called_once()


def test_mac_demo_not_sent_and_denied():
    unsent = reply(b"", None, sent=False, error="证书未信任")
    with mac_demo() as (context, rid), transport(
            unsent, reply(xml("Done")), unsent, reply(b"", 403)) as send:
        for verb, status, outcome in (("approve", "pending", "not_executed"),
                                      ("approve", "approved", "success"),
                                      ("revoke", "approved", "not_executed"),
                                      ("revoke", "approved", "failed")):
            result = actions.process_request(context, rid, verb, {})
            assert result["success"] == (outcome == "success") and result["data"]["status"] == status
            assert actions.request_logs(rid)[0]["result"] == outcome
        assert send.call_count == 4


def test_mac_demo_lost_receipt_and_confirmation():
    timeout = reply(b"", None, error="请求超时")
    with mac_demo() as (context, rid), transport(timeout, timeout, reply(b"<"), timeout) as send:
        previous = {}
        for action, decision, status in (("approve", "present", "approved"),
                                         ("revoke", "present", "approved"),
                                         ("revoke", "absent", "revoked"),
                                         ("approve", "absent", "api_failed")):
            result = actions.process_request(context, rid, action, {})
            assert not result["success"] and result["data"]["status"] == "unknown"
            with unittest.TestCase().assertRaises(actions.ActionError):
                actions.submit_request(context)
            form = dict(action=action, decision=decision,
                        confirmation_id=result["data"]["request"]["confirmation_id"])
            if action == "approve" and decision == "present":
                with unittest.TestCase().assertRaises(actions.ActionError):
                    actions.process_request(context, rid, "confirm", form)
                form["managed"] = "yes"
            if action == "revoke" and decision == "absent":
                with unittest.TestCase().assertRaises(actions.ActionError):
                    actions.process_request(context, rid, "confirm", previous)
            previous = form
            checked = actions.process_request(context, rid, "confirm", form)
            assert checked["success"] and checked["data"]["status"] == status
            assert "未调用 Forescout API" in checked["message"]
            assert not checked["api_calls"] and actions.request_logs(rid)[0]["action"] == "confirm"
            if status == "revoked":
                rid = actions.submit_request(context)["data"]["rid"]
        assert send.call_count == 4


def test_mac_demo_local_save_failure_never_resends():
    original = storage.log_request
    for persistent in (False, True):
        with mac_demo() as (context, rid), transport(reply(xml("Done"))) as send:
            def failing(*args):
                if persistent or args[4] == "success":
                    raise sqlite3.OperationalError("模拟日志写入失败")
                original(*args)

            with patch.object(storage, "log_request", side_effect=failing):
                result = actions.process_request(context, rid, "approve", {})
            state = "processing" if persistent else "unknown"
            assert not result["success"] and result["data"]["status"] == state
            assert result["api_calls"][0]["outcome"] == "success"
            assert actions.request_status(context, rid)["data"]["status"] == state
            assert [log["result"] for log in actions.request_logs(rid)] == ([] if persistent else ["unknown"])
            with unittest.TestCase().assertRaises(actions.ActionError):
                actions.process_request(context, rid, "approve", {})
            send.assert_called_once()


def test_mac_demo_log_details():
    for enabled in (True, False):
        with mac_demo(enabled) as (context, rid), transport(reply(xml("Added " + MAC))):
            result = actions.process_request(context, rid, "approve", {})
            assert MAC in result["api_calls"][0]["request"] and MAC in result["api_calls"][0]["response"]
            with storage.connection() as db:
                details, summary = db.execute("SELECT details, summary FROM api_logs").fetchone()
            assert bool(details) == enabled and MAC not in summary
            if enabled:
                assert MAC not in details and "FSAPI_OK" in details and "add_list_values" in details


ADDED = reply(xml("Successfully added values to the [1] lists."))
DELETED = reply(xml("Successfully deleted values from the [1] lists."))


def check_form(**overrides):
    form = dict(active_id="1", active_version="1", environment_id="1", version="1",
                server=SERVER, dexapi_account=ACCOUNT, dexapi_username=USER,
                dexapi_password="", check_lists="yes")
    form.update(overrides)
    return form


def begin_checks():
    result = actions.test_connection("dexapi", check_form())
    assert result["success"] and result["data"]["lists"] == list(config.DEMO_LISTS)
    return dict(active_id="1", active_version="1", check_id=result["data"]["check_id"], list_name=LIST)


def test_list_checks_require_current_saved_auth_and_order():
    with mac_demo(), transport(reply(xml()), reply(xml()), reply(b"", 401), reply(xml()),
                               reply(xml()), ADDED, DELETED) as send:
        for fields in (check_form(check_lists=""), check_form(dexapi_password="changed"), check_form()):
            data = actions.test_connection("dexapi", fields)["data"]
            assert not data.get("check_id")
            if fields["check_lists"]:
                assert data["check_notice"]
        old, step = begin_checks(), begin_checks()
        for bad in (old, dict(step, list_name=config.DEMO_LISTS[1]), dict(step, active_version="2"),
                    dict(step, mac=MAC), dict(step, server="other.invalid")):
            with unittest.TestCase().assertRaises(actions.ActionError):
                actions.check_list(bad)
        assert send.call_count == 5 and all(b"<LIST " not in x.args[4] for x in send.call_args_list)
        assert actions.check_list(step)["data"]["status"] == "available"
        with unittest.TestCase().assertRaises(actions.ActionError):
            actions.check_list(step)
        with patch.object(actions.time, "monotonic", return_value=float("inf")), \
                unittest.TestCase().assertRaises(actions.ActionError):
            actions.check_list(dict(step, list_name=config.DEMO_LISTS[1]))
        assert send.call_count == 7


def test_list_checks_match_targets_and_clear_pending():
    with mac_demo(details=True), transport(reply(xml()), *([ADDED, DELETED] * 4)) as send:
        step = begin_checks()
        macs = set()
        for name in config.DEMO_LISTS:
            result = actions.check_list(dict(step, list_name=name))
            check_safe(result)
            assert result["success"] and result["data"]["cleanup"] is None
            mac = None
            for call, verb in zip(result["api_calls"], ("add_list_values", "delete_list_values")):
                tree = ET.fromstring(call["request"])
                assert tree.find("TRANSACTION").get("TYPE") == verb
                assert tree.find(".//LIST").get("NAME") == name
                value = tree.findtext(".//VALUE")
                assert len(value) == 12 and int(value[:2], 16) & 3 == 2
                if mac is None:
                    mac = value
                assert value == mac
            macs.add(mac)
        with unittest.TestCase().assertRaises(actions.ActionError):
            actions.check_list(step)
        assert len(macs) == 4 and send.call_count == 9
        assert not actions.page_data()["pending_cleanups"]
        assert actions.page_data()["list_checks"] == dict.fromkeys(config.DEMO_LISTS, "available")
        with storage.connection() as db:
            details = str(db.execute("SELECT group_concat(details) FROM api_logs").fetchone()[0])
            assert "add_list_values" in details and not any(mac in details for mac in macs)


def test_list_checks_do_not_delete_on_uncertain_add_or_denial():
    for answer, expected in (
        (reply(xml("Unknown list", "FSAPI_BAD_REQUEST_DATA"), 400), "missing"),
        (reply(xml("Unknown list [Demo-Employee]", "FSAPI_BAD_REQUEST_DATA")), "missing"),
        (reply(xml("Unknown list Other", "FSAPI_BAD_REQUEST_DATA")), "failed"),
        (reply(xml("Unknown list", "FSAPI_BAD_REQUEST_DATA").replace(
            b"</FSAPI>", b'<LIST NAME="Other"/></FSAPI>')), "review"),
        (reply(xml("Unknown list", "FSAPI_BAD_PERMISSIONS")), "denied"),
        (reply(b"Forbidden", 403), "denied"),
        (reply(b"Not found", 404), "failed"),
        (reply(xml("Value already exists")), "exists"),
        (reply(xml("Done")), "review"),
        (reply(xml("Successfully added values to the [1] lists. No values inserted.")), "review"),
        (reply(xml("Added to [1] lists.").replace(b"</FSAPI>", b"<VALUE>other</VALUE></FSAPI>")), "review"),
        (reply(xml("")), "review"),
        (reply(b"", None, error="超时"), "review"),
        (reply(b"", None, sent=False, error="证书未信任"), "failed"),
    ):
        with mac_demo() as (ctx, rid), transport(reply(xml()), answer) as send:
            step = begin_checks()
            summary = actions.page_data()["active"]["dexapi_summary"]
            result = actions.check_list(step)
            assert not result["success"] and result["data"]["status"] == expected, expected
            assert send.call_count == 2 and len(result["api_calls"]) == 1
            page = actions.page_data()
            assert page["active"]["dexapi_summary"] == summary
            assert bool(page["pending_cleanups"]) == (expected == "review")
            if expected == "missing":
                with unittest.TestCase().assertRaises(actions.ActionError):
                    actions.submit_request(dict(ctx, mac="020000000002"))


def test_list_checks_cleanup_failure_and_confirmation():
    for error in (reply(b"Forbidden", 403), reply(xml("Done")), reply(b"", None), OSError("private")):
        with mac_demo(), transport(reply(xml()), ADDED, error) as send:
            step = begin_checks()
            result = actions.check_list(step)
            assert result["data"]["status"] == "review" and not result["success"]
            pending, = actions.page_data()["pending_cleanups"]
            assert result["data"]["cleanup"] == pending and pending["mac"] in str(result["api_calls"])
            assert "private" not in str(result)
            form = dict(active_id="1", active_version="1", log_id=str(pending["id"]), confirm="yes")
            for bad in (dict(form, confirm=""), dict(form, active_id="2"), dict(form, log_id="bad")):
                with unittest.TestCase().assertRaises(actions.ActionError):
                    actions.confirm_cleanup(bad)
            assert actions.confirm_cleanup(form)["success"]
            assert not actions.page_data()["pending_cleanups"]
            with unittest.TestCase().assertRaises(actions.ActionError):
                actions.confirm_cleanup(form)
            assert send.call_count == 3


def test_list_checks_interleaved_authentication():
    entered, release = threading.Event(), threading.Event()

    def late(*args):
        if not entered.is_set():
            entered.set()
            assert release.wait(5)
            return reply(xml())
        return reply(b"", 401)

    with mac_demo(), patch.object(security, "https_request", side_effect=late) as send, ThreadPoolExecutor(1) as pool:
        future = pool.submit(actions.test_connection, "dexapi", check_form())
        try:
            assert entered.wait(5)
            latest = actions.test_connection("dexapi", check_form())
            assert not latest["success"] and not latest["data"].get("check_id")
        finally:
            release.set()
        with unittest.TestCase().assertRaises(actions.ActionError):
            future.result()
        assert actions.page_data()["active"]["dexapi_summary"] == latest["message"]
        assert send.call_count == 2


def test_list_checks_hold_writer_but_not_database_during_both_calls():
    with mac_demo() as (ctx, rid), transport(reply(xml())):
        step = begin_checks()
        observed = []
        def guard(*args):
            with storage.connection(write=True) as db:
                pending, = storage.pending_cleanups(db, 1)
                assert pending["mac"] == ET.fromstring(args[4]).findtext(".//VALUE")
            with unittest.TestCase().assertRaises(actions.ActionError):
                actions.check_list(step)
            with unittest.TestCase().assertRaises(actions.ActionError):
                actions.process_request(ctx, rid, "approve", {})
            with unittest.TestCase().assertRaises(actions.ActionError):
                actions.confirm_cleanup(dict(ctx, confirm="yes", log_id=str(pending["id"])))
            with unittest.TestCase().assertRaises(actions.ActionError):
                actions.change_environment("disable", check_form())
            observed.append(pending)
            return ADDED if len(observed) == 1 else DELETED
        with patch.object(security, "https_request", side_effect=guard) as send:
            assert actions.check_list(step)["success"]
            assert send.call_count == 2 and observed[0] == observed[1]


def test_list_checks_storage_errors_preserve_targets():
    with mac_demo(), transport(reply(xml()), ADDED, DELETED) as send:
        step = begin_checks()
        with patch.object(storage, "begin_list_check", side_effect=sqlite3.OperationalError), \
                unittest.TestCase().assertRaises(sqlite3.Error):
            actions.check_list(step)
        assert send.call_count == 1 and not actions.page_data()["pending_cleanups"]
        with patch.object(storage, "finish_list_check", side_effect=sqlite3.OperationalError):
            result = actions.check_list(step)
        assert not result["success"] and result["data"]["stopped"]
        assert result["data"]["status"] == "review"
        assert actions.page_data()["pending_cleanups"] == [result["data"]["cleanup"]]
        with unittest.TestCase().assertRaises(actions.ActionError):
            actions.check_list(dict(step, list_name=config.DEMO_LISTS[1]))
        assert send.call_count == 3


if __name__ == "__main__":
    suite = unittest.TestSuite(unittest.FunctionTestCase(fn)
                               for name, fn in globals().items() if name.startswith("test_"))
    sys.exit(not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful())
