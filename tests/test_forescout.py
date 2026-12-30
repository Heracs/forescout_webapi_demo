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


def test_dex_checks_explicit_list_members_for_normal_and_test_writes():
    for operation, message in ((forescout.fsapi_add_list_value, "Added to [1] lists."),
                               (forescout.fsapi_delete_list_value, "Deleted from [1] lists.")):
        for member, outcome in (("02:00:00:AB:CD:EF", "success"), ("020000000001", "unknown"),
                                ("not-a-mac", "unknown")):
            root = ET.fromstring(xml(message))
            ET.SubElement(ET.SubElement(root, "LIST", NAME=LIST), "VALUE").text = member
            for probe in (False, True):
                with transport(reply(ET.tostring(root))):
                    result = operation(*DEX, LIST, MAC, probe=probe)
                assert result["success"] == (outcome == "success")
                assert result["api_calls"][0]["outcome"] == outcome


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


def test_dex_status_hides_credentials_embedded_in_urls():
    url = "https://demo+reader:test-marker@docs.invalid/page"
    for value in (url, quote_plus(url)):
        with transport(reply(xml("Check " + value))):
            result = forescout.test_fsapi_auth(*DEX)
        assert result["success"] and "test-marker" not in str(result)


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
        assert marker not in fields["copy_response"]
    assert quote_plus(PASSWORD) not in str(result)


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


def test_host_lookup_only_reports_matching_missing_endpoint():
    for message, missing in (
            ("Unable to find endpoint with MAC address '02:00:00:AB:CD:EF'", True),
            ("Unable to find endpoint with MAC address '020000000000'", False),
            ("Unable to find endpoint with IP address '192.168.1.100'", False),
            ("Not Found", False), (None, False)):
        with transport(reply(TOKEN), reply(json.dumps({"message": message}).encode(), 404)):
            result = forescout.webapi_host(*WEB, "mac", MAC)
        assert not result["success"]
        assert ("未找到" in result["message"]) == missing
        assert ("HTTP 404" in result["message"]) != missing
        check_safe(result)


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
    assert json.loads(result["api_calls"][1]["copy_response"]) == {"field_count": 1}
    for items in ([], [{"name": "ip"}]):
        with transport(reply(TOKEN), reply(json.dumps({"hostFields": items}).encode())):
            result = forescout.webapi_dex_fields(*WEB)
        assert result["success"] and result["data"]["properties"] == []


def test_field_discovery_allows_usernames_within_names_but_hides_exact_values():
    tags = ["Demo_Risk_Level", "Demo_Source", "Demo_Event"]
    rows = [dict(name="fsapi_" + tag, type="string", label=tag) for tag in tags]
    for username in ("api", "Demo"):
        items = rows + [dict(rows[0], name="fsapi_Hidden", label=username), dict(name=username)]
        body = json.dumps({"hostFields": items}).encode()
        for query in (forescout.webapi_dex_fields, forescout.test_webapi):
            with transport(reply(TOKEN), reply(body)):
                result = query(SERVER, username, PASSWORD)
            fields = result["api_calls"][-1]["fields"]
            assert fields[:3] == [row["name"] for row in rows] and username not in fields
            if query == forescout.webapi_dex_fields:
                assert [p["tag"] for p in result["data"]["properties"]] == tags


def test_host_lookup_ip_and_mac_selected_fields_and_safe_copy():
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


ADDED = reply(xml("Successfully added values to the [1] lists."))
DELETED = reply(xml("Successfully deleted values from the [1] lists."))


@contextmanager
def mac_demo():
    with tempfile.TemporaryDirectory() as tmp, patch.multiple(
            config, DB_DIR=tmp, DB_PATH=Path(tmp) / "demo.sqlite3"):
        storage.init_db()
        with storage.connection(write=True) as db:
            env_id = storage.save_environment(db, dict(name="模拟", server=SERVER,
                dexapi_account=ACCOUNT, dexapi_username=USER,
                dexapi_password=security.obfuscate(PASSWORD), cert_fingerprint=PIN))
            storage.set_active(db, env_id)
        form = dict(active_id=str(env_id), active_version="1", applicant=" 张三 ", department=" IT ",
                    list_name=LIST, mac="02:00:00:AB:CD:EF", purpose="  ")
        yield form


def request_logs(rid):
    with storage.connection() as db:
        rows = db.execute("SELECT * FROM api_logs WHERE environment_id=? AND request_id=? ORDER BY id DESC",
                          (storage.active_id(db), rid))
        return [dict(row) for row in rows]


def test_mac_demo_dex_only():
    markers = [MAC, "192.0.2.33", "private.invalid", "<b>unsafe</b>"]
    with mac_demo() as context, transport(reply(xml("Added " + " ".join(markers))), DELETED) as send:
        added = actions.submit_request(context)
        rid = added["data"]["rid"]
        assert added["success"] and added["data"]["status"] == "approved"
        assert send.call_count == 1
        removed = actions.process_request(context, rid, "revoke", {})
        assert removed["success"] and removed["data"]["status"] == "revoked"
        assert send.call_count == 2
        for result, sent, verb in zip((added, removed), send.call_args_list,
                                      ("add_list_values", "delete_list_values")):
            check_safe(result)
            row = result["data"]["request"]
            assert row["applicant"] == "张三" and row["department"] == "IT"
            assert row["purpose"] == "Demo测试" and row["current_action"] is None
            assert sent.args[:3] == (SERVER, "POST", forescout.DEX_PATH)
            assert sent.args[3]["Authorization"] == "Basic " + AUTH
            assert sent.args[6] == PIN
            call, = result["api_calls"]
            assert call["request"] == sent.args[4].decode() == forescout._build_fsapi_list_payload(verb, LIST, MAC)
            assert MAC in call["request"] and MAC not in call["copy_request"]
            assert "FSAPI_OK" in call["copy_response"]
            for marker in markers:
                assert marker not in str(request_logs(rid)) and marker not in call["copy_response"]


def test_mac_demo_write_in_progress():
    entered, release = threading.Event(), threading.Event()

    def waiting(*args):
        entered.set()
        assert release.wait(5)
        return reply(xml("Done"))

    with mac_demo() as context, patch.object(security, "https_request", side_effect=waiting) as send:
        for verb, target in (("approve", "approved"), ("revoke", "revoked")):
            entered.clear()
            release.clear()
            with ThreadPoolExecutor(1) as pool:
                result = (pool.submit(actions.submit_request, context) if verb == "approve" else
                          pool.submit(actions.process_request, context, rid, verb, {}))
                try:
                    assert entered.wait(5)
                    with storage.connection(write=True) as db:
                        row, = storage.get_requests(db, 1)
                        rid = row["id"]
                    state = actions.request_status(context, rid)["data"]
                    assert state["status"] == "processing" and state["request"]["current_action"] == verb
                    with unittest.TestCase().assertRaises(actions.ActionError) as error:
                        actions.process_request(context, rid, "revoke", {})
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
        with mac_demo() as context, transport(reply(xml("Value already exists", code))) as send:
            result = actions.submit_request(context)
            rid = result["data"]["rid"]
            assert not result["success"] and result["data"]["status"] == "api_failed"
            assert "已存在" in result["message"] and "已存在" in request_logs(rid)[0]["summary"]
            with unittest.TestCase().assertRaises(actions.ActionError):
                actions.process_request(context, rid, "revoke", {})
            send.assert_called_once()


def test_mac_demo_not_sent_and_denied():
    unsent = reply(b"", None, sent=False, error="证书未信任")
    with mac_demo() as context, transport(
            unsent, reply(xml("Done")), unsent, reply(b"", 403)) as send:
        for verb, status, outcome in (("approve", "api_failed", "not_executed"),
                                      ("approve", "approved", "success"),
                                      ("revoke", "approved", "not_executed"),
                                      ("revoke", "approved", "failed")):
            if verb == "approve":
                result = actions.submit_request(context)
                rid = result["data"]["rid"]
            else:
                result = actions.process_request(context, rid, "revoke", {})
            assert result["success"] == (outcome == "success") and result["data"]["status"] == status
            assert request_logs(rid)[0]["result"] == outcome
        assert send.call_count == 4


def test_mac_demo_lost_receipt_and_confirmation():
    timeout = reply(b"", None, error="请求超时")
    with mac_demo() as context, transport(timeout, timeout, reply(b"<"), timeout) as send:
        previous = {}
        for action, decision, status in (("approve", "present", "approved"),
                                         ("revoke", "present", "approved"),
                                         ("revoke", "absent", "revoked"),
                                         ("approve", "absent", "api_failed")):
            if action == "approve":
                result = actions.submit_request(context)
                rid = result["data"]["rid"]
            else:
                result = actions.process_request(context, rid, "revoke", {})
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
            assert not checked["api_calls"] and request_logs(rid)[0]["action"] == "confirm"
        assert send.call_count == 4


def test_mac_demo_local_save_failure_never_resends():
    original = storage.log_request
    for persistent in (False, True):
        with mac_demo() as context, transport(reply(xml("Done"))) as send:
            def failing(*args):
                if persistent or args[4] == "success":
                    raise sqlite3.OperationalError("模拟日志写入失败")
                original(*args)

            with patch.object(storage, "log_request", side_effect=failing):
                result = actions.submit_request(context)
            rid = result["data"]["rid"]
            state = "processing" if persistent else "unknown"
            assert not result["success"] and result["data"]["status"] == state
            assert result["api_calls"][0]["outcome"] == "success"
            assert actions.request_status(context, rid)["data"]["status"] == state
            assert [log["result"] for log in request_logs(rid)] == ([] if persistent else ["unknown"])
            with unittest.TestCase().assertRaises(actions.ActionError):
                actions.submit_request(context)
            send.assert_called_once()


def check_form(**overrides):
    form = dict(active_id="1", active_version="1", environment_id="1", version="1",
                server=SERVER, dexapi_account=ACCOUNT, dexapi_username=USER,
                dexapi_password="")
    form.update(overrides)
    return form


def test_list_checks_use_unsaved_credentials_without_touching_active_environment():
    # 新建或修改表单均使用本次输入的连接信息。未保存的清理异常仅随本次响应返回。
    for changes in (dict(environment_id="0", version="0"), {}):
        with mac_demo(), transport(reply(xml()), ADDED, reply(b"", 403), *([ADDED, DELETED] * 3)) as send:
            old = actions.page_data()
            form = check_form(server="new.invalid", dexapi_username="other-user", dexapi_password="new-key", **changes)
            result = actions.test_connection("dexapi", form)
            check_safe(result)
            assert result["success"] and not result["data"]["persisted"]
            assert [row["status"] for row in result["data"]["checks"]] == ["review"] + ["available"] * 3
            cleanup = result["data"]["checks"][0]["cleanup"]
            assert cleanup["list_name"] == LIST and cleanup["id"] is None
            assert cleanup["mac"] == ET.fromstring(send.call_args_list[1].args[4]).findtext(".//VALUE")
            assert send.call_count == 9
            for call in send.call_args_list:
                assert call.args[0] == "new.invalid" and call.args[-1] != PIN
                auth = call.args[3]["Authorization"]
                assert base64.b64decode(auth.split()[1]).decode() == f"other-user@{ACCOUNT}:new-key"
                assert auth not in str(result) and "new-key" not in str(result)
            assert old == actions.page_data()
            with storage.connection() as db:
                assert storage.get_environment(db, 1)["dexapi_password"] == security.obfuscate(PASSWORD)
                assert not db.execute("SELECT 1 FROM api_logs").fetchone()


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
        with mac_demo(), transport(reply(xml()), answer, *([ADDED, DELETED] * 3)) as send:
            result = actions.test_connection("dexapi", check_form())
            checks = result["data"]["checks"]
            assert result["success"] and checks[0]["status"] == expected, expected
            assert all(row["status"] == "available" for row in checks[1:])
            assert send.call_count == len(result["api_calls"]) == 8
            assert ET.fromstring(send.call_args_list[2].args[4]).find(".//LIST").get("NAME") == config.DEMO_LISTS[1]
            page = actions.page_data()
            assert page["active"]["dexapi_summary"] == result["message"]
            assert bool(page["pending_cleanups"]) == (expected == "review")


def test_list_checks_cleanup_failure_and_confirmation():
    for error in (reply(b"Forbidden", 403), reply(xml("Denied", "FSAPI_BAD_PERMISSIONS")),
                  reply(xml("Done"), 500), reply(b"<FSAPI>"), reply(b"", None), OSError("private")):
        with mac_demo(), transport(reply(xml()), ADDED, error, *([ADDED, DELETED] * 3)) as send:
            result = actions.test_connection("dexapi", check_form())
            failed = result["data"]["checks"][0]
            assert result["success"] and failed["status"] == "review"
            pending, = actions.page_data()["pending_cleanups"]
            assert failed["cleanup"] == pending and pending["mac"] in str(result["api_calls"])
            assert "private" not in str(result)
            form = dict(active_id="1", active_version="1", log_id=str(pending["id"]), confirm="yes")
            for bad in (dict(form, confirm=""), dict(form, active_id="2"), dict(form, log_id="bad")):
                with unittest.TestCase().assertRaises(actions.ActionError):
                    actions.confirm_cleanup(bad)
            assert actions.confirm_cleanup(form)["success"]
            assert not actions.page_data()["pending_cleanups"]
            with unittest.TestCase().assertRaises(actions.ActionError):
                actions.confirm_cleanup(form)
            assert send.call_count == 9


def test_list_checks_hold_writer_but_not_database():
    with mac_demo() as ctx:
        observed = []

        def guard(*args):
            with unittest.TestCase().assertRaises(actions.ActionError):
                actions.test_connection("dexapi", check_form())
            with unittest.TestCase().assertRaises(actions.ActionError):
                actions.submit_request(ctx)
            with unittest.TestCase().assertRaises(actions.ActionError):
                actions.change_environment("disable", check_form())
            if b"<LISTS />" in args[4]:
                return reply(xml())
            with storage.connection(write=True) as db:
                pending, = storage.pending_cleanups(db, 1)
                assert pending["mac"] == ET.fromstring(args[4]).findtext(".//VALUE")
            with unittest.TestCase().assertRaises(actions.ActionError):
                actions.confirm_cleanup(dict(ctx, confirm="yes", log_id=str(pending["id"])))
            observed.append(pending)
            return ADDED if len(observed) % 2 == 1 else DELETED

        with patch.object(security, "https_request", side_effect=guard) as send:
            result = actions.test_connection("dexapi", check_form())
            assert result["success"] and all(row["status"] == "available" for row in result["data"]["checks"])
            assert send.call_count == 9 and observed[::2] == observed[1::2]


def test_list_checks_storage_errors_preserve_targets():
    with mac_demo(), transport(reply(xml()), reply(xml()), *([ADDED, DELETED] * 4)) as send:
        with patch.object(storage, "begin_list_check", side_effect=sqlite3.OperationalError):
            result = actions.test_connection("dexapi", check_form())
        assert result["success"] and [c["status"] for c in result["data"]["checks"]] == ["failed"] * 4
        assert send.call_count == 1 and not actions.page_data()["pending_cleanups"]
        with patch.object(storage, "end_list_check", side_effect=sqlite3.OperationalError):
            result = actions.test_connection("dexapi", check_form())
        checks = result["data"]["checks"]
        assert result["success"] and [row["status"] for row in checks] == ["review"] * 4
        assert actions.page_data()["pending_cleanups"] == [row["cleanup"] for row in checks]
        assert send.call_count == 10


if __name__ == "__main__":
    from fsc_web_demo.i18n import use_language
    with use_language("zh-CN"):
        suite = unittest.TestSuite(unittest.FunctionTestCase(fn)
                                   for name, fn in globals().items() if name.startswith("test_"))
        sys.exit(not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful())
