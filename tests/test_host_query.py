"""隔离的单终端只读查询。使用合成的三类字段和替代传输。"""
import json
from unittest.mock import patch
from urllib.parse import quote_plus, urlencode

from test_forescout import (WEB, MAC, TOKEN, PIN, PASSWORD, USER, SERVER, reply, transport, check_safe)
from test_server import database, environment, post, request, saved_dex
from fsc_web_demo import config, forescout, host_query, security, storage


API = "/api/scenario/host-query"
IP = "192.168.1.100"
HEADERS = {"X-Environment-Id": "1", "X-Environment-Version": "1"}


def query(address=IP, expected=200):
    return post(API, urlencode({"address": address}).encode(), expected, **HEADERS)


def web_only():
    form = dict(environment(), dexapi_account="", dexapi_username="", dexapi_password="",
                webapi_username=USER, webapi_password=PASSWORD)
    post("/setup/save", urlencode(form).encode())


def host_reply(**host):
    return reply(json.dumps(dict(host=host)).encode())


def test_detail_end_to_end_no_catalog_or_dex_no_persistence():
    fields = dict(online=dict(value="false", timestamp=1717000000),
                  os_details_classification=dict(value=dict(flavor="Windows", arch="64-bit")),
                  comp_application=[dict(timestamp=1717000001, value=dict(app_name="应用", app_version="1"))],
                  service_installed=[dict(timestamp=1717000002, value="服务" + str(n)) for n in range(225)],
                  **{"in-group": [dict(value="A")], "fsapi_Demo_Risk_Level": dict(value="HIGH")})
    response = host_reply(id=9007199254740993, ip=IP, mac=MAC, ipv6=[], fields=fields)
    with database(), transport(reply(TOKEN), response) as send:
        web_only()
        with storage.connection() as db:
            before = list(db.iterdump())
        result = query("  " + IP + " ")
        assert result["success"] and result["data"] == dict(tags=config.DEMO_TAGS)
        check_safe(result)
        login, call = result["api_calls"]
        assert login["path"] == "/api/login"
        assert json.loads(call["response"]) == json.loads(response["body"])
        assert '"id": 9007199254740993' in call["pretty_response"]
        assert json.loads(call["pretty_response"]) == json.loads(response["body"])
        assert call["size_bytes"] == len(response["body"]) > config.PREVIEW_LIMIT
        sent_login, sent_get = send.call_args_list
        assert sent_login.args[1:3] == ("POST", "/api/login")
        assert sent_get.args == (SERVER, "GET", "/api/hosts/ip/" + IP,
                                 {"Accept": "application/hal+json", "Authorization": TOKEN.decode()},
                                 None, config.QUERY_TIMEOUT, "")
        with storage.connection() as db:
            assert list(db.iterdump()) == before


def test_detail_from_list_checks_mac_without_an_extra_request():
    body = urlencode(dict(address=IP, expected_mac=MAC)).encode()
    with database():
        web_only()
        for mac in ("02:00:00:AB:CD:EF", None, ""):
            with transport(reply(TOKEN), host_reply(ip=IP, mac=mac)) as send:
                assert post(API, body, **HEADERS)["success"]
                assert send.call_count == 2 and send.call_args.args[2] == "/api/hosts/ip/" + IP
        for lang, prompt in (("zh-CN", "重新查询"), ("en", "Run the search again")):
            with transport(reply(TOKEN), host_reply(ip=IP, mac="020000000002")) as send:
                result = post(API, body, Cookie="fsc_lang=" + lang, **HEADERS)
                assert not result["success"] and prompt in result["message"]
                assert not result["api_calls"][-1]["response"] and not result["data"]
                assert send.call_count == 2 and "020000000002" not in str(result)
        with transport() as send:
            for address, expected in ((IP, "invalid"), (MAC, MAC)):
                post(API, urlencode(dict(address=address, expected_mac=expected)).encode(), 400, **HEADERS)
            send.assert_not_called()


def test_detail_mac_formats_without_ip_and_custom_tags():
    inputs = [MAC, "02:00:00:AB:CD:EF", "02-00-00-ab-cd-ef", "0200.00ab.cdef"]
    actual = "02:00:00:AB:CD:EF"
    tags = dict(risk="TestRisk", threat="", source="TestSource")
    with database():
        web_only()
        with storage.connection(write=True) as db:
            storage.set_event_mapping(db, 1, tags)
        for value in inputs:
            with transport(reply(TOKEN), host_reply(mac=actual)) as send:
                result = query(value)
                assert result["success"] and result["data"]["tags"] == tags
                assert send.call_args.args[2] == "/api/hosts/mac/" + MAC
                assert json.loads(result["api_calls"][-1]["response"]) == dict(host=dict(mac=actual))


def test_detail_configuration_and_request_boundaries():
    with database(), transport() as send:
        assert request(API, method="GET")[0] == 404
        body = urlencode({"address": IP}).encode()
        post(API, body, 400, **{"X-Environment-Id": "0", "X-Environment-Version": "0"})
        saved_dex()
        assert "Web API" in query(expected=400)["message"]
        for invalid in ("", "  ", "not an address", "192.168.1.999", "127.0.0.1", "000000000000",
                        "ff:ff:ff:ff:ff:ff", "01:02:03:04:05:06", MAC + "?fields=ip", IP + "/x"):
            query(invalid, 400)
        for extra in (b"&server=other.invalid", b"&fields=ip", b"&address=000000000000"):
            post(API, body + extra, 400, **HEADERS)
        post(API, body, 409)
        post(API, body, 409, **dict(HEADERS, **{"X-Environment-Version": "2"}))
        post(API, body, 403, Origin="https://other.invalid", **HEADERS)
        for kind, value in (("ip", MAC), ("mac", IP), ("invalid", IP)):
            assert not host_query.webapi_host_detail(*WEB, kind, value)["success"]
        send.assert_not_called()


def test_detail_malformed_or_mismatched_reply_is_not_shown():
    for invalid in (host_reply(ip="192.168.1.101"), host_reply(mac=MAC),
                    host_reply(ip=IP, fields=[]), reply(b"not json"), reply(b'{"host":[] }'),
                    reply(b'{"host":{"ip":"192.168.1.100","ip":"192.168.1.100"}}'),
                    host_reply(ip=IP, fields=dict(bad=dict(value=float("nan"))))):
        with transport(reply(TOKEN), invalid):
            result = host_query.webapi_host_detail(*WEB, "ip", IP)
            assert not result["success"] and not result["api_calls"][-1]["response"]
    for identity in ("020000abcdef00", "020000000002", None):
        with transport(reply(TOKEN), host_reply(mac=identity)):
            result = host_query.webapi_host_detail(*WEB, "mac", MAC)
            assert not result["success"] and not result["api_calls"][-1]["response"]


def test_detail_safe_response_and_copy():
    fields = dict(user=dict(value="demo-person"), nbthost=dict(value="demo-device"),
                  authorization=dict(value="other-credential"), cookie="OTHER_SESSION",
                  outer=[dict(value=dict(api_key="key-data", password="pass-data", sample=TOKEN.decode()))],
                  echoes=[dict(value=v) for v in (USER, PASSWORD, quote_plus(PASSWORD), "Bearer FAKE",
                                                   security.obfuscate(PASSWORD), "Basic FAKE")])
    obj = dict(host=dict(id=123, ip=IP, mac=MAC, fields=fields), links=[dict(href="https://other.invalid")])
    with transport(reply(TOKEN), reply(json.dumps(obj).encode())) as send:
        result = host_query.webapi_host_detail(*WEB, "ip", IP, PIN)
        assert all(c.args[-1] == PIN for c in send.call_args_list)
    check_safe(result)
    call = result["api_calls"][-1]
    assert result["success"] and "demo-person" in call["response"]
    for text in ("other-credential", "OTHER_SESSION", "key-data", "pass-data", quote_plus(PASSWORD),
                 "FAKE", "other.invalid"):
        assert text not in call["response"]
    shared = forescout.share_call(call)
    assert shared["path"] == "/api/hosts/ip/***" and forescout.share_call(shared) == shared
    assert call["copy_request"] == shared["request"] == "GET /api/hosts/ip/***"
    assert call["copy_response"] == shared["response"]
    assert json.loads(shared["response"]) == {"path": "/api/hosts/ip/***", "field_count": 4}
    assert all(s not in json.dumps(shared) for s in (IP, MAC, "demo-person", "demo-device", "nbthost"))


def test_detail_short_account_names_do_not_remove_host_structure():
    fields = dict(user=dict(value="demo-user"), agent_is_admin=dict(value="true"),
                  comp_application=[dict(value=dict(app_user="name", app_version="1.2"))])
    for username, password in (("admin", "a"), ("user", "mac"), ("web", "value"), ("a", "p")):
        with transport(reply(TOKEN), host_reply(ip=IP, mac=MAC, fields=fields)):
            result = host_query.webapi_host_detail(SERVER, username, password, "ip", IP)
            assert result["success"]
            assert json.loads(result["api_calls"][-1]["response"])["host"] == dict(ip=IP, mac=MAC, fields=fields)


def test_detail_service_account_preserves_service_fields_and_masks_uri_credentials():
    fields = dict(service=[dict(value="Credential Manager")], service_installed=[dict(value="Windows Update")],
                  http_uri=dict(value="/demo?pwd=abc42"), notes=dict(value="api_key%3Dopaque-value"),
                  nested=dict(value=dict(pwd="do-not-share", app_name="Editor")),
                  description=dict(value="Link https://guest:sample-marker@example.invalid/page"))
    with transport(reply(TOKEN), host_reply(ip=IP, fields=fields)):
        result = host_query.webapi_host_detail(SERVER, "service", "abc42", "ip", IP)
    text = result["api_calls"][-1]["response"]
    shown = json.loads(text)["host"]["fields"]
    assert shown["service"] == fields["service"] and shown["service_installed"] == fields["service_installed"]
    assert "Editor" in text and not any(s in text for s in ("abc42", "opaque-value", "do-not-share"))
    assert "sample-marker" not in str(result)


def test_detail_authentication_permissions_not_found_and_limits():
    with transport(reply(b"do not echo", status=401)) as send:
        assert not host_query.webapi_host_detail(*WEB, "mac", MAC)["success"]
        send.assert_called_once()
    missing = json.dumps(dict(message=f"Unable to find endpoint with IP address '{IP}'")).encode()
    for failure, text in ((reply(missing, status=404), "未找到"),
                          (reply(b"private", status=404), "HTTP 404"),
                          (reply(b"private", status=403), "权限"),
                          (reply(b"private", status=500), "500"),
                          (reply(b"private", status=None, error="请求超时。"), "超时"),
                          (reply(b"private", too_large=True), "上限")):
        with transport(reply(TOKEN), failure) as send:
            result = host_query.webapi_host_detail(*WEB, "ip", IP)
            assert not result["success"] and text in result["message"] and "private" not in str(result)
            assert send.call_count == 2


def test_detail_environment_changed_during_lookup_discards_result():
    def respond(server, method, *args):
        if method == "POST":
            return reply(TOKEN)
        with storage.connection(write=True) as db:
            storage.save_environment(db, dict(id=1, version=2))
        return host_reply(ip=IP)

    with database(), patch.object(security, "https_request", side_effect=respond):
        web_only()
        result = query(expected=409)
        assert IP not in str(result) and not result["api_calls"] and not result["data"]
