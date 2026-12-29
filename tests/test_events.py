"""安全事件路由。使用临时业务库、内存 HTTP 和模拟的 Forescout 应答。"""
import json
import xml.etree.ElementTree as ET
from urllib.parse import urlencode

from test_server import database, environment, post, request, response, saved_dex
from test_hosts import IP, UPDATED, DELETED, receipt
from test_forescout import MAC, TOKEN, transport
from fsc_web_demo import actions, storage


PAGE = "/demo/security-event"
API = "/api/scenario/security-event/"
MAPPING = dict(risk="Demo_Risk_Level", threat="Demo_Threat_Type", source="Demo_Event_Source")
TARGET = dict(kind="ip", address=IP)
EVENT = dict(TARGET, level="HIGH", threat="C2 Communication", source="NDR")


def event(action, form=None, expected=200, version=2):
    headers = {"X-Environment-Id": "1", "X-Environment-Version": str(version)}
    return post(API + action, urlencode(form or {}).encode(), expected, **headers)


def setup(mapping=MAPPING, **changes):
    post("/setup/save", urlencode(dict(environment(), **changes)).encode())
    saved = event("mapping", mapping, version=1)
    assert saved["success"] and saved["data"]["version"] == 2


def host(ip=IP):
    values = {"fsapi_Demo_Risk_Level": {"value": "HIGH"}}
    return response(json.dumps({"host": dict(ip=ip, mac=MAC, fields=values)}).encode())


def test_event_page_and_mapping_lifecycle():
    with database(), transport() as send:
        assert "未完成初始化配置" in request(PAGE, method="GET")[2].decode()
        setup()
        assert PAGE.encode() in request("/setup", method="GET")[2]
        status, _, content = request(PAGE, method="GET")
        assert status == 200
        for text in ("上报风险", "清除风险", "查询终端属性", "C2 Communication", "HIGH", "NDR", *MAPPING.values()):
            assert text in content.decode(), text
        event("update", dict(EVENT, confirm="yes"), 409, version=1)
        post("/setup/save", urlencode(environment("乙", 1, 2)).encode())
        assert not actions.page_data()["mapping"]
        event("clear", dict(TARGET, confirm="yes"), 409)
        switch = dict(active_id=2, active_version=1, environment_id=1, version=2)
        post("/setup/switch", urlencode(switch).encode())
        assert actions.page_data()["mapping"] == MAPPING
        change = dict(environment(active_id=1, active_version=3), server="other.invalid",
                      environment_id=1, version=3)
        post("/setup/save", urlencode(change).encode())
        assert not actions.page_data()["mapping"]
        event("mapping", MAPPING, version=4)
        delete = dict(active_id=1, active_version=5, environment_id=1, version=5, confirm="yes")
        post("/setup/delete", urlencode(delete).encode())
        with storage.connection() as db:
            assert not db.execute("SELECT 1 FROM settings WHERE value LIKE '%Demo_Risk_Level%'").fetchone()
        send.assert_not_called()


def test_event_rejects_missing_mapping_credentials_and_confirmation():
    single = receipt(f"Successfully updated [1] properties for host [ip={IP}]")
    with database(), transport(single) as send:
        saved_dex()
        post(API + "fields", expected=409)
        for invalid in (dict(risk=""), dict(risk="bad,tag"), dict(risk="risk", source="risk")):
            event("mapping", invalid, 400, version=1)
        event("update", dict(EVENT, confirm="yes"), 400, version=1)
        event("mapping", dict(risk=MAPPING["risk"]), version=1)
        event("fields", expected=400)
        event("query", TARGET, 400)
        event("update", EVENT, 400)
        event("clear", TARGET, 400)
        event("update", dict(EVENT, level="UNKNOWN", confirm="yes"), 400)
        event("update", dict(EVENT, server="other.invalid", confirm="yes"), 400)
        event("clear", dict(TARGET, risk="Other_Tag", confirm="yes"), 400)
        send.assert_not_called()
        assert event("update", dict(EVENT, confirm="yes"))["success"]
        send.assert_called_once()
        prop, = ET.fromstring(send.call_args.args[4]).findall(".//PROPERTY")
        assert prop.get("NAME") == MAPPING["risk"] and prop.findtext("VALUE") == "HIGH"


def test_event_web_only_can_read_but_not_write():
    with database(), transport(response(TOKEN), host()) as send:
        setup(dexapi_account="", dexapi_username="", dexapi_password="")
        event("update", dict(EVENT, confirm="yes"), 400)
        event("clear", dict(TARGET, confirm="yes"), 400)
        send.assert_not_called()
        assert event("query", TARGET)["success"] and send.call_count == 2


def test_event_preview_update_and_clear():
    with database(), transport(UPDATED, DELETED, DELETED, DELETED) as send:
        setup(save_details="yes")
        previews = [event("preview-update", EVENT), event("preview-clear", TARGET)]
        send.assert_not_called()
        for preview, action, form in zip(previews, ("update", "clear"), (EVENT, TARGET)):
            result = event(action, dict(form, confirm="yes"))
            assert result["success"] and preview["data"]["preview"]
            assert [c["request"] for c in preview["api_calls"]] == [c["request"] for c in result["api_calls"]]
        assert send.call_count == 4
        xml = [ET.fromstring(c.args[4]) for c in send.call_args_list]
        assert {p.get("NAME"): p.findtext("VALUE") for p in xml[0].findall(".//PROPERTY")} == {
            MAPPING["risk"]: EVENT["level"], MAPPING["threat"]: EVENT["threat"], MAPPING["source"]: EVENT["source"]}
        assert [[p.get("NAME") for p in tx.findall(".//PROPERTY")] for tx in xml[1:]] == [
            [tag] for tag in MAPPING.values()]
        with storage.connection() as db:
            logs = db.execute("SELECT summary,details FROM api_logs").fetchall()
            archived = str([tuple(row) for row in logs])
            assert "FSAPI_OK" in archived
            assert not any(s in archived for s in (IP, "sample-dex", EVENT["threat"], *MAPPING.values()))


def test_event_clear_stops_on_partial_failure():
    with database(), transport(DELETED, response(b"", 403)) as send:
        setup()
        result = event("clear", dict(TARGET, confirm="yes"))
        assert not result["success"] and send.call_count == 2
        assert [c["outcome"] for c in result["api_calls"]] == ["success", "failed"]


def test_event_discovery_and_readback_by_ip_or_mac():
    catalog = dict(hostFields=[dict(name="fsapi_Demo_Risk_Level", label="Risk", type="string")])
    login = response(TOKEN)
    with database(), transport(login, response(json.dumps(catalog).encode()), login, host(), login, host()) as send:
        setup()
        prop, = event("fields")["data"]["properties"]
        assert prop["tag"] == MAPPING["risk"]
        for target in (TARGET, dict(kind="mac", address=MAC, expected_ip=IP)):
            result = event("query", target)
            assert result["success"] and result["data"]["values"] == {MAPPING["risk"]: "HIGH"}
            path = send.call_args.args[2]
            assert path.startswith("/api/hosts/" + target["kind"] + "/" + target["address"] + "?fields=")
            assert all("fsapi_" + tag in path for tag in MAPPING.values())
        assert send.call_count == 6


def test_event_mac_requires_recheck_before_writing():
    login = response(TOKEN)
    target = dict(kind="mac", address=MAC)
    with database(), transport(login, host(), login, host("192.0.2.101"), login, host(), UPDATED) as send:
        setup()
        located = event("locate", target)["data"]["ip"]
        assert located == IP
        form = dict(EVENT, **target)
        event("update", dict(form, confirm="yes"), 400)
        form["expected_ip"] = located
        assert event("preview-update", form)["success"] and send.call_count == 2
        changed = event("clear", dict(target, expected_ip=located, confirm="yes"))
        assert not changed["success"] and send.call_count == 4
        assert all(c.args[2].startswith("/api/") for c in send.call_args_list)
        result = event("update", dict(form, confirm="yes"))
        assert result["success"] and [c["api"] for c in result["api_calls"]] == ["Web API", "Web API", "DEX"]
        assert ET.fromstring(send.call_args.args[4]).find(".//HOST_KEY").get("VALUE") == IP
