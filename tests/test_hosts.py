"""离线复现 DEX Hosts 回执，只替换 HTTPS 传输。"""
import xml.etree.ElementTree as ET

from test_forescout import AUTH, DEX, PIN, SERVER, check_safe, reply, transport, xml
from fsc_web_demo import forescout, hosts


IP = "192.0.2.100"
EVENT = {"Demo_Risk_Level": "HIGH", "Demo_Threat_Type": "恶意 <C2> & 扫描", "Demo_Event_Source": "NDR"}
TAGS = tuple(EVENT)


def receipt(message, code="FSAPI_OK", status=200):
    body = xml(message, code).replace(b"<FSAPI ", b'<FSAPI API_VERSION="1.0" ')
    return reply(body, status)


UPDATED = receipt(f"Successfully updated [3] properties for host [ip={IP}]")
DELETED = receipt(f"Successfully deleted 1 properties for [ip={IP}]")


def check_request(sent, preview, call, action):
    server, verb, path, headers, payload, timeout, pin = sent.args
    assert (server, verb, path, timeout, pin) == (SERVER, "POST", "/fsapi/niCore/Hosts", 20, PIN)
    assert headers["Authorization"] == "Basic " + AUTH
    assert headers["Content-Type"] == "application/xml"
    assert not preview["sent"] and preview["outcome"] == "preview"
    assert preview["request"] == call["request"] == payload.decode()
    root = ET.fromstring(payload)
    assert root.attrib == {"TYPE": "request", "API_VERSION": "1.0"}
    tx, = root.findall("TRANSACTION")
    assert tx.get("TYPE") == action and tx.find("HOST_KEY").attrib == {"NAME": "ip", "VALUE": IP}
    for item in (preview, call):
        shared = forescout.share_call(item)
        assert shared == forescout.share_call(shared)
        assert shared["request"] == item["copy_request"] and action in shared["request"]
        assert shared["response"] == item["copy_response"]
        for marker in (IP, *TAGS, "HIGH", "NDR", "恶意"):
            assert marker not in str(shared)
    assert "FSAPI_OK" in call["copy_response"]
    return tx


def test_hosts_update_multiple_in_one_xml():
    with transport(UPDATED) as send:
        preview = hosts.preview(IP, properties=EVENT)
        send.assert_not_called()
        result = hosts.update(*DEX, IP, EVENT, PIN)
    send.assert_called_once()
    assert result["success"] and result["data"]["requested_count"] == result["data"]["reported_count"] == 3
    check_safe(result)
    call, = result["api_calls"]
    tx = check_request(send.call_args, preview["api_calls"][0], call, "update")
    assert tx.find("OPTIONS").get("CREATE_NEW_HOST") == "false"
    props = tx.findall("PROPERTIES/PROPERTY")
    assert len(props) == 3 and {p.get("NAME"): p.findtext("VALUE") for p in props} == EVENT
    assert all(len(p) == 1 for p in props)


def test_hosts_single_update_accepts_documented_and_observed_counts():
    for message, count in ((f"Successfully updated 1 properties for host ip={IP}", 1),
                           (f"Successfully updated [1] properties for host [ip={IP}]", 1),
                           ("", None)):
        with transport(receipt(message)) as send:
            result = hosts.update(*DEX, IP, {TAGS[0]: "LOW"})
        send.assert_called_once()
        assert result["success"] and result["data"]["reported_count"] == count


def test_hosts_clear_sends_one_delete_per_tag():
    # 实机多属性 delete 虽报告全部成功，实际只清除了最后一项。
    with transport(DELETED, DELETED, DELETED) as send:
        preview = hosts.preview(IP, tags=TAGS)
        send.assert_not_called()
        result = hosts.clear(*DEX, IP, TAGS, PIN)
    check_safe(result)
    assert result["success"] and send.call_count == len(result["api_calls"]) == len(preview["api_calls"]) == 3
    assert result["data"]["requested_count"] == result["data"]["reported_count"] == 3
    for i, tag in enumerate(TAGS):
        tx = check_request(send.call_args_list[i], preview["api_calls"][i], result["api_calls"][i], "delete")
        prop, = tx.findall("PROPERTIES/PROPERTY")
        assert prop.attrib == {"NAME": tag} and not len(prop)
        assert tx.find("OPTIONS") is None and tx.find(".//VALUE") is None


def test_hosts_clear_stops_on_uncertain_or_failed_second_delete():
    for response, outcome in (
            (receipt("Denied", "FSAPI_BAD_PERMISSIONS", 403), "failed"),
            (reply(b"", None, error="请求超时"), "unknown"),
            (receipt(f"Successfully deleted 3 properties for [ip={IP}]"), "unknown"),
            (receipt(f"Successfully updated [1] properties for host [ip={IP}]"), "unknown")):
        with transport(DELETED, response) as send:
            result = hosts.clear(*DEX, IP, list(TAGS))
        assert not result["success"] and send.call_count == 2
        assert "1/3" in result["message"] and result["data"]["reported_count"] is None
        assert [c["outcome"] for c in result["api_calls"]] == ["success", outcome]


def test_hosts_conflicting_results_are_not_accepted_or_retried():
    for response in (
            receipt(f"Successfully updated [2] properties for host [ip={IP}]"),
            receipt("Successfully updated [3] properties for host [ip=192.0.2.101]"),
            receipt(f"Successfully updated 3 properties for new host ip={IP}"),
            receipt(f"Successfully deleted 3 properties for [ip={IP}]"),
            reply(UPDATED["body"].replace(b"</FSAPI>", b'<HOST_KEY NAME="ip" VALUE="192.0.2.101"/></FSAPI>')),
            reply(UPDATED["body"][:-5]), reply(UPDATED["body"], too_large=True),
            reply(UPDATED["body"].replace(b"</FSAPI>", b"<STATUS><CODE>FSAPI_OK</CODE></STATUS></FSAPI>"))):
        with transport(response) as send:
            result = hosts.update(*DEX, IP, EVENT)
        send.assert_called_once()
        assert not result["success"] and result["api_calls"][0]["outcome"] == "unknown"


def test_hosts_rejected_or_unsent_update():
    for answer, outcome in ((reply(b"", None, sent=False, error="证书未信任"), "not_executed"),
                            (receipt("Authorization: Basic " + AUTH, "FSAPI_BAD_REQUEST_DATA"), "failed")):
        with transport(answer) as send:
            result = hosts.update(*DEX, IP, EVENT)
        send.assert_called_once()
        check_safe(result)
        assert not result["success"] and result["api_calls"][0]["outcome"] == outcome


def test_hosts_validate_all_inputs_before_any_send():
    with transport() as send:
        for bad in ([], [TAGS[0], TAGS[0]], [TAGS[0], "bad tag"], [*TAGS, "extra"], "risk"):
            result = hosts.clear(*DEX, IP, bad)
            assert not result["success"] and not result["api_calls"]
        for ip, properties in (("::1", EVENT), ("0.0.0.0", EVENT), (IP, {}), (IP, {"risk": ""}),
                               (IP, dict(EVENT, extra="value")), (IP, {"risk": "high\x00"})):
            result = hosts.update(*DEX, ip, properties)
            assert not result["success"] and not result["api_calls"]
        assert not hosts.preview(IP, tags=TAGS, properties=EVENT)["success"]
        assert not hosts.preview(IP)["success"]
        send.assert_not_called()
