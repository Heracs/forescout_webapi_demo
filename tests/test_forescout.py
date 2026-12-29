# tests/test_forescout.py
import sys, os
import xml.etree.ElementTree as ET
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from fsc_web_demo.forescout import (
    webapi_login, webapi_lookup_mac, test_fsapi_auth, _build_fsapi_list_payload
)

def _load_env():
    env_file = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), ".forescout-test.env")
    if not os.path.exists(env_file):
        return {}
    env = {}
    with open(env_file) as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                env[k] = v
    return env

env = _load_env()

def test_build_fsapi_list_payload_escapes_xml_values():
    xml = _build_fsapi_list_payload("add_list_values", 'Employee & "A"', "00<bad>&01")
    root = ET.fromstring(xml)
    transaction = root.find(".//TRANSACTION")
    list_el = root.find(".//LIST")
    value_el = root.find(".//VALUE")
    assert transaction is not None and transaction.attrib["TYPE"] == "add_list_values"
    assert list_el is not None and list_el.attrib["NAME"] == 'Employee & "A"'
    assert value_el is not None and value_el.text == "00<bad>&01"
    print("test_build_fsapi_list_payload_escapes_xml_values PASSED")


def test_fsapi_auth_treats_unknown_test_list_as_reachable():
    old_post = __import__("fsc_web_demo.forescout", fromlist=["_https_post"]). _https_post
    import fsc_web_demo.forescout as forescout
    xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<FSAPI TYPE="response" API_VERSION="2.0">'
        '<STATUS><CODE>FSAPI_BAD_REQUEST_DATA</CODE>'
        '<MESSAGE>FSAPI/TRANSACTION/LISTS/LIST: Unknown list</MESSAGE></STATUS>'
        '</FSAPI>'
    ).encode("utf-8")
    try:
        forescout._https_post = lambda *args, **kwargs: (400, xml)
        result = test_fsapi_auth("192.0.2.10", "user", "password")
        assert result["success"] is True
        assert result["http_code"] == 400
    finally:
        forescout._https_post = old_post
    print("test_fsapi_auth_treats_unknown_test_list_as_reachable PASSED")


def _require_env():
    if not env:
        print("SKIP integration tests: .forescout-test.env not found")
        return False
    return True

def test_webapi_login_success():
    if not _require_env():
        return
    result = webapi_login(env["FORESCOUT_SERVER"], env["FORESCOUT_WEBAPI_USERNAME"], env["FORESCOUT_WEBAPI_PASSWORD"])
    assert result is not None, "login should succeed"
    assert "token" in result
    assert "logs" in result
    assert len(result["token"]) > 0
    assert isinstance(result["logs"], list)
    print("test_webapi_login_success PASSED")

def test_webapi_login_fail():
    if not _require_env():
        return
    result = webapi_login(env["FORESCOUT_SERVER"], "baduser", "badpass")
    assert result is None, "bad credentials should return None"
    print("test_webapi_login_fail PASSED")

def test_webapi_lookup_mac():
    if not _require_env():
        return
    test_mac = env.get("FORESCOUT_TEST_MAC", "").strip()
    if not test_mac:
        print("SKIP test_webapi_lookup_mac: FORESCOUT_TEST_MAC not set")
        return
    server = env["FORESCOUT_SERVER"]
    login_result = webapi_login(server, env["FORESCOUT_WEBAPI_USERNAME"], env["FORESCOUT_WEBAPI_PASSWORD"])
    assert login_result is not None, "login should succeed"
    info = webapi_lookup_mac(server, login_result["token"], test_mac)
    assert info is not None, "should get host info for known MAC"
    assert "mac" in info
    print("test_webapi_lookup_mac PASSED")

def test_fsapi_auth_test():
    if not _require_env():
        return
    result = test_fsapi_auth(env["FORESCOUT_SERVER"], env["FORESCOUT_DEX_USERNAME"], env["FORESCOUT_DEX_PASSWORD"])
    assert isinstance(result, dict)
    assert "log" in result
    assert "logs" in result
    assert "http_code" in result
    assert isinstance(result["logs"], list)
    print("test_fsapi_auth_test PASSED")

if __name__ == "__main__":
    test_build_fsapi_list_payload_escapes_xml_values()
    test_fsapi_auth_treats_unknown_test_list_as_reachable()
    test_webapi_login_success()
    test_webapi_login_fail()
    test_webapi_lookup_mac()
    test_fsapi_auth_test()
    print("All forescout tests PASSED")
