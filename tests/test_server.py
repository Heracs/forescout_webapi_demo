import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from email.message import Message
from io import BytesIO

import fsc_web_demo.server as server


class DummyHandler:
    def __init__(self):
        self.response = None

    def _json(self, data):
        self.response = data


def _fail(*args, **kwargs):
    raise AssertionError("unexpected external call")


def _parse_form(body: bytes, content_type: str):
    headers = Message()
    headers["Content-Length"] = str(len(body))
    headers["Content-Type"] = content_type
    handler = DummyHandler()
    handler.headers = headers
    handler.rfile = BytesIO(body)
    return server.FSCRequestHandler._parse_form(handler)


def test_parse_form_urlencoded_body():
    form = _parse_form(
        "server=192.0.2.10&webapi_username=demo_user".encode("utf-8"),
        "application/x-www-form-urlencoded",
    )
    assert form == {
        "server": "192.0.2.10",
        "webapi_username": "demo_user",
    }
    print("test_parse_form_urlencoded_body PASSED")


def test_parse_form_multipart_formdata_body():
    boundary = "----WebKitFormBoundaryTest"
    body = (
        f"--{boundary}\r\n"
        'Content-Disposition: form-data; name="server"\r\n\r\n'
        "192.0.2.10\r\n"
        f"--{boundary}\r\n"
        'Content-Disposition: form-data; name="webapi_username"\r\n\r\n'
        "demo_user\r\n"
        f"--{boundary}\r\n"
        'Content-Disposition: form-data; name="purpose"\r\n\r\n'
        "Demo测试\r\n"
        f"--{boundary}--\r\n"
    ).encode("utf-8")
    form = _parse_form(body, f"multipart/form-data; boundary={boundary}")
    assert form == {
        "server": "192.0.2.10",
        "webapi_username": "demo_user",
        "purpose": "Demo测试",
    }
    print("test_parse_form_multipart_formdata_body PASSED")


def test_approve_requires_pending_status():
    old_get_request = server.get_request_by_id
    old_login = server.webapi_login
    old_fsapi = server.fsapi_add_list_value
    try:
        server.get_request_by_id = lambda rid: {"id": rid, "status": "approved"}
        server.webapi_login = _fail
        server.fsapi_add_list_value = _fail
        handler = DummyHandler()
        server.FSCRequestHandler._api_mac_list_approve(
            handler, "/api/scenario/mac-list/7/approve")
        assert handler.response["success"] is False
        assert "pending" in handler.response["logs"][0]["message"]
    finally:
        server.get_request_by_id = old_get_request
        server.webapi_login = old_login
        server.fsapi_add_list_value = old_fsapi
    print("test_approve_requires_pending_status PASSED")


def test_reject_requires_pending_status():
    old_get_request = server.get_request_by_id
    old_update = server.update_request_status
    try:
        server.get_request_by_id = lambda rid: {"id": rid, "status": "approved"}
        server.update_request_status = _fail
        handler = DummyHandler()
        server.FSCRequestHandler._api_mac_list_reject(
            handler, "/api/scenario/mac-list/7/reject")
        assert handler.response["success"] is False
        assert "pending" in handler.response["logs"][0]["message"]
    finally:
        server.get_request_by_id = old_get_request
        server.update_request_status = old_update
    print("test_reject_requires_pending_status PASSED")


def test_revoke_requires_approved_status():
    old_get_request = server.get_request_by_id
    old_fsapi = server.fsapi_delete_list_value
    try:
        server.get_request_by_id = lambda rid: {"id": rid, "status": "pending"}
        server.fsapi_delete_list_value = _fail
        handler = DummyHandler()
        server.FSCRequestHandler._api_mac_list_revoke(
            handler, "/api/scenario/mac-list/7/revoke")
        assert handler.response["success"] is False
        assert "approved" in handler.response["logs"][0]["message"]
    finally:
        server.get_request_by_id = old_get_request
        server.fsapi_delete_list_value = old_fsapi
    print("test_revoke_requires_approved_status PASSED")


if __name__ == "__main__":
    test_parse_form_urlencoded_body()
    test_parse_form_multipart_formdata_body()
    test_approve_requires_pending_status()
    test_reject_requires_pending_status()
    test_revoke_requires_approved_status()
    print("All server tests PASSED")
