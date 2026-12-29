# fsc_web_demo/forescout.py
"""Forescout Web API 与 DEX FSAPI 调用"""
from __future__ import annotations
import ssl
import base64
import json
import urllib.request
import urllib.error
import urllib.parse
import xml.etree.ElementTree as ET
from xml.sax.saxutils import escape, quoteattr
from datetime import datetime

from .config import HTTP_TIMEOUT
from .security import mask_password, mask_basic_auth, mask_jwt

_TLS_CONTEXT = ssl.create_default_context()
_TLS_CONTEXT.check_hostname = False
_TLS_CONTEXT.verify_mode = ssl.CERT_NONE


def _now_str():
    """当前时间字符串 HH:MM:SS"""
    return datetime.now().strftime("%H:%M:%S")


def _https_post(url: str, data: bytes, headers: dict, timeout: int = HTTP_TIMEOUT) -> tuple:
    """发送 HTTPS POST 请求，返回 (http_code, response_body_bytes)。"""
    req = urllib.request.Request(url, data=data, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=_TLS_CONTEXT) as resp:
            return (resp.status, resp.read())
    except urllib.error.HTTPError as e:
        return (e.code, e.read())
    except (urllib.error.URLError, OSError, ValueError) as e:
        return (-1, str(e).encode())


def _https_get(url: str, headers: dict, timeout: int = HTTP_TIMEOUT) -> tuple:
    """发送 HTTPS GET 请求，返回 (http_code, response_body_bytes)。"""
    req = urllib.request.Request(url, headers=headers, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=_TLS_CONTEXT) as resp:
            return (resp.status, resp.read())
    except urllib.error.HTTPError as e:
        return (e.code, e.read())
    except (urllib.error.URLError, OSError, ValueError) as e:
        return (-1, str(e).encode())


def _parse_fsapi_status(xml_text: str) -> str:
    """Extract FSAPI status code from XML response."""
    try:
        root = ET.fromstring(xml_text)
        status_el = root.find(".//STATUS")
        if status_el is not None:
            code_el = status_el.find("CODE")
            return code_el.text if code_el is not None else ""
    except Exception:
        pass
    return ""


def _parse_fsapi_message(xml_text: str) -> str:
    """Extract FSAPI status message from XML response."""
    try:
        root = ET.fromstring(xml_text)
        msg_el = root.find(".//MESSAGE")
        return msg_el.text if msg_el is not None and msg_el.text else ""
    except Exception:
        return ""


def _build_fsapi_list_payload(transaction: str, list_name: str, value: str | None = None) -> str:
    """Build a DEX FSAPI list transaction XML payload."""
    if value is None:
        values_xml = ""
    else:
        values_xml = f"<VALUE>{escape(value)}</VALUE>"
    return (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<FSAPI TYPE="request" API_VERSION="2.0">'
        f'<TRANSACTION TYPE={quoteattr(transaction)}>'
        f'<LISTS><LIST NAME={quoteattr(list_name)}>{values_xml}</LIST></LISTS>'
        '</TRANSACTION></FSAPI>'
    )


# ─── Web API ──────────────────────────────────────────

def webapi_login(server: str, username: str, password: str, timeout: int = HTTP_TIMEOUT) -> dict | None:
    """Web API 登录，返回 dict 含 token 和 logs，失败返回 None。"""
    url = f"https://{server}/api/login"
    body = urllib.parse.urlencode({"username": username, "password": password}).encode()
    headers = {"Content-Type": "application/x-www-form-urlencoded"}

    logs = []
    logs.append({"type": "info", "time": _now_str(), "message": "正在登录 Forescout Web API..."})
    logs.append({"type": "request", "time": _now_str(), "method": "POST", "url": url,
                 "header": "Content-Type: application/x-www-form-urlencoded",
                 "body": f"username={username}&password={mask_password(password)}"})

    code, data = _https_post(url, body, headers, timeout=timeout)

    if code == 200:
        token = data.decode("utf-8").strip()
        logs.append({"type": "response", "time": _now_str(), "status_code": 200,
                     "body": f"JWT: {mask_jwt(token)}"})
        logs.append({"type": "success", "time": _now_str(), "message": "Web API 登录成功"})
        return {"token": token, "logs": logs}

    resp_body = data.decode("utf-8", errors="replace")[:200] if data else ""
    logs.append({"type": "response", "time": _now_str(), "status_code": code,
                 "body": resp_body})
    logs.append({"type": "error", "time": _now_str(),
                 "message": f"Web API 登录失败 (HTTP {code})"})
    return None


def webapi_lookup_mac(server: str, token: str, mac: str) -> dict | None:
    """按 MAC 查询主机基本信息。成功返回 dict 含 logs，失败返回 None。"""
    url = (f"https://{server}/api/hosts/mac/{mac}"
           "?fields=online,exist,ip,mac,prim_classification,os_classification,vendor,in-group")
    headers = {
        "Authorization": token,
        "Accept": "application/hal+json",
    }

    logs = []
    logs.append({"type": "info", "time": _now_str(), "message": "查询 MAC 主机信息..."})
    logs.append({"type": "request", "time": _now_str(), "method": "GET", "url": url,
                 "header": f"Authorization: {mask_jwt(token)}"})

    code, data = _https_get(url, headers)

    if code == 200:
        try:
            result = json.loads(data)
            host = result.get("host", {})
            fields = host.get("fields", {})
            ip_val = host.get("ip") or "N/A"
            mac_val = host.get("mac") or "N/A"
            online_val = "N/A"
            if isinstance(fields.get("online"), dict):
                online_val = str(fields["online"].get("value", "N/A"))
            classification_val = ""
            if isinstance(fields.get("prim_classification"), dict):
                classification_val = str(fields["prim_classification"].get("value", ""))
            resp_summary = f"ip={ip_val}, mac={mac_val}, online={online_val}"
            if classification_val:
                resp_summary += f", classification={classification_val[:50]}"
            logs.append({"type": "response", "time": _now_str(), "status_code": 200,
                         "body": resp_summary})
            logs.append({"type": "success", "time": _now_str(),
                         "message": f"MAC 查询完成 → IP: {ip_val}"})
            return {
                "ip": host.get("ip"),
                "mac": host.get("mac"),
                "fields": fields,
                "logs": logs,
            }
        except Exception:
            logs.append({"type": "response", "time": _now_str(), "status_code": 200,
                         "body": "JSON 解析失败"})
            logs.append({"type": "info", "time": _now_str(), "message": "MAC 查询未找到或无数据"})
            return None

    resp_body = data.decode("utf-8", errors="replace")[:200] if data else ""
    logs.append({"type": "response", "time": _now_str(), "status_code": code, "body": resp_body})
    logs.append({"type": "info", "time": _now_str(), "message": "MAC 查询未找到或无数据"})
    return None


# ─── DEX FSAPI ──────────────────────────────────────────

def test_fsapi_auth(server: str, username: str, password: str) -> dict:
    """测试 DEX FSAPI 认证。返回 dict 含 success, http_code, log, logs（脱敏）。"""
    url = f"https://{server}/fsapi/niCore/Lists"
    auth = base64.b64encode(f"{username}:{password}".encode()).decode()
    body = _build_fsapi_list_payload("add_list_values", "_test_connectivity", "test").encode()
    headers = {
        "Authorization": f"Basic {auth}",
        "Content-Type": "application/xml",
    }

    log_lines = []
    logs = []

    # info
    logs.append({"type": "info", "time": _now_str(), "message": "测试 DEX FSAPI 连接..."})
    log_lines.append(f"POST {url}")
    log_lines.append(f"User: {username}")
    log_lines.append(f"Password: {mask_password(password)}")
    log_lines.append(f"Authorization: {mask_basic_auth(auth)}")

    # request
    logs.append({"type": "request", "time": _now_str(), "method": "POST", "url": url,
                 "header": f"Authorization: {mask_basic_auth(auth)}, Content-Type: application/xml",
                 "body": "add_list_values: _test_connectivity"})

    code, data = _https_post(url, body, headers, timeout=8)

    log_lines.append(f"HTTP {code}")
    resp_text = ""
    if data:
        resp_text = data.decode("utf-8", errors="replace")[:500]

    if code == 200:
        fsapi_code = _parse_fsapi_status(resp_text)
        ok = fsapi_code == "FSAPI_OK"
        if fsapi_code:
            log_lines.append(f"FSAPI {fsapi_code}")
            logs.append({"type": "response", "time": _now_str(), "status_code": 200,
                         "body": f"FSAPI {fsapi_code}"})
        else:
            log_lines.append(resp_text[:200])
            logs.append({"type": "response", "time": _now_str(), "status_code": 200,
                         "body": resp_text[:200]})
        if ok:
            logs.append({"type": "success", "time": _now_str(), "message": "DEX FSAPI 连接测试通过"})
        else:
            logs.append({"type": "error", "time": _now_str(), "message": f"FSAPI 返回: {fsapi_code}"})
    elif code == 400:
        fsapi_code = _parse_fsapi_status(resp_text)
        fsapi_msg = _parse_fsapi_message(resp_text)
        ok = fsapi_code == "FSAPI_BAD_REQUEST_DATA" and "Unknown" in fsapi_msg
        log_lines.append(f"Response: {resp_text[:200]}")
        logs.append({"type": "response", "time": _now_str(), "status_code": 400,
                     "body": f"{fsapi_code}: {fsapi_msg[:120]}"})
        if ok:
            msg = "DEX FSAPI 已连通，认证通过；测试 List 不存在，未执行实际写入"
            log_lines.append(msg)
            logs.append({"type": "success", "time": _now_str(), "message": msg})
        else:
            log_lines.append("排错建议：确认 DEX 插件状态和测试请求格式")
            logs.append({"type": "error", "time": _now_str(),
                         "message": f"请求格式或数据错误 (HTTP 400) — {fsapi_code}"})
    elif code == 401:
        ok = False
        log_lines.append(f"Response: {resp_text[:200]}")
        log_lines.append("排错建议：确认 DEX 账号密码和 client IP 允许")
        logs.append({"type": "response", "time": _now_str(), "status_code": 401,
                     "body": resp_text[:200]})
        logs.append({"type": "error", "time": _now_str(), "message": "认证失败 (HTTP 401) — 确认 DEX 账号密码和 client IP 允许"})
    else:
        ok = False
        log_lines.append(f"Response: {resp_text[:200]}")
        log_lines.append("排错建议：确认服务器地址和 DEX 插件状态")
        logs.append({"type": "response", "time": _now_str(), "status_code": code,
                     "body": resp_text[:200]})
        logs.append({"type": "error", "time": _now_str(), "message": f"连接失败 (HTTP {code}) — 确认服务器地址和 DEX 插件状态"})

    return {"success": ok, "http_code": code, "log": "\n".join(log_lines), "logs": logs}


def _fsapi_list_value(server: str, username: str, password: str,
                      transaction: str, list_name: str, value: str,
                      success_message: str) -> dict:
    """Run a DEX FSAPI list value transaction."""
    url = f"https://{server}/fsapi/niCore/Lists"
    auth = base64.b64encode(f"{username}:{password}".encode()).decode()
    body = _build_fsapi_list_payload(transaction, list_name, value).encode()
    headers = {
        "Authorization": f"Basic {auth}",
        "Content-Type": "application/xml",
    }

    log_lines = []
    logs = []

    # info
    logs.append({"type": "info", "time": _now_str(),
                 "message": f"FSAPI {transaction}: {list_name} ← {value}"})
    log_lines.append(f"POST {url}")
    log_lines.append(f"User: {username}")
    log_lines.append(f"Password: {mask_password(password)}")
    log_lines.append(f"Authorization: {mask_basic_auth(auth)}")
    log_lines.append(f"List: {list_name}, Value: {value}")

    # request
    logs.append({"type": "request", "time": _now_str(), "method": "POST", "url": url,
                 "header": f"Authorization: {mask_basic_auth(auth)}, Content-Type: application/xml",
                 "body": f"{transaction}: LIST={list_name} VALUE={value}"})

    code, data = _https_post(url, body, headers, timeout=20)

    log_lines.append(f"HTTP {code}")
    resp_text = ""
    if data:
        resp_text = data.decode("utf-8", errors="replace")[:1000]

    if code == 200:
        log_lines.append(f"XML Response: {resp_text[:500]}")
        fsapi_code = _parse_fsapi_status(resp_text)
        if fsapi_code:
            logs.append({"type": "response", "time": _now_str(), "status_code": 200,
                         "body": f"FSAPI {fsapi_code}"})
        else:
            logs.append({"type": "response", "time": _now_str(), "status_code": 200,
                         "body": resp_text[:200]})
        if fsapi_code == "FSAPI_OK":
            log_lines.append(f"Result: FSAPI_OK — {success_message}")
            logs.append({"type": "success", "time": _now_str(),
                         "message": success_message})
            return {"success": True, "http_code": code, "log": "\n".join(log_lines), "logs": logs}
        else:
            log_lines.append(f"Result: FSAPI {fsapi_code} — 非成功状态")
            logs.append({"type": "error", "time": _now_str(),
                         "message": f"FSAPI 返回 {fsapi_code} — 非成功状态"})
            return {"success": False, "http_code": code, "log": "\n".join(log_lines), "logs": logs}
    elif code == 401:
        log_lines.append(f"Response: {resp_text[:200]}")
        log_lines.append("排错建议：确认 DEX 账号密码、client IP 允许范围、DEX 插件运行状态")
        logs.append({"type": "response", "time": _now_str(), "status_code": 401,
                     "body": resp_text[:200]})
        logs.append({"type": "error", "time": _now_str(),
                     "message": "认证失败 (HTTP 401) — 确认 DEX 账号密码和 client IP 允许范围"})
    else:
        log_lines.append(f"Response: {resp_text[:200]}")
        log_lines.append("排错建议：确认服务器地址、网络连接、DEX 插件状态")
        logs.append({"type": "response", "time": _now_str(), "status_code": code,
                     "body": resp_text[:200]})
        logs.append({"type": "error", "time": _now_str(),
                     "message": f"请求失败 (HTTP {code}) — 确认服务器地址和网络连接"})

    return {"success": False, "http_code": code, "log": "\n".join(log_lines), "logs": logs}


def fsapi_add_list_value(server: str, username: str, password: str,
                         list_name: str, value: str) -> dict:
    """向 Forescout List 添加一个值。返回 dict 含 success, http_code, log, logs（脱敏）。"""
    return _fsapi_list_value(
        server, username, password, "add_list_values", list_name, value,
        "值已成功加入 List")


def fsapi_delete_list_value(server: str, username: str, password: str,
                            list_name: str, value: str) -> dict:
    """从 Forescout List 删除一个值。返回 dict 含 success, http_code, log, logs（脱敏）。"""
    return _fsapi_list_value(
        server, username, password, "delete_list_values", list_name, value,
        "值已从 List 删除")
