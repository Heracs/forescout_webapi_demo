"""Forescout Web API 和 DEX 协议。原始凭据和未过滤的回复不得进入结果字典。"""
import base64
import ipaddress
import json
import re
import urllib.parse
import xml.etree.ElementTree as ET
from collections import Counter

from . import config, security
from .mac import normalize_mac, validate_mac

DEX_PATH = "/fsapi/niCore/Lists"
HOSTS_PATH = "/fsapi/niCore/Hosts"
MASKED_LOGIN = "username=********&password=********"
JWT = re.compile(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")


def valid_property_tag(tag):
    return isinstance(tag, str) and bool(re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", tag))


def valid_host_ip(ip):
    if not isinstance(ip, str):
        return False
    try:
        address = ipaddress.IPv4Address(ip)
    except ValueError:
        return False
    return (str(address) == ip and address.packed[0] != 0 and not address.is_loopback
            and not address.is_multicast and not address.is_reserved)


def _web_requests():
    return [
        dict(api="Web API", step="登录", method="POST", path="/api/login",
             request_headers={"Content-Type": "application/x-www-form-urlencoded"},
             request=MASKED_LOGIN),
        dict(api="Web API", step="字段查询", method="GET", path="/api/hostfields",
             request_headers={"Accept": "application/hal+json"}, request=""),
    ]


def _dex_request(action, name=None, value=None):
    step = "添加列表值" if action == "add_list_values" else "删除列表值"
    return dict(api="DEX", step=step if name else "零目标认证", method="POST", path=DEX_PATH,
                request_headers={"Content-Type": "application/xml"},
                request=_build_fsapi_list_payload(action, name, value))


def preview(kind, name=None, value=None):
    if kind == "webapi":
        calls = _web_requests()
    else:
        action = "delete_list_values" if kind == "revoke" else "add_list_values"
        calls = [_dex_request(action, name, value)]
    return _preview_result(calls)


def _preview_result(calls):
    for call in calls:
        call.update(sent=False, outcome="preview", message="请求预览，未发送。", response="",
                    http_status=None, elapsed_ms=None, size_bytes=None)
        _copy_bodies(call)
    return dict(success=True, message="仅预览，未发送请求。", data={"preview": True}, api_calls=calls)


def _call(server, call, timeout, fingerprint, authorization=None, body=None):
    """预览与发送共用请求结构。仅在发送时加入认证头或实际登录正文。"""
    headers = dict(call["request_headers"])
    if authorization:
        headers["Authorization"] = authorization
    if call["api"] == "DEX":
        body = call["request"].encode()
    raw = security.https_request(server, call["method"], call["path"], headers, body, timeout, fingerprint)
    status = raw["status"]
    error = raw["error"]
    too_large = raw["too_large"] or (call["api"] == "DEX" and len(raw["body"]) > config.DEX_RESPONSE_LIMIT)
    if too_large:
        error = "响应超过读取上限，无法验证结果。"
    elif not raw["sent"]:
        error = error or "未发送请求。"
    elif status == 401:
        error = "认证失败，请检查账号或令牌。"
    elif status == 403:
        error = "无权限，请检查接口授权。"
    elif not error and status != 200:
        error = f"请求失败（HTTP {status}）。" if status else "未收到有效的 HTTP 响应。"
    step = call["step"]
    message = step + error if error else ""
    if raw["error"] or too_large:
        message = f"{step}未通过。{error}"
    call.update(elapsed_ms=raw["elapsed_ms"],
                size_bytes=raw.get("size_bytes", len(raw["body"])), http_status=status, sent=raw["sent"],
                response="", outcome="failed" if raw["sent"] else "not_executed",
                message=message, too_large=too_large)
    return call, b"" if too_large else raw["body"]


def _result(calls, data=None):
    for call in calls:
        _copy_bodies(call)
    last = calls[-1]
    return dict(success=last["outcome"] == "success", message=last["message"],
                data=data or {}, api_calls=calls)


def _copy_bodies(call):
    shared = share_call(call)
    call.update(copy_request=shared["request"], copy_response=shared["response"])


def _masked_host_xml(request):
    """仅从本地构造的请求读取动作和项数，按固定结构重新生成脱敏报文。"""
    if not isinstance(request, str) or "<!DOCTYPE" in request:
        return ""
    try:
        tx = ET.fromstring(request).find("TRANSACTION")
    except (ValueError, ET.ParseError):
        return ""
    if tx is None or tx.get("TYPE") not in ("update", "delete"):
        return ""
    count = len(tx.findall("PROPERTIES/PROPERTY"))
    if not 1 <= count <= 3:
        return ""
    return _build_fsapi_host_payload(tx.get("TYPE"), "***", {f"***{n + 1}": "***" for n in range(count)})


def share_call(call):
    """复制和历史共用。仅保留本地生成的元数据，不导出标识、字段名或 MESSAGE。"""
    keys = ("api", "step", "method", "path", "elapsed_ms", "size_bytes",
            "http_status", "sent", "outcome", "message", "too_large")
    entry = {k: call[k] for k in keys if k in call}
    entry["request_headers"] = {k: v for k, v in call.get("request_headers", {}).items()
                                if k in ("Content-Type", "Accept")}
    entry.update(request="", response="")
    path = call.get("path", "")
    if path == DEX_PATH:
        entry["request"] = re.sub(r"<VALUE>[^<]*</VALUE>", "<VALUE>***</VALUE>", call.get("request", ""))
    elif path == HOSTS_PATH:
        entry["request"] = _masked_host_xml(call.get("request", ""))
    elif path == "/api/login":
        entry["request"] = MASKED_LOGIN
        if call.get("response"):
            entry["response"] = "JWT 已隐藏。"
    elif path.startswith(("/api/hosts/mac/", "/api/hosts/ip/")):
        kind = path.split("/")[3]
        entry["path"] = f"/api/hosts/{kind}/***?fields=ip,mac"
        if not path.endswith("?fields=ip,mac"):
            entry["path"] += ",***"
        if call.get("response"):
            entry["response"] = '{"matched":true}'
    # 清除和回读的详情可能回显终端或属性。分享时仅保留结果，不复制动态消息。
    if path == HOSTS_PATH or path.startswith(("/api/hosts/ip/", "/api/hosts/mac/")):
        entry["message"] = {"success": "调用成功。", "failed": "调用失败。", "preview": "预览，未发送。",
                            "not_executed": "未执行。"}.get(entry.get("outcome"), "结果待核对。")
    if call.get("fsapi_code"):
        code = call["fsapi_code"]
        if code not in ("FSAPI_OK", "FSAPI_ERROR", "FSAPI_BAD_REQUEST_DATA", "FSAPI_BAD_PERMISSIONS"):
            code = "FSAPI_***"
        entry.update(fsapi_code=code, response=f"<STATUS><CODE>{code}</CODE></STATUS>")
    elif path == "/api/hostfields":
        count = len(call["fields"]) if "fields" in call else call.get("field_count")
        if type(count) is int:
            entry.update(field_count=count, response=json.dumps({"field_count": count}))
    return entry


def _json_object(body):
    def unique_fields(pairs):
        # 有多个 host、ip、mac 等同名字段时，不能仅按最后一个值确定操作目标。
        value = dict(pairs)
        if len(value) != len(pairs):
            raise ValueError("响应字段重复")
        return value

    try:
        obj = json.loads(body.decode("utf-8"), object_pairs_hook=unique_fields)
    except (ValueError, RecursionError):
        return None
    return obj if isinstance(obj, dict) else None


# ─── Web API ────────────────────────────────────────────

def _field_preview(names):
    """保留可解析的 JSON 示例，搜索使用完整字段名列表。"""
    sample = names[:100]
    while True:
        obj = {"hostFields": [{"name": n} for n in sample]}
        if len(sample) < len(names):
            obj.update(field_count=len(names), shown=len(sample))
        text = json.dumps(obj, ensure_ascii=False)
        if len(text.encode()) <= config.PREVIEW_LIMIT or not sample:
            return text
        sample = sample[:len(sample) // 2]


def _web_login(server, username, password, fingerprint):
    body = urllib.parse.urlencode({"username": username, "password": password}).encode()
    login, _ = _web_requests()
    login, raw = _call(server, login, config.LOGIN_TIMEOUT, fingerprint, body=body)
    if login["message"]:
        return login, None
    # 只检查登录协议返回的 JWT 外形，是否具有查询权限由后续请求确认。
    token = raw.decode("ascii", errors="replace").strip()
    if not JWT.fullmatch(token):
        login["message"] = "登录未返回有效格式的 JWT，请检查 Web API 登录接口。"
        return login, None
    login.update(outcome="success", message="登录成功。", response="JWT 已隐藏。")
    return login, token


def _web_secrets(server, username, password, token):
    return server, username, password.strip(), security.obfuscate(password), token, token[:8]


def _dex_candidates(items, secrets):
    """仅提取已验证的 fsapi_<Tag> 命名。重名内部字段不参与映射。"""
    counts = Counter(item["name"] for item in items)
    properties = []
    for item in items:
        name, label = item["name"], item.get("label")
        tag = name.removeprefix("fsapi_")
        if (tag == name or counts[name] != 1 or item.get("type") != "string"
                or not valid_property_tag(tag) or not isinstance(label, str)
                or not label.strip() or len(label) > 256
                or any(_safe_text(v, secrets) != v for v in (name, label))):
            continue
        properties.append(dict(name=name, label=label, tag=tag))
    return properties


def webapi_dex_fields(server, username, password, fingerprint=""):
    return _web_catalog(server, username, password, fingerprint, dex_only=True)


def test_webapi(server, username, password, fingerprint="", mac=""):
    return _web_catalog(server, username, password, fingerprint, mac=mac)


def _web_catalog(server, username, password, fingerprint, *, dex_only=False, mac=""):
    login, token = _web_login(server, username, password, fingerprint)
    calls = [login]
    if not token:
        return _result(calls)

    _, fields = _web_requests()
    fields, raw = _call(server, fields, config.QUERY_TIMEOUT, fingerprint, token)
    calls.append(fields)
    if fields["message"]:
        return _result(calls)
    obj = _json_object(raw)
    items = obj.get("hostFields") if obj else None
    if not (isinstance(items, list) and (items or dex_only) and all(
            isinstance(item, dict) and isinstance(item.get("name"), str) and item["name"].strip()
            for item in items)):
        fields["message"] = "字段查询未返回有效的 hostFields 数组，请检查接口响应。"
        return _result(calls)
    secrets = _web_secrets(server, username, password, token)
    if dex_only:
        properties = _dex_candidates(items, secrets)
        names = [p["name"] for p in properties]
        fields.update(outcome="success", message=f"找到 {len(names)} 个 DEX 字符串候选属性。",
                      fields=names, response=_field_preview(names))
        return _result(calls, {"properties": properties})
    count = len(items)
    names = [_safe_text(item["name"], secrets) if len(item["name"]) <= 256 else "字段名过长，已隐藏。"
             for item in items]
    # 只展示字段名，不透传描述、链接等其他未知字段。
    fields.update(outcome="success", message=f"字段查询成功，共 {count} 项。", fields=names,
                  response=_field_preview(names))
    result = _result(calls, {"field_count": count})
    if mac:
        # 查询是可选验证，失败只提示，不改写登录及字段查询的结论。
        lookup = webapi_lookup_mac(server, token, mac, fingerprint)
        calls.extend(lookup["api_calls"])
        result["data"]["lookup"] = dict(success=lookup["success"], **lookup["data"])
        if not lookup["success"]:
            result["message"] += " 可选终端查询未通过。"
    return result


def _host_get(server, token, kind, address, tags, fingerprint):
    fields = "ip,mac" + "".join(",fsapi_" + tag for tag in tags)
    path = f"/api/hosts/{kind}/{address}?fields={fields}"
    step = "读取终端属性" if tags else "终端查询"
    request = dict(api="Web API", step=step, method="GET", path=path, request="",
                   request_headers={"Accept": "application/hal+json"})
    call, raw = _call(server, request, config.QUERY_TIMEOUT, fingerprint, token)
    return call, _json_object(raw) or {}


def webapi_lookup_mac(server, token, mac, fingerprint=""):
    if not validate_mac(mac)[0]:
        return dict(success=False, message="MAC 地址格式无效。", data={}, api_calls=[])
    mac = normalize_mac(mac)
    call, obj = _host_get(server, token, "mac", mac, (), fingerprint)
    if call["http_status"] == 404:
        message = obj.get("message")
        match = isinstance(message, str) and re.fullmatch(
            r"Unable to find endpoint with MAC address ['\"]?([0-9A-Fa-f.:-]+)['\"]?\.?", message, re.I)
        if match and validate_mac(match[1])[0] and normalize_mac(match[1]) == mac:
            call["message"] = "未找到匹配该 MAC 的终端。"
            return _result([call], {"matched": False})
    if call["message"]:
        return _result([call])
    host = obj.get("host")
    if not isinstance(host, dict) or not validate_mac(host.get("mac"))[0]:
        call["message"] = "终端查询响应格式无效。"
        return _result([call])
    if normalize_mac(host["mac"]) != mac:
        call["message"] = "返回的终端与查询 MAC 不一致。"
        return _result([call])
    data = {"matched": True, "mac": mac}
    if host.get("ip"):
        try:
            data["ip"] = str(ipaddress.IPv4Address(str(host["ip"])))
        except ValueError:
            call["message"] = "返回的终端 IP 地址无效。"
            return _result([call])
    call.update(outcome="success", message="终端查询成功，MAC 一致。",
                response=json.dumps(data, ensure_ascii=False))
    return _result([call], data)


def webapi_host(server, username, password, kind, address, tags=(), fingerprint="", *, expected_ip=""):
    """安全事件定位与回读。提交前传入定位时的 expected_ip，拒绝目标漂移。"""
    if kind == "mac" and validate_mac(address)[0]:
        address = normalize_mac(address)
    elif kind != "ip" or not valid_host_ip(address):
        return dict(success=False, message="终端地址无效。", data={}, api_calls=[])
    if expected_ip != "" and not valid_host_ip(expected_ip):
        return dict(success=False, message="请重新定位终端。", data={}, api_calls=[])
    if (not isinstance(tags, (list, tuple)) or len(tags) > 3
            or not all(valid_property_tag(t) for t in tags) or len(set(tags)) != len(tags)):
        return dict(success=False, message="请检查属性映射。", data={}, api_calls=[])
    login, token = _web_login(server, username, password, fingerprint)
    if not token:
        return _result([login])
    call, obj = _host_get(server, token, kind, address, tags, fingerprint)
    calls = [login, call]
    if call["message"]:
        if call["http_status"] == 404:
            call["message"] = "未找到目标终端，请核对查询地址。"
        return _result(calls)
    host = obj.get("host")
    if not isinstance(host, dict) or not valid_host_ip(host.get("ip")):
        call["message"] = "未能定位有效的终端 IPv4 地址。"
        return _result(calls)
    ip = host["ip"]
    mac = normalize_mac(host["mac"]) if validate_mac(host.get("mac"))[0] else ""
    if ((kind == "mac" and mac != address) or (kind == "ip" and ip != address)
            or (expected_ip and ip != expected_ip)):
        call["message"] = "终端地址与预期不一致，请重新定位。"
        return _result(calls)

    # 仅返回指定的字符串值及其更新时间。缺失字段不等同于已清除。
    fields = host.get("fields")
    if tags and not isinstance(fields, dict):
        call["message"] = "未返回有效的终端属性对象。"
        return _result(calls)
    selected, values = {}, {}
    secrets = _web_secrets(server, username, password, token)
    for tag in tags:
        name = "fsapi_" + tag
        if name not in fields:
            continue
        item = fields[name]
        if not isinstance(item, dict) or not isinstance(item.get("value"), str):
            call["message"] = "目标属性未返回单值字符串，请核对属性配置。"
            return _result(calls)
        value = _safe_text(item["value"], secrets)
        values[tag] = _preview(value, 1024)
        selected[name] = {"value": values[tag]}
        if type(item.get("timestamp")) is int:
            selected[name]["timestamp"] = item["timestamp"]
    identity = dict(ip=ip)
    if mac:
        identity["mac"] = mac
    shown = dict(identity, fields=selected) if tags else identity
    message = "终端定位成功。"
    if tags:
        message = f"读取到 {len(values)} 项终端属性。" if values else "本次未读取到指定属性值。"
    call.update(outcome="success", message=message,
                response=json.dumps({"host": shown}, ensure_ascii=False))
    return _result(calls, dict(identity, values=values))


# ─── DEX XML ─────────────────────────────────────────

def _build_fsapi_list_payload(transaction, list_name=None, value=None):
    """预览与发送使用同一 XML。认证只构造空 LISTS。"""
    root = ET.Element("FSAPI", TYPE="request", API_VERSION="2.0")
    tx = ET.SubElement(root, "TRANSACTION", TYPE=transaction)
    lists = ET.SubElement(tx, "LISTS")
    if list_name is not None:
        item = ET.SubElement(lists, "LIST", NAME=list_name)
        ET.SubElement(item, "VALUE").text = value
    return ET.tostring(root, encoding="unicode")


def _build_fsapi_host_payload(action, ip, properties):
    root = ET.Element("FSAPI", TYPE="request", API_VERSION="1.0")
    tx = ET.SubElement(root, "TRANSACTION", TYPE=action)
    if action == "update":
        ET.SubElement(tx, "OPTIONS", CREATE_NEW_HOST="false")
    ET.SubElement(tx, "HOST_KEY", NAME="ip", VALUE=ip)
    items = ET.SubElement(tx, "PROPERTIES")
    for tag, value in properties.items():
        item = ET.SubElement(items, "PROPERTY", NAME=tag)
        if action == "update":
            ET.SubElement(item, "VALUE").text = value
    return ET.tostring(root, encoding="unicode")


def _parse_fsapi(raw, action, list_name, probe_value=None, *, host_ip=None):
    """不依赖 Content-Type。先解析完整 XML，拒绝截断、歧义状态与 DTD。"""
    try:
        text = raw.decode("utf-8")
        if "<!DOCTYPE" in text:
            return "", ""
        root = ET.fromstring(text)
    except (ValueError, ET.ParseError):
        return "", ""
    if any(tx.get("TYPE", action) != action for tx in root.iter("TRANSACTION")):
        return "", ""
    if host_ip is not None:
        keys = list(root.iter("HOST_KEY"))
        if (root.get("TYPE") != "response" or len(keys) > 1
                or any(k.get("NAME") != "ip" or k.get("VALUE") != host_ip for k in keys)):
            return "", ""
    statuses = root.findall(".//STATUS")
    if root.tag != "FSAPI" or root.get("TYPE", "response").lower() != "response" or len(statuses) != 1:
        return "", ""
    status = statuses[0]
    code = status.findtext("CODE", "").strip()
    if (len(status.findall("CODE")) != 1 or len(status.find("CODE")) or
            len(status.findall("MESSAGE")) > 1 or not re.fullmatch(r"FSAPI_[A-Z0-9_]{1,64}", code)):
        return "", ""
    message = status.find("MESSAGE")
    if message is not None and len(message):
        return "", ""
    # 其他列表的成功回执不能用于写入确认，选测也不能据其错误禁用当前列表。
    if (code == "FSAPI_OK" or probe_value) and any(
            not list_name or item.get("NAME") != list_name for item in root.iter("LIST")):
        return "", ""
    if probe_value and any(item.text != probe_value for item in root.iter("VALUE")):
        return "", ""
    return code, status.findtext("MESSAGE", "").strip()


def _preview(text, limit):
    encoded = text.encode()
    if len(encoded) <= limit:
        return text
    return encoded[:limit - 3].decode("utf-8", errors="ignore") + "…"


def _safe_text(text, secrets):
    if re.search(r"[\ud800-\udfff]", text):
        return "无效字符，已隐藏。"
    decoded = urllib.parse.unquote_plus(text)
    if (any(s and (s in text or s in decoded) for s in secrets)
            or re.search(r"(?i)password|token|authorization|basic\s|bearer\s|jwt|secret|\beyJ[\w-]+\.", decoded)):
        return "响应包含敏感信息，已隐藏。"
    return text


def _safe_status(code, message, secrets):
    # 状态以外的节点可能包含任意账号和认证材料，不向浏览器透传。
    if code != "FSAPI_OK" and any(len(s) >= 4 and s in code for s in secrets):
        code = "FSAPI_***"
    message = _safe_text(message, secrets)
    status = ET.Element("STATUS")
    ET.SubElement(status, "CODE").text = code
    ET.SubElement(status, "MESSAGE").text = message
    limit = config.PREVIEW_LIMIT if code == "FSAPI_OK" else config.ERROR_LIMIT
    return dict(fsapi_code=code, fsapi_message=_preview(message, limit),
                response=_preview(ET.tostring(status, encoding="unicode"), limit))


def _dex(server, account, username, password, fingerprint, action, list_name=None, value=None, probe=False):
    writing = list_name is not None
    adding = action == "add_list_values"
    auth = base64.b64encode(f"{username}@{account}:{password}".encode()).decode("ascii")
    timeout = config.DEX_WRITE_TIMEOUT if writing else config.DEX_AUTH_TIMEOUT
    request = _dex_request(action, list_name, value)
    call, raw = _call(server, request, timeout, fingerprint, "Basic " + auth)
    call.update(fsapi_code="", fsapi_message="")
    if writing and call["sent"] and call["http_status"] not in (400, 401, 403, 404, 405):
        call["outcome"] = "unknown"
    code, message = _parse_fsapi(raw, action, list_name, value if probe else None) if raw else ("", "")
    if code:
        call.update(_safe_status(code, message, (server, account, username, password.strip(),
                                                 auth[:8], security.obfuscate(password))))
    status = "failed"
    if not code:
        call["message"] = call["message"] or "DEX 响应格式或状态无效，无法确认。"
    elif (writing and adding and call["sent"] and (code != "FSAPI_OK" or not call["message"])
          and re.search(r"already (?:exists?|present|in (?:the )?list)\b|已存在", message, re.I)):
        call.update(outcome="failed", message="该成员已存在，未确认新增，不可据此撤销。")
        status = "exists"
    elif code != "FSAPI_OK" and call["sent"]:
        call["outcome"] = "failed"
        call["message"] = call["message"] or "DEX 返回业务错误，请核对状态码及接口权限。"
    elif not call["message"]:
        _check_success(call, message, writing, adding)
    if probe:
        # 临时值只凭完整、明确的单列表增删回执清理。模糊的成功不证明新增或删除。
        verb = "added" if adding else "(?:deleted|removed)"
        direction = "to" if adding else "from"
        expected = rf"(?:successfully )?{verb}(?: values?)? {direction} (?:the )?\[1\] lists?\.?"
        if call["outcome"] == "success" and not re.fullmatch(expected, message, re.I):
            call.update(outcome="unknown", message="未明确确认临时值的增删结果。")
        if call["outcome"] == "unknown":
            status = "review"
        elif call["http_status"] == 403 or code == "FSAPI_BAD_PERMISSIONS":
            status = "denied"
            call["message"] = "没有操作此列表的权限。"
        elif (adding and code == "FSAPI_BAD_REQUEST_DATA" and call["http_status"] in (200, 400)
              and _missing_list(message, list_name)):
            status = "missing"
            call["message"] = "列表不存在，请在 Forescout 创建该列表。"
    if call["outcome"] == "unknown":
        call["message"] += " 请先核对原列表，勿重复发送。"
    error = probe and adding and call["outcome"] != "success"
    return _result([call], {"list_status": status} if error else {})


def _missing_list(message, name):
    # 只有明确指出缺少本次目标的业务错误能禁用列表。HTTP 404 本身不足以判断。
    target = rf"""(?:\s*:?\s*[\['"]?{re.escape(name)}[\]'"]?)?"""
    return re.fullmatch(rf"(?:unknown (?:property )?list(?: name)?{target}|"
                        rf"(?:property )?list{target} (?:does not exist|not found))\.?", message, re.I)


def _check_success(call, message, writing, adding):
    """仅处理 HTTP 200 且 FSAPI_OK 的回执，核对本次动作和列表数量。"""
    counts = re.findall(r"\[(\d+)\]\s*lists?\b", message, re.I)
    opposite = r"\b(deleted|removed)\b" if adding else r"\badded\b"
    negative = r"\b(failed|denied|error|not|unable|unsuccessful)\b|未添加|未删除|失败|拒绝"
    if (any(n != ("1" if writing else "0") for n in counts)
            or re.search(opposite + "|" + negative, message, re.I)):
        call["message"] = "DEX 回执与请求不一致，无法确认。"
        return
    detail = call["step"] + "成功。" if writing else "DEX 零目标认证通过，未验证具体列表或 Hosts 写入权限。"
    call.update(outcome="success", message=detail)


def test_fsapi_auth(server, account, username, password, fingerprint=""):
    return _dex(server, account, username, password, fingerprint, "add_list_values")


def fsapi_add_list_value(server, account, username, password, list_name, value, fingerprint="", *, probe=False):
    return _dex(server, account, username, password, fingerprint, "add_list_values", list_name, value, probe)


def fsapi_delete_list_value(server, account, username, password, list_name, value, fingerprint="", *, probe=False):
    return _dex(server, account, username, password, fingerprint, "delete_list_values", list_name, value, probe)
