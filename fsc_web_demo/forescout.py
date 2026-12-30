"""Forescout Web API、DEX 和 Admin API。原始凭据和未过滤的回复不得进入结果字典。"""
import base64
import ipaddress
import json
import re
import time
import urllib.parse
import xml.etree.ElementTree as ET
from collections import Counter

from . import config, security, segments
from .mac import normalize_mac, validate_mac
from .i18n import t

DEX_PATH = "/fsapi/niCore/Lists"
HOSTS_PATH = "/fsapi/niCore/Hosts"
ADMIN_TOKEN_PATH = "/fsum/oauth2.0/token"
SEGMENTS_PATH = "/adminapi/segments"
SEGMENT_TARGET = SEGMENTS_PATH + "/" + segments.TARGET
ADMIN_CLIENT_ID = "fs-oauth-client"
CLASSIFICATION_FIELDS = ("prim_classification", "os_classification", "vendor_classification")
MASKED_LOGIN = "username=********&password=********"
ADMIN_LOGIN = f"grant_type=password&client_id={ADMIN_CLIENT_ID}&{MASKED_LOGIN}"
MASKED_TOKEN = '{"access_token":"********"}'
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
        dict(api="Web API", step=t("api.step.login"), method="POST", path="/api/login",
             request_headers={"Content-Type": "application/x-www-form-urlencoded"},
             request=MASKED_LOGIN),
        dict(api="Web API", step=t("api.step.fields"), method="GET", path="/api/hostfields",
             request_headers={"Accept": "application/hal+json"}, request=""),
    ]


def _admin_requests():
    return [
        dict(api="Admin API", step=t("api.admin.login"), method="POST", path=ADMIN_TOKEN_PATH,
             request_headers={"Content-Type": "application/x-www-form-urlencoded"}, request=ADMIN_LOGIN),
        dict(api="Admin API", step=t("api.admin.read"), method="GET", path=SEGMENTS_PATH,
             request_headers={"Accept": "application/json"}, request="GET " + SEGMENTS_PATH),
    ]


def _dex_request(action, name=None, value=None):
    step = t("api.step.add") if action == "add_list_values" else t("api.step.remove")
    return dict(api="DEX", step=step if name else t("api.step.auth"), method="POST", path=DEX_PATH,
                request_headers={"Content-Type": "application/xml"},
                request=_build_fsapi_list_payload(action, name, value))


def preview(kind):
    if kind == "webapi":
        calls = _web_requests()
    elif kind == "adminapi":
        calls = _admin_requests()
    else:
        calls = [_dex_request("add_list_values")]
    return _preview_result(calls)


def _preview_result(calls):
    for call in calls:
        call.update(sent=False, outcome="preview", message=t("api.preview.request"), response="",
                    http_status=None, elapsed_ms=None, size_bytes=None)
        _copy_bodies(call)
    return dict(success=True, message=t("api.preview.only"), data={"preview": True}, api_calls=calls)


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
        error = t("api.http.over_limit")
    elif not raw["sent"]:
        error = error or t("api.http.not_sent")
    elif status == 401:
        error = t("api.http.auth_error")
    elif status == 403:
        error = t("api.http.denied")
    elif status == 429 and call["api"] == "Admin API":
        error = t("api.admin.limit")
    elif not error and status != 200:
        error = t("api.http.status", status=status) if status else t("api.http.invalid")
    step = call["step"]
    message = ""
    if error:
        key = "api.http.transport" if raw["error"] or too_large else "api.http.step_error"
        message = t(key, step=step, error=error)
    call.update(elapsed_ms=raw["elapsed_ms"],
                size_bytes=raw.get("size_bytes", len(raw["body"])), http_status=status, sent=raw["sent"],
                response="", outcome="failed" if raw["sent"] else "not_executed",
                message=message, too_large=too_large)
    return call, b"" if too_large else raw["body"]


def _result(calls, data=None, *, error=""):
    for call in calls:
        _copy_bodies(call)
    if error:
        return dict(success=False, message=error, data={}, api_calls=calls)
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
            entry["response"] = t("api.redacted.jwt")
    elif path == ADMIN_TOKEN_PATH:
        entry["request"] = ADMIN_LOGIN
        if call.get("response"):
            entry["response"] = MASKED_TOKEN
    elif path in (SEGMENTS_PATH, SEGMENT_TARGET):
        entry["request"] = call["method"] + " " + path
        if type(call.get("warning_count")) is int:
            entry["warning_count"] = call["warning_count"]
            entry["response"] = json.dumps({"warning_count": entry["warning_count"]})
        if all(type(call.get(key)) is int for key in ("node_count", "range_count")):
            entry.update(node_count=call["node_count"], range_count=call["range_count"])
            entry["response"] = json.dumps({key: entry[key] for key in ("path", "node_count", "range_count")})
    elif path == "/api/policies" or path.startswith("/api/hosts?"):
        if path.startswith("/api/hosts?"):
            # 复制时仅保留筛选字段，丢弃具体值和未识别的参数。
            keys = urllib.parse.parse_qs(path.partition("?")[2])
            masked = "&".join(key + "=***" for key in (*CLASSIFICATION_FIELDS, "matchRuleId") if key in keys)
            entry["path"] = "/api/hosts?" + masked
        entry["request"] = "GET " + entry["path"]
        key = "policy_count" if path == "/api/policies" else "host_count"
        if type(call.get(key)) is int:
            entry[key] = call[key]
            entry["response"] = json.dumps({"path": entry["path"], key: call[key]})
    elif path.startswith(("/api/hosts/mac/", "/api/hosts/ip/")):
        kind = path.split("/")[3]
        entry["path"] = f"/api/hosts/{kind}/***"
        if "?fields=" in path:
            entry["path"] += "?fields=ip,mac" if path.endswith("?fields=ip,mac") else "?fields=ip,mac,***"
            if call.get("response"):
                entry["response"] = '{"matched":true}'
        else:
            entry["request"] = "GET " + entry["path"]
            count = call.get("field_count")
            if type(count) is int:
                entry.update(field_count=count, response=json.dumps(dict(path=entry["path"], field_count=count)))
    # 清除和回读的详情可能回显终端或属性。分享时仅保留结果，不复制动态消息。
    if path in (HOSTS_PATH, "/api/policies") or path.startswith(("/api/hosts/ip/", "/api/hosts/mac/", "/api/hosts?")):
        entry["message"] = {"success": t("api.share.success"), "failed": t("api.share.failed"), "preview": t("api.share.preview"),
                            "not_executed": t("api.share.not_executed")}.get(entry.get("outcome"), t("api.share.unknown"))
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


# ─── Admin API · 网络树 ──────────────────────────────

def _segment_tree(root, safe):
    """只展示节点和地址范围，不透传其他元数据或认证信息。"""
    counts = {"node_count": 0, "range_count": 0}

    def visit(node):
        if not isinstance(node, dict):
            raise ValueError
        name, description = node.get("name"), node.get("description")
        nodes = [] if node.get("nodes") is None else node["nodes"]
        ranges = [] if node.get("ranges") is None else node["ranges"]
        if (not isinstance(name, str) or not name.strip()
                or description is not None and not isinstance(description, str)
                or not isinstance(nodes, list) or not isinstance(ranges, list)
                or not all(isinstance(r, str) and r.strip() for r in ranges)):
            raise ValueError
        counts["node_count"] += 1
        counts["range_count"] += len(ranges)
        result = dict(name=safe(name, name=True),
                      nodes=[visit(child) for child in nodes],
                      ranges=[safe(r) for r in ranges])
        if description is not None:
            result["description"] = safe(description)
        return result

    return dict(node=visit(root), **counts)


def _segment_response(raw, shown):
    """面板保留 GET 的字段缺省和 null，字段值仅取自脱敏后的树。"""
    result = {key: None if raw[key] is None else shown[key]
              for key in ("name", "description", "ranges") if key in raw}
    if "nodes" in raw:
        result["nodes"] = None if raw["nodes"] is None else [
            _segment_response(child, view) for child, view in zip(raw["nodes"], shown["nodes"])]
    return result


def admin_segments(server, username, password, fingerprint="", *, operation="", value="", revision="", scope=""):
    """浏览、预览或确认一次修改。客户端只提交动作、范围和预览标记。"""
    calls = []

    node_change = operation in ("create", "remove")
    # 环境版本只约束预览确认。保存其他场景的配置不影响已创建节点的归属。
    owner = (scope[0] if isinstance(scope, tuple) else scope, server, username)
    if (operation not in ("", "add", "delete", "create", "remove") or not isinstance(value, str)
            or (not operation and (revision or value)) or (operation == "remove" and value)):
        return _result(calls, error=t("api.admin.changed"))
    try:
        values = segments.parse_values(operation, value)
    except ValueError as exc:
        return _result(calls, error=str(exc))

    login, tree = _admin_requests()
    body = urllib.parse.urlencode(dict(grant_type="password", client_id=ADMIN_CLIENT_ID,
                                      username=username, password=password)).encode()
    login, raw = _call(server, login, config.LOGIN_TIMEOUT, fingerprint, body=body)
    if login["message"]:
        return _result([login])
    token = (_json_object(raw) or {}).get("access_token")
    if not isinstance(token, str) or not re.fullmatch(r"[A-Za-z0-9._~+/-]+=*", token):
        login["message"] = t("api.admin.invalid_token")
        return _result([login])
    login.update(outcome="success", message=t("api.login.success"), response=MASKED_TOKEN)

    calls.append(login)
    auth = "Bearer " + token
    # 服务器 IP 按完整地址匹配，避免把 .128 当成 .1 的回显。凭据仍按原规则脱敏。
    address = re.compile(r"(?<!\d)" + re.escape(server) + r"(?!\d)") if re.fullmatch(r"[0-9.]+", server) else None
    secrets = _web_secrets("" if address else server, "", password, token)

    def safe(value, *, name=False):
        decoded = urllib.parse.unquote_plus(value)
        if username in (value, decoded) or (address and (address.search(value) or address.search(decoded))):
            return t("api.redacted.sensitive")
        return _safe_text(value, secrets, policy_name=name)

    def read(step=None, *, whole=False):
        request = tree.copy()
        if step:
            # 为连续 GET 预留一秒间隔，不重试受限或超时的操作。
            time.sleep(1)
            request["step"] = step
            if not whole:
                request.update(path=SEGMENT_TARGET, request="GET " + SEGMENT_TARGET)
        call, raw = _call(server, request, config.QUERY_TIMEOUT, fingerprint, auth)
        calls.append(call)
        if call["message"]:
            return None, None
        try:
            root = (_json_object(raw) or {}).get("node")
            data = _segment_tree(root, safe)
            response = json.dumps({"node": _segment_response(root, data["node"])}, ensure_ascii=False)
        except (ValueError, RecursionError):
            call["message"] = t("api.admin.invalid_tree")
            return None, None
        nodes, ranges = data["node_count"], data["range_count"]
        call.update(outcome="success", message=t("api.admin.loaded", nodes=nodes, ranges=ranges),
                    node_count=nodes, range_count=ranges, response=response)
        return root, data

    root, data = read()
    if not data:
        return _result(calls)
    target, path = segments.select(root, data, owner)
    if not operation:
        return _result(calls, data)
    if not node_change:
        if not target:
            return _result(calls, error=data["edit_message"])
        original, subtree = read(t("api.admin.target"))
        if not subtree:
            return _result(calls)
        if not segments.complete_leaf(original, subtree["node"]) or subtree["node"] != target:
            segments.set_owned(owner)
            return _result(calls, error=t("api.admin.changed"))
    current = segments.digest([scope, server, username, path, root if node_change else original, operation, value])
    if revision and current != revision:
        return _result(calls, error=t("api.admin.changed"))
    if operation in ("create", "add") and not segments.can_display(values, safe):
        return _result(calls, error=t("api.admin.masked_range"))
    try:
        updated = (segments.change_node(root, data, operation, values) if node_change
                   else segments.change(root, target, operation, values))
    except ValueError as exc:
        return _result(calls, error=str(exc))
    if operation == "remove":
        values = target["ranges"]
    step = t("api.admin." + operation) if node_change else t("api.admin.update")
    put = dict(api="Admin API", step=step, method="PUT", path=SEGMENTS_PATH,
               request_headers={"Content-Type": "application/json", "Accept": "application/json"},
               request=json.dumps(updated, ensure_ascii=False))
    if not revision:
        preview = _preview_result([put])
        preview["message"] = put["message"] = t("api.admin.preview_tree" if node_change else "api.admin.preview")
        preview["api_calls"] = _result(calls)["api_calls"] + [put]
        preview["data"].update(value=value, values=values, revision=current)
        return preview

    put, raw = _call(server, put, config.QUERY_TIMEOUT, fingerprint, auth, put["request"].encode())
    calls.append(put)
    if put["message"]:
        status = put["http_status"]
        if put["sent"] and (not status or status in (200, 408) or status >= 500):
            segments.set_owned(owner)
            put.update(outcome="unknown", message=put["message"] + " " + t("api.admin.unverified"))
        return _result(calls)
    warnings = (_json_object(raw) or {}).get("warnings")
    if isinstance(warnings, list):
        put.update(warning_count=len(warnings), response=json.dumps({"warning_count": len(warnings)}))
    put.update(outcome="success", message=t("api.admin.accepted"))

    raw_after, after = read(t("api.admin.verify_tree" if node_change else "api.admin.verify"), whole=node_change)
    check = calls[-1]
    if operation == "create":
        created = after and segments.verified_creation(root, raw_after, after, values)
        verified = created is not None
    elif operation == "remove":
        verified = raw_after == updated
    else:
        verified = after and segments.complete_leaf(raw_after, after["node"]) and segments.verified(updated, after["node"])
    if not verified:
        segments.set_owned(owner)
        reason = check["message"] + " " if not after else ""
        check.update(outcome="unknown", message=reason + t("api.admin.unverified"))
        return _result(calls)
    if node_change:
        segments.set_owned(owner, created if operation == "create" else None)
        segments.select(raw_after, after, owner)
        if operation == "create":
            values = segments.added_ranges(created, values)
        after.update(value="\n".join(values), values=values)
        check["message"] = t("api.admin.created") if operation == "create" else t("api.admin.removed")
        return _result(calls, after)

    target.update(after["node"])
    if len(path) == 1:
        root["nodes"] = [raw_after if n["name"] == segments.TARGET else n for n in root["nodes"]]
        if data["can_remove"]:
            segments.set_owned(owner, raw_after)
        segments.select(root, data, owner)
    data["range_count"] += len(values) if operation == "add" else -len(values)
    if operation == "add":
        values = segments.added_ranges(target, values)
    data.update(value="\n".join(values), values=values)
    check["message"] = t("api.admin.added") if operation == "add" else t("api.admin.deleted")
    return _result(calls, data)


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
        login["message"] = t("api.login.invalid")
        return login, None
    login.update(outcome="success", message=t("api.login.success"), response=t("api.redacted.jwt"))
    return login, token


def _web_secrets(server, username, password, token):
    return server, username, password.strip(), security.obfuscate(password), token, token[:8]


def _dex_candidates(items, safe_field):
    """仅提取已验证的 fsapi_<Tag> 命名。重名内部字段不参与映射。"""
    counts = Counter(item["name"] for item in items)
    properties = []
    for item in items:
        name, label = item["name"], item.get("label")
        tag = name.removeprefix("fsapi_")
        if (tag == name or counts[name] != 1 or item.get("type") != "string"
                or not valid_property_tag(tag) or not isinstance(label, str)
                or not label.strip() or len(label) > 256
                or any(safe_field(v) != v for v in (name, label))):
            continue
        properties.append(dict(name=name, label=label, tag=tag))
    return properties


def webapi_dex_fields(server, username, password, fingerprint=""):
    return _web_catalog(server, username, password, fingerprint, dex_only=True)


def test_webapi(server, username, password, fingerprint=""):
    return _web_catalog(server, username, password, fingerprint)


def _web_catalog(server, username, password, fingerprint, *, dex_only=False):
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
        fields["message"] = t("api.fields.invalid")
        return _result(calls)
    # 短账号可能是合法字段名的一部分，例如 api 和 fsapi_。仅对账号按完整值匹配。
    secrets = _web_secrets(server, "", password, token)

    def safe_field(value):
        if username in (value, urllib.parse.unquote_plus(value)):
            return t("api.redacted.sensitive")
        return _safe_text(value, secrets)

    if dex_only:
        properties = _dex_candidates(items, safe_field)
        names = [p["name"] for p in properties]
        fields.update(outcome="success", message=t("api.fields.candidates", count=len(names)),
                      fields=names, response=_field_preview(names))
        return _result(calls, {"properties": properties})
    count = len(items)
    names = [safe_field(item["name"]) if len(item["name"]) <= 256 else t("api.redacted.field")
             for item in items]
    # 只展示字段名，不透传描述、链接等其他未知字段。
    fields.update(outcome="success", message=t("api.fields.success", count=count), fields=names,
                  response=_field_preview(names))
    return _result(calls, {"field_count": count})


def _missing_endpoint(message, kind, address):
    """仅在 Web API 明确指出本次查询地址不存在时判定未找到。"""
    if not isinstance(message, str):
        return False
    match = re.fullmatch(rf"""Unable to find endpoint with {kind} address ['"]?([0-9a-f.:-]+?)['"]?\.?""",
                         message, re.I)
    if not match:
        return False
    if kind == "mac":
        return validate_mac(match[1])[0] and normalize_mac(match[1]) == address
    return match[1] == address


def _host_get(server, token, kind, address, tags, fingerprint):
    path = f"/api/hosts/{kind}/{address}"
    # 独立查询不限制字段。安全事件定位仍只取地址及明确映射的属性。
    if tags is not None:
        path += "?fields=ip,mac" + "".join(",fsapi_" + tag for tag in tags)
    step = t("api.step.read") if tags else t("api.step.lookup")
    request = dict(api="Web API", step=step, method="GET", path=path, request="",
                   request_headers={"Accept": "application/hal+json"})
    call, raw = _call(server, request, config.QUERY_TIMEOUT, fingerprint, token)
    obj = _json_object(raw) or {}
    if call["http_status"] == 404 and not call["too_large"]:
        if _missing_endpoint(obj.get("message"), kind, address):
            call["message"] = t("api.host.not_found")
        else:
            call["message"] = t("api.host.not_found_http")
    return call, obj


def webapi_host(server, username, password, kind, address, tags=(), fingerprint="", *, expected_ip=""):
    """安全事件定位与回读。提交前传入定位时的 expected_ip，拒绝目标漂移。"""
    if kind == "mac" and validate_mac(address)[0]:
        address = normalize_mac(address)
    elif kind != "ip" or not valid_host_ip(address):
        return dict(success=False, message=t("api.host.invalid_address"), data={}, api_calls=[])
    if expected_ip != "" and not valid_host_ip(expected_ip):
        return dict(success=False, message=t("api.host.relocate"), data={}, api_calls=[])
    if (not isinstance(tags, (list, tuple)) or len(tags) > 3
            or not all(valid_property_tag(tag) for tag in tags) or len(set(tags)) != len(tags)):
        return dict(success=False, message=t("api.host.invalid_mapping"), data={}, api_calls=[])
    login, token = _web_login(server, username, password, fingerprint)
    if not token:
        return _result([login])
    call, obj = _host_get(server, token, kind, address, tags, fingerprint)
    calls = [login, call]
    if call["message"]:
        return _result(calls)
    host = obj.get("host")
    if not isinstance(host, dict) or not valid_host_ip(host.get("ip")):
        call["message"] = t("api.host.no_ip")
        return _result(calls)
    ip = host["ip"]
    mac = normalize_mac(host["mac"]) if validate_mac(host.get("mac"))[0] else ""
    if ((kind == "mac" and mac != address) or (kind == "ip" and ip != address)
            or (expected_ip and ip != expected_ip)):
        call["message"] = t("api.host.changed")
        return _result(calls)

    # 仅返回指定的字符串值及其更新时间。缺失字段不等同于已清除。
    fields = host.get("fields")
    if tags and not isinstance(fields, dict):
        call["message"] = t("api.host.no_fields")
        return _result(calls)
    selected, values = {}, {}
    secrets = _web_secrets(server, username, password, token)
    for tag in tags:
        name = "fsapi_" + tag
        if name not in fields:
            continue
        item = fields[name]
        if not isinstance(item, dict) or not isinstance(item.get("value"), str):
            call["message"] = t("api.host.not_string")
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
    message = t("api.host.located")
    if tags:
        message = t("api.host.read", count=len(values)) if values else t("api.host.empty")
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


def _parse_fsapi(raw, action, list_name, expected_mac=None, *, host_ip=None):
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
    # 其他列表的成功回执不能用于写入确认，检查时也不能据其错误认定当前列表缺失。
    if (code == "FSAPI_OK" or expected_mac) and any(
            not list_name or item.get("NAME") != list_name for item in root.iter("LIST")):
        return "", ""
    # 回执可以省略成员，明确返回时须与本次写入的 MAC 一致。
    if expected_mac:
        try:
            target = normalize_mac(expected_mac)
            if any(normalize_mac(item.text) != target for item in root.iter("VALUE")):
                return "", ""
        except ValueError:
            return "", ""
    return code, status.findtext("MESSAGE", "").strip()


def _preview(text, limit):
    encoded = text.encode()
    if len(encoded) <= limit:
        return text
    return encoded[:limit - 3].decode("utf-8", errors="ignore") + "…"


def _safe_text(text, secrets, *, policy_name=False):
    if re.search(r"[\ud800-\udfff]", text):
        return t("api.redacted.invalid")
    decoded = urllib.parse.unquote_plus(text)
    # URL 可能嵌在描述中。检查原文和解码后的登录信息。
    if any(re.search(r"//[^/\s?#]+@", value) for value in (text, decoded)):
        return t("api.redacted.sensitive")
    # Basic Windows 等策略名并非认证头。独立的 Basic 凭据解码后含有冒号。
    marker = r"password|token|authorization|basic\s|bearer\s|jwt|secret"
    if policy_name:
        marker = r"(?:password|token|authorization|jwt|secret)\s*[:=]|bearer\s"
        for word in re.findall(r"\bbasic(?:\s+|\+)([a-z0-9+/]+)", urllib.parse.unquote(text), re.I):
            try:
                if b":" in base64.b64decode(word + "=="):
                    return t("api.redacted.sensitive")
            except ValueError:
                continue
    if (any(s and (s in text or s in decoded) for s in secrets)
            or re.search(marker + r"|\beyJ[\w-]+\.", decoded, re.I)):
        return t("api.redacted.sensitive")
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
    code, message = _parse_fsapi(raw, action, list_name, value) if raw else ("", "")
    if code:
        call.update(_safe_status(code, message, (server, account, username, password.strip(),
                                                 auth[:8], security.obfuscate(password))))
    status = "failed"
    if not code:
        call["message"] = call["message"] or t("api.dex.invalid")
    elif (writing and adding and call["sent"] and (code != "FSAPI_OK" or not call["message"])
          and re.search(r"already (?:exists?|present|in (?:the )?list)\b|已存在", message, re.I)):
        call.update(outcome="failed", message=t("api.dex.exists"))
        status = "exists"
    elif code != "FSAPI_OK" and call["sent"]:
        call["outcome"] = "failed"
        call["message"] = call["message"] or t("api.dex.business_error")
    elif probe and not adding and not call["message"]:
        # 测试 MAC 清理只看 HTTP 200 和 FSAPI_OK，不依赖删除提示或列表计数。
        call.update(outcome="success", message=t("api.dex.test_removed"))
    elif not call["message"]:
        _check_success(call, message, writing, adding)
    if probe:
        # 只有明确新增了本次测试值，才允许自动删除。
        expected = r"(?:successfully )?added(?: values?)? to (?:the )?\[1\] lists?\.?"
        if adding and call["outcome"] == "success" and not re.fullmatch(expected, message, re.I):
            call.update(outcome="unknown", message=t("api.dex.unconfirmed"))
        if call["outcome"] == "unknown":
            status = "review"
        elif call["http_status"] == 403 or code == "FSAPI_BAD_PERMISSIONS":
            status = "denied"
            call["message"] = t("api.dex.denied")
        elif (adding and code == "FSAPI_BAD_REQUEST_DATA" and call["http_status"] in (200, 400)
              and _missing_list(message, list_name)):
            status = "missing"
            call["message"] = t("api.dex.missing")
    if call["outcome"] == "unknown":
        call["message"] = t("api.dex.review", message=call["message"])
    error = probe and adding and call["outcome"] != "success"
    return _result([call], {"list_status": status} if error else {})


def _missing_list(message, name):
    # 只有明确指出缺少本次目标的业务错误能标记列表缺失。HTTP 404 本身不足以判断。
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
        call["message"] = t("api.dex.conflict")
        return
    detail = t("api.dex.success", step=call["step"]) if writing else t("api.dex.authenticated")
    call.update(outcome="success", message=detail)


def test_fsapi_auth(server, account, username, password, fingerprint=""):
    return _dex(server, account, username, password, fingerprint, "add_list_values")


def fsapi_add_list_value(server, account, username, password, list_name, value, fingerprint="", *, probe=False):
    return _dex(server, account, username, password, fingerprint, "add_list_values", list_name, value, probe)


def fsapi_delete_list_value(server, account, username, password, list_name, value, fingerprint="", *, probe=False):
    return _dex(server, account, username, password, fingerprint, "delete_list_values", list_name, value, probe)
