"""单台终端的 Web API 只读查询。仅在本次响应中展示属性。"""
import json
import re
from urllib.parse import unquote_plus

from . import actions, config, forescout, storage
from .mac import normalize_mac, validate_mac

_SENSITIVE = r"cookie|credential|api[_-]?key|private[_-]?key|passwd|pwd"


def _redact(item, secrets, patterns):
    """按 JSON 结构过滤，不截断列表，不把凭据、服务链接或认证头带回页面。"""
    if isinstance(item, list):
        return [_redact(x, secrets, patterns) for x in item]
    if isinstance(item, dict):
        return {key: _redact(value, secrets, patterns) for key, value in item.items()
                if key in ("host", "ip", "mac", "id", "ipv6", "fields", "timestamp", "value", "user")
                or (key.lower() not in ("link", "links", "_links", "href")
                    and not re.search(_SENSITIVE, unquote_plus(key), re.I)
                    and forescout._safe_text(key, patterns) == key)}
    if isinstance(item, str):
        decoded = unquote_plus(item)
        if item in secrets or decoded in secrets or re.search(rf"(?:{_SENSITIVE})\s*[:=]", decoded, re.I):
            return "***"
        return forescout._safe_text(item, patterns)
    return item


def webapi_host_detail(server, username, password, kind, address, fingerprint=""):
    if kind == "mac" and validate_mac(address)[0]:
        address = normalize_mac(address)
    elif kind != "ip" or not forescout.valid_host_ip(address):
        return dict(success=False, message="请输入有效的 IPv4 或 MAC 地址。", data={}, api_calls=[])

    login, token = forescout._web_login(server, username, password, fingerprint)
    if not token:
        return forescout._result([login])
    call, obj = forescout._host_get(server, token, kind, address, None, fingerprint)
    calls = [login, call]
    if call["message"]:
        return forescout._result(calls)

    host = obj.get("host")
    if not isinstance(host, dict) or not isinstance(host.get("fields", {}), dict):
        call["message"] = "终端查询响应格式无效。"
        return forescout._result(calls)
    # 按 MAC 查到的终端可以没有 IPv4。仅核对本次实际查询的标识。
    actual = host.get(kind)
    if kind == "mac":
        actual = normalize_mac(actual) if validate_mac(actual)[0] else None
    if actual != address:
        call["message"] = "返回的终端与查询地址不一致。"
        return forescout._result(calls)

    try:
        # 账号可能与正常属性同名（如 service）。仅按完整值隐藏账号，保留字段名。
        secrets = {s for s in forescout._web_secrets(server, username, password, token) if s}
        patterns = tuple(s for s in secrets if len(s) >= 6 and s != username)
        safe = _redact(obj, secrets, patterns)
        response = json.dumps(safe, ensure_ascii=False, allow_nan=False)
    except (ValueError, RecursionError):
        call["message"] = "终端查询响应格式无效。"
        return forescout._result(calls)
    call.update(outcome="success", message="终端查询成功。", response=response,
                field_count=len(safe["host"].get("fields", {})))
    return forescout._result(calls)


def run(context, form):
    if set(form) != {"address"}:
        raise actions.ActionError("请只提交一个 IP 或 MAC 地址。")
    address = form["address"].strip()
    kind = "ip" if forescout.valid_host_ip(address) else "mac"
    if kind == "mac" and not validate_mac(address)[0]:
        raise actions.ActionError("请输入有效的 IPv4 或 MAC 地址。")
    with storage.connection() as db:
        env = actions.check_context(db, context)
        if not env:
            raise actions.ActionError("请先配置并启用演示环境。")
        tags = storage.event_mapping(db, env["id"]) or config.DEMO_TAGS

    result = webapi_host_detail(env["server"], env["webapi_username"], actions.saved_password(env, "webapi"),
                                kind, address, env["cert_fingerprint"])
    with storage.connection() as db:
        actions.check_context(db, context)
    if result["success"]:
        result["data"]["tags"] = tags
    return result
