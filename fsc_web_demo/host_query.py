"""Web API 只读查询。终端列表和详情仅在本次响应中展示。"""
import json
import re
from urllib.parse import unquote_plus, urlencode

from . import actions, config, forescout, storage
from .mac import normalize_mac, validate_mac
from .i18n import t

_SENSITIVE = r"cookie|credential|api[_-]?key|private[_-]?key|passwd|pwd"


def _redact(item, secrets, patterns, policy_name=False):
    """按 JSON 结构过滤，不截断列表，不把凭据、服务链接或认证头带回页面。"""
    if isinstance(item, list):
        return [_redact(x, secrets, patterns) for x in item]
    if isinstance(item, dict):
        policy = "policyId" in item or "ruleId" in item
        return {key: _redact(value, secrets, patterns, policy and key == "name") for key, value in item.items()
                if key in ("host", "ip", "mac", "id", "ipv6", "fields", "timestamp", "value", "user",
                           "hosts", "hostId", "policies", "policyId", "rules", "ruleId", "name")
                or (key.lower() not in ("link", "links", "_links", "href")
                    and not re.search(_SENSITIVE, unquote_plus(key), re.I)
                    and forescout._safe_text(key, patterns) == key)}
    if isinstance(item, str):
        decoded = unquote_plus(item)
        if item in secrets or decoded in secrets or re.search(rf"(?:{_SENSITIVE})\s*[:=]", decoded, re.I):
            return "***"
        return forescout._safe_text(item, patterns, policy_name=policy_name)
    return item


def _safe_response(obj, server, username, password, token):
    # 账号可能与正常属性同名（如 service）。仅按完整值隐藏账号，保留字段名。
    secrets = {s for s in forescout._web_secrets(server, username, password, token) if s}
    patterns = tuple(s for s in secrets if len(s) >= 6 and s != username)
    return _redact(obj, secrets, patterns)


def webapi_host_detail(server, username, password, kind, address, fingerprint="", expected_mac=""):
    if kind == "mac" and validate_mac(address)[0]:
        address = normalize_mac(address)
    elif kind != "ip" or not forescout.valid_host_ip(address):
        return dict(success=False, message=t("api.host.address_required"), data={}, api_calls=[])

    login, token = forescout._web_login(server, username, password, fingerprint)
    if not token:
        return forescout._result([login])
    call, obj = forescout._host_get(server, token, kind, address, None, fingerprint)
    calls = [login, call]
    if call["message"]:
        return forescout._result(calls)

    host = obj.get("host")
    if not isinstance(host, dict) or not isinstance(host.get("fields", {}), dict):
        call["message"] = t("api.host.invalid")
        return forescout._result(calls)
    # 按 MAC 查到的终端可以没有 IPv4。
    actual = host.get(kind)
    if kind == "mac":
        actual = normalize_mac(actual) if validate_mac(actual)[0] else None
    if actual != address:
        call["message"] = t("api.host.mismatch")
        return forescout._result(calls)
    # 从列表按 IP 打开详情时，避免把已重新分配的地址当成原终端。
    if expected_mac and validate_mac(host.get("mac"))[0] and normalize_mac(host["mac"]) != expected_mac:
        call["message"] = t("api.host.mac_changed")
        return forescout._result(calls)

    try:
        safe = _safe_response(obj, server, username, password, token)
        response = json.dumps(safe, ensure_ascii=False, allow_nan=False)
        pretty = json.dumps(safe, ensure_ascii=False, indent=2)
    except (ValueError, RecursionError):
        call["message"] = t("api.host.invalid")
        return forescout._result(calls)
    call.update(outcome="success", message=t("api.host.success"), response=response,
                pretty_response=pretty, field_count=len(safe["host"].get("fields", {})))
    return forescout._result(calls)


def _valid_id(value):
    return bool(re.fullmatch(r"0|-?[1-9][0-9]{0,18}", value)) and -(2**63) <= int(value) < 2**63


def _search_request(mode, form):
    if mode == "policies" and not form:
        return "/api/policies", t("api.search.policies")
    if mode == "policy":
        if set(form) != {"matchRuleId"} or not _valid_id(form["matchRuleId"]):
            raise actions.ActionError(t("api.search.invalid_id"))
        return "/api/hosts?" + urlencode(form), t("api.search.policy")
    if mode != "classification" or set(form).difference(forescout.CLASSIFICATION_FIELDS):
        raise actions.ActionError(t("api.search.invalid"))
    params = {key: form[key].strip() for key in forescout.CLASSIFICATION_FIELDS if form.get(key, "").strip()}
    if not params:
        raise actions.ActionError(t("api.search.required"))
    return "/api/hosts?" + urlencode(params), t("api.search.classification")


def _host_rows(items):
    rows = []
    for item in items:
        ip = item.get("ip") if forescout.valid_host_ip(item.get("ip")) else ""
        mac = normalize_mac(item["mac"]) if validate_mac(item.get("mac"))[0] else ""
        rows.append(dict(ip=ip, mac=mac, address=ip or mac))
    return rows


def _policy_option(item, key):
    if not isinstance(item, dict):
        raise ValueError
    name = item.get("name")
    identifier = str(item.get(key))
    if not isinstance(name, str) or not name.strip() or not _valid_id(identifier):
        raise ValueError
    return dict(id=identifier, name=name)


def _policy_rows(items):
    rows = []
    for item in items:
        policy = _policy_option(item, "policyId")
        rules = item.get("rules", [])
        if not isinstance(rules, list):
            raise ValueError
        policy["rules"] = [_policy_option(rule, "ruleId") for rule in rules]
        rows.append(policy)
    return rows


def webapi_search(server, username, password, mode, form, fingerprint=""):
    path, step = _search_request(mode, form)
    login, token = forescout._web_login(server, username, password, fingerprint)
    if not token:
        return forescout._result([login])
    request = dict(api="Web API", step=step, method="GET", path=path, request="GET " + path,
                   request_headers={"Accept": "application/hal+json"})
    call, raw = forescout._call(server, request, config.QUERY_TIMEOUT, fingerprint, token)
    calls = [login, call]
    if call["message"]:
        return forescout._result(calls)

    catalog = mode == "policies"
    key = "policies" if catalog else "hosts"
    try:
        obj = forescout._json_object(raw) or {}
        safe = _safe_response(obj, server, username, password, token)
        items = safe.get(key)
        if not isinstance(items, list) or not all(isinstance(item, dict) for item in items):
            raise ValueError
        rows = _policy_rows(items) if catalog else _host_rows(items)
        response = json.dumps(safe, ensure_ascii=False, allow_nan=False)
        # 使用 Python 缩进，避免浏览器 JSON.parse 丢失策略、规则或终端 ID 的低位。
        pretty = json.dumps(safe, ensure_ascii=False, indent=2)
    except (ValueError, RecursionError):
        call["message"] = t("api.search.bad_policies" if catalog else "api.search.bad_hosts")
        return forescout._result(calls)
    if catalog:
        message = t("api.search.loaded", count=len(rows)) if rows else t("api.search.no_policies")
        call["policy_count"] = len(rows)
    else:
        message = t("api.search.matches", count=len(rows)) if rows else t("api.search.empty")
        call["host_count"] = len(rows)
    call.update(outcome="success", message=message, response=response, pretty_response=pretty)
    return forescout._result(calls, {key: rows})


def run(context, form, mode=None):
    if not mode:
        if "address" not in form or set(form).difference({"address", "expected_mac"}):
            raise actions.ActionError(t("api.host.only_one"))
        address = form["address"].strip()
        kind = "ip" if forescout.valid_host_ip(address) else "mac"
        if kind == "mac" and not validate_mac(address)[0]:
            raise actions.ActionError(t("api.host.address_required"))
        expected_mac = ""
        if "expected_mac" in form:
            if kind != "ip" or not validate_mac(form["expected_mac"])[0]:
                raise actions.ActionError(t("api.host.only_one"))
            expected_mac = normalize_mac(form["expected_mac"])
    with storage.connection() as db:
        env = actions.check_context(db, context)
        if not env:
            raise actions.ActionError(t("api.environment_required"))
        if not mode:
            tags = storage.event_mapping(db, env["id"]) or config.DEMO_TAGS

    credentials = (env["server"], env["webapi_username"], actions.saved_password(env, "webapi"))
    if mode:
        result = webapi_search(*credentials, mode, form, env["cert_fingerprint"])
    else:
        result = webapi_host_detail(*credentials, kind, address, env["cert_fingerprint"], expected_mac)
    with storage.connection() as db:
        actions.check_context(db, context)
    if not mode and result["success"]:
        result["data"]["tags"] = tags
    return result
