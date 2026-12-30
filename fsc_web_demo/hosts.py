"""DEX Hosts。实测一次可更新多项，但批量清除只清掉最后一项。"""
import base64
import re

from . import config, forescout, security
from .i18n import t


def _invalid(message):
    return dict(success=False, message=message, data={}, api_calls=[])


def _requests(ip, properties, tags):
    """预览和发送共用，先校验全部属性，避免清除到一半才遇到错误输入。"""
    if not forescout.valid_host_ip(ip):
        raise ValueError(t("api.hosts.invalid_ip"))
    if isinstance(properties, dict) and tags is None:
        action = "update"
        tags = list(properties)
        for value in properties.values():
            if (not isinstance(value, str) or not value.strip()
                    or re.search(r"[\x00-\x08\x0b\x0c\x0e-\x1f\ud800-\udfff\ufffe\uffff]", value)):
                raise ValueError(t("api.hosts.empty"))
    elif properties is None and isinstance(tags, (list, tuple)):
        action = "delete"
    else:
        raise ValueError(t("api.hosts.select"))
    if (not 1 <= len(tags) <= 3 or not all(forescout.valid_property_tag(tag) for tag in tags)
            or len(set(tags)) != len(tags)):
        raise ValueError(t("api.hosts.tags"))

    groups = [properties] if action == "update" else [{tag: None} for tag in tags]
    calls = []
    for i, group in enumerate(groups, 1):
        step = t("api.step.update") if action == "update" else t("api.step.clear", index=i, total=len(groups))
        calls.append(dict(api="DEX", step=step, method="POST", path=forescout.HOSTS_PATH,
                          request_headers={"Content-Type": "application/xml", "Accept": "application/xml"},
                          request=forescout._build_fsapi_host_payload(action, ip, group),
                          requested_count=len(group)))
    return calls


def preview(ip, *, properties=None, tags=None):
    try:
        calls = _requests(ip, properties, tags)
    except ValueError as exc:
        return _invalid(str(exc))
    return forescout._preview_result(calls)


def _receipt(call, raw, action, ip, secrets):
    """先核对完整回执，再用脱敏摘录展示。数量表示处理项数，不能证明属性值变化。"""
    call["reported_count"] = None
    if not call["sent"]:
        return
    code, message = forescout._parse_fsapi(raw, action, None, host_ip=ip)
    if code:
        call.update(forescout._safe_status(code, message, secrets))
    if call["http_status"] in (400, 401, 403, 404, 405) or (code and code != "FSAPI_OK"):
        call.update(outcome="failed", message=call["message"] or t("api.hosts.denied"))
        return
    call["outcome"] = "unknown"
    if call["message"] or not code:
        call["message"] = t("api.hosts.review", message=call["message"] or t("api.hosts.invalid"))
        return

    # 实机 update 用 [3] properties，delete 和原厂示例用 1 properties。
    # 只从整串数字的开头匹配，超长数字视为矛盾，不尝试转成大整数。
    counts = re.findall(r"(?<![0-9])(-?[0-9]+)\]?\s*propert(?:y|ies)\b", message, re.I)
    if len(counts) == 1 and len(counts[0]) < 9:
        call["reported_count"] = int(counts[0])
    opposite = r"deleted?|clear(?:ed)?|removed?" if action == "update" else r"updated?"
    conflict = (rf"\b({opposite}|added|lists?|failed|failure|denied|error|not|cannot|unable|"
                r"unsuccessful|new\s+host)\b|失败|拒绝")
    targets = re.findall(r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b", message)
    if (any(addr != ip for addr in targets) or re.search(conflict, message, re.I)
            or (counts and call["reported_count"] != call["requested_count"])):
        call["message"] = t("api.hosts.conflict")
        return
    count = call["reported_count"]
    message = (t("api.hosts.unverified", step=call["step"]) if count is None
               else t("api.hosts.processed", step=call["step"], count=count))
    call.update(outcome="success", message=message)


def _send(server, account, username, password, ip, fingerprint, *, properties=None, tags=None):
    try:
        requests = _requests(ip, properties, tags)
    except ValueError as exc:
        return _invalid(str(exc))
    if not all(isinstance(s, str) and s.strip() for s in (server, account, username, password)):
        return _invalid(t("api.hosts.connection"))
    auth = base64.b64encode(f"{username}@{account}:{password}".encode()).decode("ascii")
    secrets = (server, account, username, password.strip(), auth[:8], security.obfuscate(password))
    action = "update" if properties is not None else "delete"
    data = dict(requested_count=sum(c["requested_count"] for c in requests), reported_count=None)
    calls = []
    for request in requests:
        call, raw = forescout._call(server, request, config.DEX_WRITE_TIMEOUT, fingerprint, "Basic " + auth)
        _receipt(call, raw, action, ip, secrets)
        calls.append(call)
        if call["outcome"] != "success":
            break
    if len(calls) == len(requests) and all(c["reported_count"] is not None for c in calls):
        data["reported_count"] = sum(c["reported_count"] for c in calls)
    result = forescout._result(calls, data)
    if action == "delete" and len(requests) > 1:
        if result["success"]:
            key = "api.hosts.clear_unverified" if data["reported_count"] is None else "api.hosts.cleared"
            result["message"] = t(key, count=len(calls))
        else:
            result["message"] = t("api.hosts.clear_stopped", done=len(calls) - 1,
                                  total=len(requests), message=result["message"])
    return result


def update(server, account, username, password, ip, properties, fingerprint=""):
    return _send(server, account, username, password, ip, fingerprint, properties=properties)


def clear(server, account, username, password, ip, tags, fingerprint=""):
    return _send(server, account, username, password, ip, fingerprint, tags=tags)
