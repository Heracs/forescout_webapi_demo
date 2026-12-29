"""安全事件演示。目标服务器、账号和写入属性只取自已保存的当前环境。"""
import sqlite3
from contextlib import nullcontext

from . import actions, forescout, hosts, storage
from .actions import ActionError
from .mac import validate_mac
from .security import deobfuscate

OPERATIONS = ("mapping", "fields", "locate", "query", "preview-update", "preview-clear", "update", "clear")


def _tags(mapping):
    tags = [mapping[k] for k in storage.EVENT_KEYS if mapping.get(k)]
    if not mapping.get("risk"):
        raise ActionError("请先配置风险等级属性。")
    if not all(forescout.valid_property_tag(tag) for tag in tags) or len(set(tags)) != len(tags):
        raise ActionError("请填写有效且不重复的 Property Tag。")
    return tags


def _password(env, service):
    if not env[service + "_username"] or not env[service + "_password"]:
        raise ActionError("请先配置 Web API 账号。" if service == "webapi" else "请先配置 DEX 账号。")
    try:
        return deobfuscate(env[service + "_password"])
    except ValueError:
        raise ActionError("已保存的密码不可用，请重新配置。") from None


def _execute(env, mapping, operation, form):
    server, pin = env["server"], env["cert_fingerprint"]
    kind, address = form.get("kind"), form.get("address", "").strip()
    expected = form.get("expected_ip", "").strip()
    if operation == "fields":
        return forescout.webapi_dex_fields(server, env["webapi_username"], _password(env, "webapi"), pin)
    if kind == "mac" and validate_mac(address)[0]:
        ip = expected
    elif kind == "ip" and forescout.valid_host_ip(address):
        ip = address
    else:
        raise ActionError("请检查终端地址和地址类型。")

    def read(tags=()):
        return forescout.webapi_host(server, env["webapi_username"], _password(env, "webapi"),
                                     kind, address, tags, pin, expected_ip=expected)

    if operation == "locate":
        return read()
    tags = _tags(mapping)
    if operation == "query":
        return read(tags)
    if not forescout.valid_host_ip(ip):
        raise ActionError("请先按 MAC 定位终端。")

    if operation in ("update", "preview-update"):
        level = form.get("level", "")
        if level not in ("HIGH", "MEDIUM", "LOW"):
            raise ActionError("请选择风险等级。")
        props = {mapping["risk"]: level}
        for key in ("threat", "source"):
            value = form.get(key, "").strip()
            if mapping[key] and value:
                if len(value) > 128 or not value.isprintable():
                    raise ActionError("事件来源和威胁类型须为 128 个字符以内的单行文本。")
                props[mapping[key]] = value
        send, payload = hosts.update, {"properties": props}
    else:
        send, payload = hosts.clear, {"tags": tags}
    if operation.startswith("preview-"):
        return hosts.preview(ip, **payload)
    if form.get("confirm") != "yes":
        raise ActionError("请先确认目标终端和操作范围。")
    actions._require_dex(env)
    password = _password(env, "dexapi")
    # 确认窗口中的 IP 只能用于核对。地址漂移或定位失败则不进行任何 DEX 写入。
    calls = []
    if kind == "mac":
        lookup = read()
        if not lookup["success"]:
            lookup["message"] += " 未执行 DEX 写入。"
            return lookup
        ip, calls = lookup["data"]["ip"], lookup["api_calls"]
    result = send(server, env["dexapi_account"], env["dexapi_username"], password, ip,
                  fingerprint=pin, **payload)
    result["api_calls"][:0] = calls
    return result


def run(context, operation, form):
    if operation not in OPERATIONS:
        raise ActionError("未知的安全事件操作。")
    saving = operation == "mapping"
    writing = operation in ("update", "clear")
    allowed = storage.EVENT_KEYS if saving else (
        "kind", "address", "expected_ip", "level", "threat", "source", "confirm")
    if form.keys() - set(allowed):
        raise ActionError("安全事件表单包含无效字段。")
    with actions._exclusive_write() if saving or writing else nullcontext():
        with storage.connection(write=saving) as db:
            env = actions.check_context(db, context)
            if not env:
                raise ActionError("请先配置并启用演示环境。")
            if saving:
                mapping = {k: form.get(k, "").strip() for k in storage.EVENT_KEYS}
                _tags(mapping)
                version = env["version"] + 1
                storage.set_event_mapping(db, env["id"], mapping)
                storage.save_environment(db, dict(id=env["id"], version=version))
                return dict(success=True, message="属性映射已保存。", api_calls=[],
                            data=dict(mapping=mapping, version=version))
            mapping = storage.event_mapping(db, env["id"])

        # 远端调用期间不持有 SQLite 连接。写操作与配置变更共用现有互斥锁。
        result = _execute(env, mapping, operation, form)
        calls = result["api_calls"]
        if operation.startswith("preview-") or not calls:
            return result
        try:
            with storage.connection(write=True) as db:
                actions.check_context(db, context)
                details = actions._log_details(calls) if storage.save_details_enabled(db) else None
                outcome = "not_executed" if writing and calls[-1]["api"] != "DEX" else calls[-1]["outcome"]
                storage.log_request(db, env["id"], None, "event_" + operation, outcome,
                                    result["message"], details)
        except sqlite3.Error:
            result["message"] += " 本地日志未保存，请勿因此重复发送。"
        return result
