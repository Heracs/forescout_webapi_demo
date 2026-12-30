"""本地环境管理和按活动环境限定的业务操作。"""
import ipaddress
import re
import secrets
import sqlite3
import threading
from contextlib import contextmanager, nullcontext

from . import config, forescout, storage
from .mac import normalize_mac
from .security import deobfuscate, obfuscate


class ActionError(ValueError):
    def __init__(self, message, status=400, data=None):
        super().__init__(message)
        self.status = status
        self.data = data or {}


def saved_password(env, service):
    if not env[service + "_username"] or not env[service + "_password"]:
        raise ActionError("请先配置 Web API 账号。" if service == "webapi" else "请先配置 DEX 账号。")
    try:
        return deobfuscate(env[service + "_password"])
    except ValueError:
        raise ActionError("已保存的密码不可用，请重新配置。") from None


# DEX 写入与环境变更共用一把锁。忙时直接提示，不让旧操作排队。
write_lock = threading.Lock()


@contextmanager
def _exclusive_write(context=None, rid=None):
    if not write_lock.acquire(blocking=False):
        data = request_status(context, rid)["data"] if rid is not None else None
        raise ActionError("正在执行写操作，请稍后再试。", 409, data)
    try:
        yield
    finally:
        write_lock.release()


def normalize_server(value):
    match = re.fullmatch(r"(?:https://)?([a-z0-9.-]{1,253})(?::443)?/?",
                         value.strip().lower())
    if match:
        host = match[1]
        labels = host.split(".")
        if all(re.fullmatch(r"[0-9]+|0x[0-9a-f]+", label) for label in labels):
            try:
                if str(ipaddress.IPv4Address(host)) == host:
                    return host
            except ValueError:
                pass
        elif all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                 for label in labels):
            return host
    raise ActionError("请填写 IPv4 地址或域名，仅支持 HTTPS 443，不含账号或接口路径。")


def _account(form, current, service, server, saving):
    label, fields = {
        "webapi": ("Web API", ("webapi_username",)),
        "dexapi": ("DEX", ("dexapi_account", "dexapi_username")),
    }[service]
    account = {key: form.get(key, "").strip() for key in fields}
    key = service + "_password"
    password = form.get(key, "")
    if saving and not any(account.values()) and not password:
        return {**account, key: ""}
    if not all(account.values()):
        raise ActionError(f"请填写完整的 {label} 账号信息。")
    if password:
        encoded = obfuscate(password)
    else:
        if not (current and str(current["id"]) == form.get("environment_id")
                and str(current["version"]) == form.get("version")
                and current["server"] == server and current[key]
                and all(current[k] == v for k, v in account.items())):
            raise ActionError(f"请重新输入 {label} 密码。")
        encoded = current[key]
        try:
            deobfuscate(encoded)
        except ValueError:
            raise ActionError(f"已保存的 {label} 密码不可用，请重新输入。") from None
    return {**account, key: encoded}


def resolve_credentials(form, current, service=None):
    """指定一组做独立测试；保存时同时处理两组。返回值含混淆密码，仅供后端使用。"""
    current = current or {}
    server = normalize_server(form.get("server", ""))
    values = {"server": server}
    if service is not None:
        values.update(_account(form, current, service, server, saving=False))
        return values

    changed = current.get("server") != server
    if changed:
        if current.get("has_records") or current.get("has_cleanup"):
            raise ActionError("已有登记记录或待清理项，更换服务器请新建环境。", 409)
        values["cert_fingerprint"] = ""
    for group in ("webapi", "dexapi"):
        account = _account(form, current, group, server, saving=True)
        values.update(account)
        if changed or any(current.get(k) != v for k, v in account.items()):
            values[group + "_summary"] = ""
            values[group + "_tested_at"] = ""
    if not (values["webapi_password"] or values["dexapi_password"]):
        raise ActionError("请至少配置一组完整的 Web API 或 DEX 账号。")
    return values


def check_context(db, form):
    """复核页面打开时的活动环境。无活动环境时页面应明确传入两个 0。"""
    env_id = storage.active_id(db)
    active = storage.get_environment(db, env_id) if env_id else None
    version = active["version"] if active else 0
    if (form.get("active_id") != str(env_id)
            or form.get("active_version") != str(version)):
        raise ActionError("当前环境或配置已变化，请刷新页面后重试。", 409)
    return active


def _save(db, form, current, target, environments):
    name = form.get("name", "").strip()
    if not name:
        raise ActionError("请填写环境名称。")
    if any(e is not target and e["name"].casefold() == name.casefold() for e in environments):
        raise ActionError("环境名称已存在，请换一个名称。")
    if target and (not current or current["id"] != target["id"]):
        raise ActionError("请先切换到要编辑的环境。", 409)
    old = {**current, **target} if target else {}
    values = resolve_credentials(form, old)
    values.update(name=name, version=old.get("version", 0) + 1)
    if target:
        values["id"] = target["id"]
        if old["server"] != values["server"] or old["dexapi_account"] != values["dexapi_account"]:
            storage.set_event_mapping(db, target["id"], None)
    env_id = storage.save_environment(db, values)
    storage.set_active(db, env_id)
    return "环境配置已保存。"


def change_environment(operation, form):
    with _exclusive_write():
        with storage.connection(write=True) as db:
            current = check_context(db, form)
            environments = storage.list_environments(db)
            target = next((e for e in environments if str(e["id"]) == form.get("environment_id")), None)
            if not target:
                if operation == "save" and form.get("environment_id") == form.get("version") == "0":
                    return _save(db, form, current, None, environments)
                raise ActionError("目标环境不存在，请刷新页面。", 409)
            if form.get("version") != str(target["version"]):
                raise ActionError("环境版本已变化，请刷新页面。", 409)
            if operation == "save":
                return _save(db, form, current, target, environments)
            env_id = target["id"]
            is_active = current and current["id"] == env_id
            if operation == "delete":
                if form.get("confirm") != "yes":
                    raise ActionError("请确认删除环境。")
                if target["has_records"] or target["has_cleanup"]:
                    raise ActionError("有登记记录或待清理项，请保留环境。", 409)
                if is_active:
                    storage.set_active(db, 0)
                storage.delete_environment(db, env_id)
                return "环境已删除。"
            # 重新激活时递增版本，使切换 A → B → A 前的旧页面失效。
            change = {"id": env_id, "version": target["version"] + 1}
            if operation == "switch":
                if not target["enabled"]:
                    raise ActionError("请先启用该环境。", 409)
                storage.set_active(db, env_id)
                message = "已切换环境。"
            elif operation in ("enable", "disable"):
                change["enabled"] = int(operation == "enable")
                if is_active and operation == "disable":
                    storage.set_active(db, 0)
                message = "环境已启用。" if change["enabled"] else "环境已停用。"
            else:
                raise ActionError("不支持的环境操作。")
            storage.save_environment(db, change)
            return message


def page_data(include_requests=False):
    with storage.connection() as db:
        environments = storage.list_environments(db)
        env_id = storage.active_id(db)
        active = storage.get_environment(db, env_id) if env_id else None
        requests = []
        if active:
            active.update(next(e for e in environments if e["id"] == env_id))
            for key in ("webapi_password", "dexapi_password"):
                active[key + "_set"] = bool(active.pop(key))
            if include_requests:
                requests = storage.get_requests(db, env_id)
        return {"active": active, "environments": environments, "requests": requests,
                "mapping": storage.event_mapping(db, env_id) if active else {},
                "pending_cleanups": storage.pending_cleanups(db, env_id) if active else []}


def _test_environment(form):
    """新建表单即使与当前环境同名同址，也不能读取已保存的凭据或指纹。"""
    with storage.connection() as db:
        current = check_context(db, form)
        if form.get("environment_id") == form.get("version") == "0":
            return None
        if not current or (form.get("environment_id"), form.get("version")) != (
                str(current["id"]), str(current["version"])):
            raise ActionError("测试目标已变化，请刷新页面后重试。", 409)
        return current


def test_connection(service, form):
    if service not in ("webapi", "dexapi"):
        raise ActionError("未知的连接测试。")
    # 一次 DEX 测试使用同一套表单参数。网络调用期间不持有数据库连接。
    with _exclusive_write() if service == "dexapi" else nullcontext():
        current = _test_environment(form)
        values = resolve_credentials(form, current, service)
        server = values["server"]
        pin = current["cert_fingerprint"] if current and current["server"] == server else ""
        saved = current is not None and all(current[k] == v for k, v in values.items())
        password = deobfuscate(values[service + "_password"])
        if service == "webapi":
            result = forescout.test_webapi(server, values["webapi_username"], password, fingerprint=pin)
        else:
            args = (server, values["dexapi_account"], values["dexapi_username"], password)
            result = forescout.test_fsapi_auth(*args, fingerprint=pin)

        data = result["data"]
        data["persisted"] = saved
        with storage.connection(write=saved) as db:
            check_context(db, form)
            if saved:
                tested_at = storage.record_test(db, current["id"], current["version"], service, result["message"])
                data.update(summary=result["message"], tested_at=tested_at)
        if service == "dexapi" and result["success"]:
            # 列表检查只说明对应演示场景能否使用，不改变认证结论。
            env_id = current["id"] if saved else None
            data["checks"] = [_check_list(env_id, name, args, pin, result["api_calls"])
                              for name in config.DEMO_LISTS]
        return result


def _check_list(env_id, name, credentials, pin, calls):
    mac = "02" + secrets.token_hex(5)
    args = (*credentials, name, mac, pin)
    log_id = None
    if env_id:
        try:
            with storage.connection(write=True) as db:
                log_id = storage.begin_list_check(db, env_id, name, mac)
        except sqlite3.Error:
            return dict(list_name=name, status="failed", message="未能记录临时 MAC，已跳过检查。", cleanup=None)
    start = len(calls)
    try:
        added = forescout.fsapi_add_list_value(*args, probe=True)
        calls.extend(added["api_calls"])
        status = added["data"].get("list_status", "review")
        message = added["message"]
        if added["success"]:
            removed = forescout.fsapi_delete_list_value(*args, probe=True)
            calls.extend(removed["api_calls"])
            status = "available" if removed["success"] else "review"
            message = "临时值添加和清理均已确认。" if removed["success"] else "清理未确认。" + removed["message"]
    except Exception:
        status, message = "review", "测试中断，未取得可靠回执。"

    for call in calls[start:]:
        call["step"] += " · " + name
    if log_id and status != "review":
        try:
            with storage.connection(write=True) as db:
                storage.end_list_check(db, env_id, log_id)
        except sqlite3.Error:
            status, message = "review", "本地待清理记录未更新。"
    cleanup = None
    if status == "review":
        message += "请在原列表核对临时 MAC。"
        cleanup = dict(id=log_id, list_name=name, mac=mac)
    return dict(list_name=name, status=status, message=message, cleanup=cleanup)


def confirm_cleanup(form):
    log_id = form.get("log_id", "")
    if (form.get("confirm") != "yes" or not re.fullmatch(r"[1-9][0-9]{0,18}", log_id)
            or int(log_id) >= 2**63):
        raise ActionError("请核对原列表和临时 MAC，再确认已清理。")
    with _exclusive_write(), storage.connection(write=True) as db:
        env = check_context(db, form)
        if not env or not storage.confirm_cleanup(db, env["id"], int(log_id)):
            raise ActionError("当前环境没有这条待核对记录，请刷新页面。", 409)
    return dict(success=True, message="已记录人工核对结果，未调用 Forescout API。", data={}, api_calls=[])


# ─── MAC List ────────────────────────────────────────────

def _request_data(row):
    return dict(rid=row["id"], status=row["status"], request=row)


def _result(row, message, success=True, calls=None):
    return dict(success=success, message=message, data=_request_data(row), api_calls=calls or [])


def _load_request(db, context, rid):
    env = check_context(db, context)
    row = env and storage.get_request(db, env["id"], rid)
    if not row:
        raise ActionError("当前环境中不存在此登记。", 404)
    return env, row


def request_status(context, rid):
    with storage.connection() as db:
        _, row = _load_request(db, context, rid)
        return _result(row, "仅查询本地登记状态，未调用 Forescout API。")


def _require_dex(env):
    if not env or not all(env[k] for k in ("server", "dexapi_account", "dexapi_username", "dexapi_password")):
        raise ActionError("请先选择环境并配置完整的 DEX 账号。")


def _list_args(env, name, mac):
    try:
        password = deobfuscate(env["dexapi_password"])
    except ValueError:
        raise ActionError("已保存的 DEX 密码不可用，请重新输入。") from None
    return (env["server"], env["dexapi_account"], env["dexapi_username"],
            password, name, mac, env["cert_fingerprint"])


def submit_request(form):
    applicant = form.get("applicant", "").strip() or "演示用户"
    department = form.get("department", "").strip() or "IT"
    purpose = form.get("purpose", "").strip() or "Demo测试"
    raw = form.get("mac", "").strip()
    target = form.get("list_name", "").strip()
    if target not in config.DEMO_LISTS:
        raise ActionError("请选择指定的演示列表。")
    try:
        mac = normalize_mac(raw)
    except ValueError as exc:
        raise ActionError(str(exc)) from None
    with _exclusive_write():
        with storage.connection(write=True) as db:
            env = check_context(db, form)
            _require_dex(env)
            args = _list_args(env, target, mac)
            rid = storage.add_request(db, env["id"], applicant, department, raw, mac, target, purpose)
            if rid is None:
                raise ActionError("此 MAC 已登记或正在处理，请查看登记管理。", 409)
            row = storage.get_request(db, env["id"], rid)
        return _write_list(row, "approve", args)


def _confirm(row, form):
    action, decision = form.get("action"), form.get("decision")
    if (action not in ("approve", "revoke") or action != row["current_action"]
            or not row["confirmation_id"] or form.get("confirmation_id") != str(row["confirmation_id"])):
        raise ActionError("待核对的操作已变化，请刷新后重新核对。", 409, _request_data(row))
    if decision not in ("present", "absent"):
        raise ActionError("尚未核实列表成员，请保留结果未知。")
    if decision == "present":
        if action == "approve" and form.get("managed") != "yes":
            raise ActionError("请先确认该成员可由 Demo 管理，归属不清时保留结果未知。")
        return "approved", "已人工核实成员仍在列表，可由 Demo 管理。"
    if action == "approve":
        return "api_failed", "已人工核实列表中没有该成员，登记未生效。"
    return "revoked", "已人工核实列表中没有该成员，删除已生效。"


def preview(context, kind):
    if kind not in ("webapi", "dexapi"):
        raise ActionError("请选择可预览的操作。")
    with storage.connection() as db:
        check_context(db, context)
    return forescout.preview(kind)


def process_request(context, rid, verb, form):
    if verb not in ("revoke", "confirm") or (verb == "revoke" and form):
        raise ActionError("不支持的登记操作或参数。")
    with _exclusive_write(context, rid):
        with storage.connection(write=True) as db:
            env, row = _load_request(db, context, rid)
            if verb == "confirm":
                status, message = _confirm(row, form)
                if not storage.transition(db, env["id"], rid, "unknown", status,
                                          expected_action=row["current_action"]):
                    raise ActionError("登记状态已变化，请核对。", 409, _request_data(row))
                message += "未调用 Forescout API。"
                storage.log_request(db, env["id"], rid, verb, "success", message)
                return _result(storage.get_request(db, env["id"], rid), message)

            if row["list_name"] not in config.DEMO_LISTS:
                raise ActionError("原登记未指定有效的演示列表。")
            _require_dex(env)
            args = _list_args(env, row["list_name"], row["mac_normalized"])
            if not storage.transition(db, env["id"], rid, "approved", "processing", verb):
                raise ActionError("登记状态已变化，请核对。", 409, _request_data(row))
        return _write_list(row, verb, args)


def _write_list(row, verb, args):
    # 沿用旧库的动作值。登记与删除各调用一次 DEX，不持有数据库连接。
    operation = forescout.fsapi_add_list_value if verb == "approve" else forescout.fsapi_delete_list_value
    try:
        result = operation(*args)
        calls, message = result["api_calls"], result["message"]
        outcome = calls[-1]["outcome"]
    except Exception:
        # 协议层以外的意外中断也不能视为未发送，更不能回显原始异常。
        calls, outcome, message = [], "unknown", "未取得可靠回执，请核对原列表，勿重复发送。"
    try:
        return _finish(row, verb, outcome, message, calls)
    except sqlite3.Error:
        message = "本地结果保存失败，请核对原列表，勿重复发送。"
        try:
            return _finish(row, verb, "unknown", message, calls)
        except sqlite3.Error:
            # 两次事务均回滚时保留 processing，交给下次启动恢复。
            pending = dict(row, status="processing", current_action=verb)
            return _result(pending, message + "请重启 Demo 后确认。", False, calls)


def _finish(row, verb, outcome, message, calls):
    env_id, rid = row["environment_id"], row["id"]
    if outcome == "success":
        status = "approved" if verb == "approve" else "revoked"
    elif outcome in ("failed", "not_executed"):
        status = "api_failed" if verb == "approve" else "approved"
        if outcome == "not_executed":
            message = "未执行。" + message
    else:
        status = "unknown"
    with storage.connection(write=True) as db:
        if not storage.transition(db, env_id, rid, "processing", status,
                                  verb if status == "unknown" else None, expected_action=verb):
            raise ActionError("本地处理状态已变化，请核对原列表。", 409,
                              _request_data(storage.get_request(db, env_id, rid)))
        storage.log_request(db, env_id, rid, verb, outcome, message)
        return _result(storage.get_request(db, env_id, rid), message, outcome == "success", calls)
