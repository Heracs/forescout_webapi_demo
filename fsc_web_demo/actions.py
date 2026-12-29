"""本地环境管理和按活动环境限定的业务操作。"""
import ipaddress
import json
import re
import secrets
import sqlite3
import threading
import time
from contextlib import contextmanager, nullcontext

from . import config, forescout, security, storage
from .mac import normalize_mac
from .security import deobfuscate, obfuscate


class ActionError(ValueError):
    def __init__(self, message, status=400, data=None):
        super().__init__(message)
        self.status = status
        self.data = data or {}


# DEX 写入与环境变更共用一把锁。忙时直接提示，不让旧操作排队。
write_lock = threading.Lock()
# 仅保留最新一轮，空字典表示没有可执行的选测。与业务写入共用互斥。
_list_round = {}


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
            raise ActionError("已有申请记录或待清理项，更换服务器请新建环境。", 409)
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
    values.update(name=name, description=form.get("description", "").strip(),
                  version=old.get("version", 0) + 1)
    if target:
        values["id"] = target["id"]
        if old["server"] != values["server"]:
            storage.set_event_mapping(db, target["id"], None)
        if "dexapi_summary" in values:
            storage.invalidate_list_checks(db, target["id"])
    env_id = storage.save_environment(db, values)
    storage.set_active(db, env_id)
    storage.set_save_details(db, form.get("save_details") == "yes")
    return "环境配置已保存。"


def change_environment(operation, form):
    global _list_round
    with _exclusive_write():
        with storage.connection(write=True) as db:
            current = check_context(db, form)
            environments = storage.list_environments(db)
            target = next((e for e in environments if str(e["id"]) == form.get("environment_id")), None)
            _list_round = {}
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
                    raise ActionError("有申请记录或待清理项，请保留环境。", 409)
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
                "list_checks": storage.list_checks(db, env_id) if active else {},
                "pending_cleanups": storage.pending_cleanups(db, env_id) if active else [],
                "save_details": storage.save_details_enabled(db)}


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


def certificate(operation, form):
    global _list_round
    current = _test_environment(form)
    server = normalize_server(form.get("server", ""))
    if operation not in ("inspect", "trust", "clear"):
        raise ActionError("不支持的证书操作。")
    if operation != "inspect":
        if not current or current["server"] != server:
            raise ActionError("请先保存目标环境，再更改证书信任。")
        if form.get("confirm") != "yes":
            raise ActionError("请先核对证书并确认操作。")
    fingerprint = ""
    if operation != "clear":
        try:
            fingerprint = security.certificate_fingerprint(server)
        except OSError:
            raise ActionError("无法读取证书，请检查服务器地址和 HTTPS 连接。") from None
        if operation == "inspect":
            with storage.connection() as db:
                check_context(db, form)
            return {"success": True, "message": "请通过可信渠道核对 SHA-256 指纹。",
                    "data": {"server": server, "fingerprint": fingerprint}, "api_calls": []}
        if not re.fullmatch("[0-9a-f]{64}", fingerprint) or fingerprint != form.get("fingerprint"):
            raise ActionError("证书指纹不一致，请重新获取并核对。", 409)

    # 握手完成后才取得互斥并复核版本。变更信任后先前的测试结论不再适用。
    with _exclusive_write(), storage.connection(write=True) as db:
        check_context(db, form)
        _list_round = {}
        storage.invalidate_list_checks(db, current["id"])
        storage.save_environment(db, dict(id=current["id"], version=current["version"] + 1,
            cert_fingerprint=fingerprint, webapi_summary="", webapi_tested_at="",
            dexapi_summary="", dexapi_tested_at=""))
    message = "已固定该环境的证书指纹。" if fingerprint else "已恢复系统证书验证。"
    return {"success": True, "message": message, "data": {}, "api_calls": []}


def _log_details(calls):
    if not calls:
        return None
    return json.dumps({"safe_calls": [forescout.share_call(c) for c in calls]}, ensure_ascii=False)


def test_connection(service, form):
    global _list_round
    if service not in ("webapi", "dexapi"):
        raise ActionError("未知的连接测试。")
    current = _test_environment(form)
    values = resolve_credentials(form, current, service)
    server = values["server"]
    pin = current["cert_fingerprint"] if current and current["server"] == server else ""
    saved = current is not None and all(current[k] == v for k, v in values.items())

    # 两侧均为短事务，等待网络期间不占用连接或互斥锁。
    password = deobfuscate(values[service + "_password"])
    if service == "webapi":
        result = forescout.test_webapi(server, values["webapi_username"], password, fingerprint=pin)
    else:
        # 认证期间不持锁。用对象身份排除比新一轮更晚返回的旧认证。
        with _exclusive_write():
            _list_round = attempt = {}
        result = forescout.test_fsapi_auth(server, values["dexapi_account"],
                                          values["dexapi_username"], password, fingerprint=pin)
    data = result["data"]
    data["persisted"] = False
    optional = service == "dexapi" and form.get("check_lists") == "yes"
    if optional and not (saved and result["success"]):
        data["check_notice"] = "请先保存当前 DEX 配置并通过本次认证，未检查演示列表。"
    with (_exclusive_write() if service == "dexapi" else nullcontext()), storage.connection(write=saved) as db:
        if service == "dexapi" and attempt is not _list_round:
            raise ActionError("环境或 DEX 测试已变化，请核对最新结果。", 409)
        if not saved:
            check_context(db, form)
            return result
        calls = result["api_calls"]
        details = _log_details(calls) if storage.save_details_enabled(db) else None
        outcome = calls[-1]["outcome"] if calls else "not_executed"
        tested_at = storage.record_test(db, current["id"], current["version"], service,
                                        result["message"], outcome, details)
        if not tested_at:
            raise ActionError("测试期间环境或配置已变化，请刷新后重新测试。", 409)
        data.update(persisted=True, summary=result["message"], tested_at=tested_at)
        if optional and result["success"]:
            attempt.update(check_id=secrets.token_hex(16), env_id=current["id"], version=current["version"],
                           index=0, expires=time.monotonic() + 300)
            data.update(check_id=attempt["check_id"], lists=list(config.DEMO_LISTS))
    return result


def check_list(form):
    """一个请求完成一个固定列表的添加和必要清理。前端不提供 MAC 或连接信息。"""
    if form.keys() - {"active_id", "active_version", "check_id", "list_name"}:
        raise ActionError("列表检查不接受额外目标或连接参数。")
    name = form.get("list_name")
    with _exclusive_write():
        with storage.connection(write=True) as db:
            env = check_context(db, form)
            batch = _list_round
            if batch and time.monotonic() >= batch["expires"]:
                batch.clear()
            if (not batch or not env or batch["check_id"] != form.get("check_id")
                    or (env["id"], env["version"]) != (batch["env_id"], batch["version"])
                    or name != config.DEMO_LISTS[batch["index"]]):
                raise ActionError("列表检查已过期、重复或顺序不符，请重新测试 DEX。", 409)
            _require_dex(env)
            mac = "02" + secrets.token_hex(5)
            args = _list_args(env, name, mac)
            log_id = storage.begin_list_check(db, env["id"], name, mac)
            save_details = storage.save_details_enabled(db)
        batch["index"] += 1
        if batch["index"] == len(config.DEMO_LISTS):
            batch.clear()

        calls = []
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
        if status == "review":
            message += "请在原列表核对临时 MAC。"
        stopped = False
        try:
            with storage.connection(write=True) as db:
                details = _log_details(calls) if save_details else None
                storage.finish_list_check(db, env["id"], log_id, status, message, status == "review", details)
        except sqlite3.Error:
            batch.clear()
            stopped = True
            status, message = "review", "结果保存失败，已停止后续检查。请核对原列表的临时 MAC。"
        cleanup = dict(id=log_id, list_name=name, mac=mac) if status == "review" else None
        data = dict(list_name=name, status=status, cleanup=cleanup, stopped=stopped)
        return dict(success=status == "available", message=message, data=data, api_calls=calls)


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
        raise ActionError("当前环境中不存在此申请。", 404)
    return env, row


def request_status(context, rid):
    with storage.connection() as db:
        _, row = _load_request(db, context, rid)
        return _result(row, "仅查询本地申请状态，未调用 Forescout API。")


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
    applicant = form.get("applicant", "").strip()
    department = form.get("department", "").strip()
    purpose = form.get("purpose", "").strip() or "Demo测试"
    raw = form.get("mac", "").strip()
    target = form.get("list_name", "").strip()
    if not applicant or not department:
        raise ActionError("请填写申请人和部门。")
    if target not in config.DEMO_LISTS:
        raise ActionError("请选择指定的演示列表。")
    try:
        mac = normalize_mac(raw)
    except ValueError as exc:
        raise ActionError(str(exc)) from None
    with storage.connection(write=True) as db:
        env = check_context(db, form)
        _require_dex(env)
        if storage.list_checks(db, env["id"]).get(target) == "missing":
            raise ActionError("该列表不存在，请在 Forescout 创建后重新检查。", 409)
        rid = storage.add_request(db, env["id"], applicant, department, raw, mac, target, purpose)
        if rid is None:
            raise ActionError("此 MAC 在当前环境和列表已有有效申请，请查看审批记录。", 409)
        return _result(storage.get_request(db, env["id"], rid), "申请已提交，等待审批。")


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
        return "api_failed", "已人工核实列表中没有该成员，批准未生效。"
    return "revoked", "已人工核实列表中没有该成员，撤销已生效。"


_REQUIRED = {"approve": "pending", "reject": "pending", "revoke": "approved", "confirm": "unknown"}


def _check_list_action(env, row, verb):
    if row["status"] != _REQUIRED[verb]:
        raise ActionError("申请状态已变化，请核对。", 409, _request_data(row))
    if row["list_name"] not in config.DEMO_LISTS:
        raise ActionError("原申请未指定有效的演示列表。")
    _require_dex(env)


def preview(context, kind, rid=None):
    with storage.connection() as db:
        if kind in ("webapi", "dexapi") and rid is None:
            check_context(db, context)
            return forescout.preview(kind)
        if kind not in ("approve", "revoke") or rid is None:
            raise ActionError("请选择可预览的操作。")
        env, row = _load_request(db, context, rid)
        _check_list_action(env, row, kind)
        return forescout.preview(kind, row["list_name"], row["mac_normalized"])


def process_request(context, rid, verb, form):
    if verb not in _REQUIRED or (verb != "confirm" and form):
        raise ActionError("不支持的审批操作或参数。")
    if verb in ("reject", "confirm"):
        with storage.connection(write=True) as db:
            env, row = _load_request(db, context, rid)
            if row["status"] != _REQUIRED[verb]:
                raise ActionError("申请状态已变化，请核对。", 409, _request_data(row))
            status, message = ("rejected", "申请已拒绝。") if verb == "reject" else _confirm(row, form)
            if not storage.transition(db, env["id"], rid, _REQUIRED[verb], status,
                                      expected_action=row["current_action"]):
                raise ActionError("申请状态已变化，请核对。", 409, _request_data(row))
            message += "未调用 Forescout API。"
            storage.log_request(db, env["id"], rid, verb, "success", message)
            return _result(storage.get_request(db, env["id"], rid), message)

    with _exclusive_write(context, rid):
        with storage.connection(write=True) as db:
            env, row = _load_request(db, context, rid)
            _check_list_action(env, row, verb)
            args = _list_args(env, row["list_name"], row["mac_normalized"])
            if not storage.transition(db, env["id"], rid, _REQUIRED[verb], "processing", verb):
                raise ActionError("申请状态已变化，请核对。", 409, _request_data(row))

        # 已提交处理权并关闭连接。仅向原目标发送一次，不依赖 Web API 或终端在线。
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
    elif outcome == "failed":
        status = "api_failed" if verb == "approve" else "approved"
    elif outcome == "not_executed":
        status = row["status"]
        message = "未执行。" + message
    else:
        status = "unknown"
    with storage.connection(write=True) as db:
        if not storage.transition(db, env_id, rid, "processing", status,
                                  verb if status == "unknown" else None, expected_action=verb):
            raise ActionError("本地处理状态已变化，请核对原列表。", 409,
                              _request_data(storage.get_request(db, env_id, rid)))
        details = _log_details(calls) if calls and storage.save_details_enabled(db) else None
        storage.log_request(db, env_id, rid, verb, outcome, message, details)
        return _result(storage.get_request(db, env_id, rid), message, outcome == "success", calls)


def request_logs(rid):
    with storage.connection() as db:
        env_id = storage.active_id(db)
        if not env_id or not storage.get_request(db, env_id, rid):
            raise ActionError("当前环境中不存在此申请。", 404)
        return storage.get_logs(db, env_id, rid)


def history(context, rid=None):
    with storage.connection(write=True) as db:
        env = check_context(db, context)
        if not env or (rid is not None and not storage.get_request(db, env["id"], rid)):
            raise ActionError("当前环境中不存在此记录。", 404)
        storage.expire_details(db)
        logs = storage.get_logs(db, env["id"], rid)
    return dict(success=True, message="历史摘要。", data={"logs": logs}, api_calls=[])


def history_detail(context, log_id):
    with storage.connection(write=True) as db:
        env = check_context(db, context)
        storage.expire_details(db)
        row = env and storage.get_log_detail(db, env["id"], log_id)
        if not row:
            raise ActionError("当前环境中不存在此记录。", 404)
    state, calls = row["detail_state"], []
    if state == "available":
        try:
            # 只识别当前版本脱敏后的存档，不向浏览器透传损坏的或旧版内容。
            entries = json.loads(row["details"])["safe_calls"]
            if not isinstance(entries, list) or not entries:
                raise ValueError
            for c in entries:
                if (not isinstance(c, dict) or not isinstance(c.get("path"), str)
                        or not isinstance(c.get("request_headers"), dict) or forescout.share_call(c) != c):
                    raise ValueError
            calls = [dict(c, copy_request=c["request"], copy_response=c["response"]) for c in entries]
        except (ValueError, TypeError, KeyError, RecursionError):
            state = "unsaved"
    message = {"expired": "调用详情已过期，仅保留摘要。", "local": "本地操作，未调用 API。",
               "unsaved": "未保存可用的调用详情。", "available": "已读取脱敏详情。"}[state]
    return dict(success=True, message=message, data={"detail_state": state}, api_calls=calls)
