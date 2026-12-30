"""本地环境管理和按活动环境限定的业务操作。"""
import ipaddress
import re
import secrets
import sqlite3
import threading
from contextlib import contextmanager, nullcontext

from . import config, forescout, storage
from .i18n import t
from .mac import normalize_mac
from .security import deobfuscate, obfuscate


class ActionError(ValueError):
    def __init__(self, message, status=400, data=None):
        super().__init__(message)
        self.status = status
        self.data = data or {}


_ACCOUNTS = {
    "webapi": ("Web API", ("webapi_username",)),
    "dexapi": ("DEX", ("dexapi_account", "dexapi_username")),
    "adminapi": ("Admin API", ("adminapi_username",)),
}


def saved_password(env, service):
    if not env[service + "_username"] or not env[service + "_password"]:
        raise ActionError(t({"webapi": "env.web_required", "dexapi": "env.dex_required",
                             "adminapi": "env.admin_required"}[service]))
    try:
        return deobfuscate(env[service + "_password"])
    except ValueError:
        raise ActionError(t("env.password_unavailable")) from None


# 外部写入与环境变更共用一把锁。忙时直接提示，不让旧操作排队。
write_lock = threading.Lock()
_segment_lock = threading.Lock()


@contextmanager
def _exclusive_write(context=None, rid=None, *, lock=write_lock):
    if not lock.acquire(blocking=False):
        data = request_status(context, rid)["data"] if rid is not None else None
        raise ActionError(t("env.busy"), 409, data)
    try:
        yield
    finally:
        lock.release()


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
    raise ActionError(t("env.invalid_host"))


def _account(form, current, service, server, saving):
    label, fields = _ACCOUNTS[service]
    account = {key: form.get(key, "").strip() for key in fields}
    key = service + "_password"
    password = form.get(key, "")
    if saving and not any(account.values()) and not password:
        return {**account, key: ""}
    if not all(account.values()):
        raise ActionError(t("env.credentials", label=label))
    if password:
        encoded = obfuscate(password)
    else:
        if not (current and str(current["id"]) == form.get("environment_id")
                and str(current["version"]) == form.get("version")
                and current["server"] == server and current[key]
                and all(current[k] == v for k, v in account.items())):
            raise ActionError(t("env.password", label=label))
        encoded = current[key]
        try:
            deobfuscate(encoded)
        except ValueError:
            raise ActionError(t("env.saved_password", label=label)) from None
    return {**account, key: encoded}


def resolve_credentials(form, current, service=None):
    """独立测试一组账号，保存时处理全部账号。返回值含混淆密码，仅供后端使用。"""
    current = current or {}
    server = normalize_server(form.get("server", ""))
    values = {"server": server}
    if service is not None:
        values.update(_account(form, current, service, server, saving=False))
        return values

    changed = current.get("server") != server
    if changed:
        if current.get("has_records") or current.get("has_cleanup"):
            raise ActionError(t("env.server_locked"), 409)
        values["cert_fingerprint"] = ""
    for group in _ACCOUNTS:
        account = _account(form, current, group, server, saving=True)
        values.update(account)
        if changed or any(current.get(k) != v for k, v in account.items()):
            values[group + "_summary"] = ""
            values[group + "_tested_at"] = ""
    if not any(values[group + "_password"] for group in _ACCOUNTS):
        raise ActionError(t("env.account_required"))
    return values


def check_context(db, form):
    """复核页面打开时的活动环境。无活动环境时页面应明确传入两个 0。"""
    env_id = storage.active_id(db)
    active = storage.get_environment(db, env_id) if env_id else None
    version = active["version"] if active else 0
    if (form.get("active_id") != str(env_id)
            or form.get("active_version") != str(version)):
        raise ActionError(t("env.changed"), 409)
    return active


def _save(db, form, current, target, environments):
    name = form.get("name", "").strip()
    if not name:
        raise ActionError(t("env.name"))
    if any(e is not target and e["name"].casefold() == name.casefold() for e in environments):
        raise ActionError(t("env.duplicate"))
    if target and (not current or current["id"] != target["id"]):
        raise ActionError(t("env.switch_first"), 409)
    old = {**current, **target} if target else {}
    values = resolve_credentials(form, old)
    values.update(name=name, version=old.get("version", 0) + 1)
    if target:
        values["id"] = target["id"]
        if old["server"] != values["server"] or old["dexapi_account"] != values["dexapi_account"]:
            storage.set_event_mapping(db, target["id"], None)
    env_id = storage.save_environment(db, values)
    storage.set_active(db, env_id)
    return t("env.saved")


def change_environment(operation, form):
    with _exclusive_write():
        with storage.connection(write=True) as db:
            current = check_context(db, form)
            environments = storage.list_environments(db)
            target = next((e for e in environments if str(e["id"]) == form.get("environment_id")), None)
            if not target:
                if operation == "save" and form.get("environment_id") == form.get("version") == "0":
                    return _save(db, form, current, None, environments)
                raise ActionError(t("env.missing"), 409)
            if form.get("version") != str(target["version"]):
                raise ActionError(t("env.version"), 409)
            if operation == "save":
                return _save(db, form, current, target, environments)
            env_id = target["id"]
            is_active = current and current["id"] == env_id
            if operation == "delete":
                if form.get("confirm") != "yes":
                    raise ActionError(t("env.confirm_delete"))
                if target["has_records"] or target["has_cleanup"]:
                    raise ActionError(t("env.keep"), 409)
                if is_active:
                    storage.set_active(db, 0)
                storage.delete_environment(db, env_id)
                return t("env.deleted")
            # 重新激活时递增版本，使切换 A → B → A 前的旧页面失效。
            change = {"id": env_id, "version": target["version"] + 1}
            if operation == "switch":
                if not target["enabled"]:
                    raise ActionError(t("env.enable_first"), 409)
                storage.set_active(db, env_id)
                message = t("env.switched")
            elif operation in ("enable", "disable"):
                change["enabled"] = int(operation == "enable")
                if is_active and operation == "disable":
                    storage.set_active(db, 0)
                message = t("env.enabled") if change["enabled"] else t("env.disabled")
            else:
                raise ActionError(t("env.operation"))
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
            for service in _ACCOUNTS:
                key = service + "_password"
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
            raise ActionError(t("env.target_changed"), 409)
        return current


def test_connection(service, form):
    if service not in _ACCOUNTS:
        raise ActionError(t("env.unknown_test"))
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
        elif service == "adminapi":
            result = forescout.admin_segments(server, values["adminapi_username"], password, fingerprint=pin)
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


def network_segments(context, **change):
    """网段操作互斥，避免迟到的读树清除刚验证的归属。仅确认期间禁止切换环境。"""
    with _exclusive_write(lock=_segment_lock), _exclusive_write() if "revision" in change else nullcontext():
        with storage.connection() as db:
            env = check_context(db, context)
            if not env:
                raise ActionError(t("api.environment_required"))
        result = forescout.admin_segments(env["server"], env["adminapi_username"],
                                          saved_password(env, "adminapi"), fingerprint=env["cert_fingerprint"],
                                          scope=(env["id"], env["version"]), **change)
        with storage.connection() as db:
            check_context(db, context)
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
            return dict(list_name=name, status="failed", message=t("cleanup.skipped"), cleanup=None)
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
            message = t("cleanup.success") if removed["success"] else t("cleanup.unconfirmed", detail=removed["message"])
    except Exception:
        status, message = "review", t("cleanup.interrupted")

    for call in calls[start:]:
        call["step"] += " · " + name
    if log_id and status != "review":
        try:
            with storage.connection(write=True) as db:
                storage.end_list_check(db, env_id, log_id)
        except sqlite3.Error:
            status, message = "review", t("cleanup.not_saved")
    cleanup = None
    if status == "review":
        message = t("cleanup.review", detail=message)
        cleanup = dict(id=log_id, list_name=name, mac=mac)
    return dict(list_name=name, status=status, message=message, cleanup=cleanup)


def confirm_cleanup(form):
    log_id = form.get("log_id", "")
    if (form.get("confirm") != "yes" or not re.fullmatch(r"[1-9][0-9]{0,18}", log_id)
            or int(log_id) >= 2**63):
        raise ActionError(t("cleanup.confirm"))
    with _exclusive_write(), storage.connection(write=True) as db:
        env = check_context(db, form)
        if not env or not storage.confirm_cleanup(db, env["id"], int(log_id)):
            raise ActionError(t("cleanup.missing"), 409)
    return dict(success=True, message=t("cleanup.recorded"), data={}, api_calls=[])


# ─── MAC List ────────────────────────────────────────────

def _request_data(row):
    return dict(rid=row["id"], status=row["status"], request=row)


def _result(row, message, success=True, calls=None):
    return dict(success=success, message=message, data=_request_data(row), api_calls=calls or [])


def _load_request(db, context, rid):
    env = check_context(db, context)
    row = env and storage.get_request(db, env["id"], rid)
    if not row:
        raise ActionError(t("registration.missing"), 404)
    return env, row


def request_status(context, rid):
    with storage.connection() as db:
        _, row = _load_request(db, context, rid)
        return _result(row, t("registration.local"))


def _require_dex(env):
    if not env or not all(env[k] for k in ("server", "dexapi_account", "dexapi_username", "dexapi_password")):
        raise ActionError(t("registration.dex_required"))


def _list_args(env, name, mac):
    try:
        password = deobfuscate(env["dexapi_password"])
    except ValueError:
        raise ActionError(t("registration.password")) from None
    return (env["server"], env["dexapi_account"], env["dexapi_username"],
            password, name, mac, env["cert_fingerprint"])


def submit_request(form):
    applicant = form.get("applicant", "").strip() or t("registration.applicant_default")
    department = form.get("department", "").strip() or "IT"
    purpose = form.get("purpose", "").strip() or t("registration.purpose_default")
    raw = form.get("mac", "").strip()
    target = form.get("list_name", "").strip()
    if target not in config.DEMO_LISTS:
        raise ActionError(t("registration.list"))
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
                raise ActionError(t("registration.duplicate"), 409)
            row = storage.get_request(db, env["id"], rid)
        return _write_list(row, "approve", args)


def _confirm(row, form):
    action, decision = form.get("action"), form.get("decision")
    if (action not in ("approve", "revoke") or action != row["current_action"]
            or not row["confirmation_id"] or form.get("confirmation_id") != str(row["confirmation_id"])):
        raise ActionError(t("registration.review_changed"), 409, _request_data(row))
    if decision not in ("present", "absent"):
        raise ActionError(t("registration.unverified"))
    if decision == "present":
        if action == "approve" and form.get("managed") != "yes":
            raise ActionError(t("registration.ownership"))
        return "approved", t("registration.confirmed")
    if action == "approve":
        return "api_failed", t("registration.absent")
    return "revoked", t("registration.removed")


def preview(context, kind):
    if kind not in _ACCOUNTS:
        raise ActionError(t("registration.preview"))
    with storage.connection() as db:
        check_context(db, context)
    return forescout.preview(kind)


def process_request(context, rid, verb, form):
    if verb not in ("revoke", "confirm") or (verb == "revoke" and form):
        raise ActionError(t("registration.invalid"))
    with _exclusive_write(context, rid):
        with storage.connection(write=True) as db:
            env, row = _load_request(db, context, rid)
            if verb == "confirm":
                status, message = _confirm(row, form)
                if not storage.transition(db, env["id"], rid, "unknown", status,
                                          expected_action=row["current_action"]):
                    raise ActionError(t("registration.changed"), 409, _request_data(row))
                message = t("registration.no_call", detail=message)
                storage.log_request(db, env["id"], rid, verb, "success", message)
                return _result(storage.get_request(db, env["id"], rid), message)

            if row["list_name"] not in config.DEMO_LISTS:
                raise ActionError(t("registration.invalid_list"))
            _require_dex(env)
            args = _list_args(env, row["list_name"], row["mac_normalized"])
            if not storage.transition(db, env["id"], rid, "approved", "processing", verb):
                raise ActionError(t("registration.changed"), 409, _request_data(row))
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
        calls, outcome, message = [], "unknown", t("registration.no_response")
    try:
        return _finish(row, verb, outcome, message, calls)
    except sqlite3.Error:
        message = t("registration.save_failed")
        try:
            return _finish(row, verb, "unknown", message, calls)
        except sqlite3.Error:
            # 两次事务均回滚时保留 processing，交给下次启动恢复。
            pending = dict(row, status="processing", current_action=verb)
            return _result(pending, t("registration.restart", detail=message), False, calls)


def _finish(row, verb, outcome, message, calls):
    env_id, rid = row["environment_id"], row["id"]
    if outcome == "success":
        status = "approved" if verb == "approve" else "revoked"
    elif outcome in ("failed", "not_executed"):
        status = "api_failed" if verb == "approve" else "approved"
        if outcome == "not_executed":
            message = t("registration.not_run", detail=message)
    else:
        status = "unknown"
    with storage.connection(write=True) as db:
        if not storage.transition(db, env_id, rid, "processing", status,
                                  verb if status == "unknown" else None, expected_action=verb):
            raise ActionError(t("registration.local_changed"), 409,
                              _request_data(storage.get_request(db, env_id, rid)))
        storage.log_request(db, env_id, rid, verb, outcome, message)
        return _result(storage.get_request(db, env_id, rid), message, outcome == "success", calls)
