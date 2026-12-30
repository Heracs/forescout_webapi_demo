"""安全事件演示。目标服务器、账号和写入属性只取自已保存的当前环境。"""
from contextlib import nullcontext

from . import actions, forescout, hosts, storage
from .actions import ActionError, saved_password
from .config import DEMO_TAGS
from .mac import validate_mac
from .i18n import t

OPERATIONS = ("mapping", "fields", "locate", "query", "preview-update", "preview-clear", "update", "clear")


def _tags(mapping):
    tags = [mapping[k] for k in storage.EVENT_KEYS if mapping.get(k)]
    if not mapping.get("risk"):
        raise ActionError(t("api.event.risk"))
    if not all(forescout.valid_property_tag(tag) for tag in tags) or len(set(tags)) != len(tags):
        raise ActionError(t("api.event.tags"))
    return tags


def _execute(env, mapping, operation, form):
    server, pin = env["server"], env["cert_fingerprint"]
    kind, address = form.get("kind"), form.get("address", "").strip()
    expected = form.get("expected_ip", "").strip()
    if operation == "fields":
        return forescout.webapi_dex_fields(server, env["webapi_username"], saved_password(env, "webapi"), pin)
    if kind == "mac" and validate_mac(address)[0]:
        ip = expected
    elif kind == "ip" and forescout.valid_host_ip(address):
        ip = address
    else:
        raise ActionError(t("api.event.address"))

    def read(tags=()):
        return forescout.webapi_host(server, env["webapi_username"], saved_password(env, "webapi"),
                                     kind, address, tags, pin, expected_ip=expected)

    if operation == "locate":
        return read()
    tags = _tags(mapping)
    if operation == "query":
        return read(tags)
    if not forescout.valid_host_ip(ip):
        raise ActionError(t("api.event.locate"))

    if operation in ("update", "preview-update"):
        level = form.get("level", "")
        if level not in ("HIGH", "MEDIUM", "LOW"):
            raise ActionError(t("api.event.level"))
        props = {mapping["risk"]: level}
        for key in ("threat", "source"):
            value = form.get(key, "").strip()
            if mapping[key] and value:
                if len(value) > 128 or not value.isprintable():
                    raise ActionError(t("api.event.text"))
                props[mapping[key]] = value
        send, payload = hosts.update, {"properties": props}
    else:
        send, payload = hosts.clear, {"tags": tags}
    if operation.startswith("preview-"):
        return hosts.preview(ip, **payload)
    if form.get("confirm") != "yes":
        raise ActionError(t("api.event.confirm"))
    actions._require_dex(env)
    password = saved_password(env, "dexapi")
    # 确认窗口中的 IP 只能用于核对。地址漂移或定位失败则不进行任何 DEX 写入。
    calls = []
    if kind == "mac":
        lookup = read()
        if not lookup["success"]:
            lookup["message"] = t("api.event.not_written", message=lookup["message"])
            return lookup
        ip, calls = lookup["data"]["ip"], lookup["api_calls"]
    result = send(server, env["dexapi_account"], env["dexapi_username"], password, ip,
                  fingerprint=pin, **payload)
    result["api_calls"][:0] = calls
    return result


def _save_mapping(db, env, mapping):
    _tags(mapping)
    version = env["version"] + 1
    storage.set_event_mapping(db, env["id"], mapping)
    storage.save_environment(db, dict(id=env["id"], version=version))
    return dict(mapping=mapping, version=version)


def _suggest(properties):
    # 标签决定写入目标。显示名相同但标签不同的属性只能作为候选。
    tags = {p["tag"] for p in properties}
    suggested = {}
    for key, tag in DEMO_TAGS.items():
        if tag in tags:
            suggested[key] = tag
        else:
            matches = [p["tag"] for p in properties if p["label"] == tag.replace("_", " ")
                       and p["tag"] not in DEMO_TAGS.values()]
            if len(matches) == 1:
                suggested[key] = matches[0]
    return suggested


def run(context, operation, form):
    if operation not in OPERATIONS:
        raise ActionError(t("api.event.unknown"))
    saving = operation == "mapping"
    writing = operation in ("update", "clear")
    allowed = storage.EVENT_KEYS if saving else (
        "kind", "address", "expected_ip", "level", "threat", "source", "confirm")
    if operation == "fields":
        allowed = ("auto",)
    if form.keys() - set(allowed):
        raise ActionError(t("api.event.invalid"))
    with actions._exclusive_write() if saving or writing else nullcontext():
        with storage.connection(write=saving) as db:
            env = actions.check_context(db, context)
            if not env:
                raise ActionError(t("api.environment_required"))
            if saving:
                mapping = {k: form.get(k, "").strip() for k in storage.EVENT_KEYS}
                return dict(success=True, message=t("api.event.saved"), api_calls=[],
                            data=_save_mapping(db, env, mapping))
            mapping = storage.event_mapping(db, env["id"])

        # 远端调用期间不持有 SQLite 连接。写操作与配置变更共用现有互斥锁。
        result = _execute(env, mapping, operation, form)
        if operation == "fields" and result["success"]:
            info = result["data"]
            suggested = info["suggested"] = _suggest(info["properties"])
            if not mapping and form.get("auto") == "yes" and suggested == DEMO_TAGS:
                # 读取期间环境可能已切换，保存前复核版本，防止覆盖其他页面的配置。
                with actions._exclusive_write(), storage.connection(write=True) as db:
                    current = actions.check_context(db, context)
                    info.update(_save_mapping(db, current, suggested))
                result["message"] = t("api.event.auto")
                return result
            if not mapping:
                if suggested:
                    result["message"] = t("api.event.partial")
                elif not info["properties"]:
                    result["message"] = t("api.event.no_match")
        if not writing and result["api_calls"] and not operation.startswith("preview-"):
            with storage.connection() as db:
                actions.check_context(db, context)
        return result
