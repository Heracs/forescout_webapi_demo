"""SQLite 存储。环境配置中的密码始终以混淆值读写。"""
import json
import os
import sqlite3
from contextlib import closing, contextmanager
from pathlib import Path

from . import config


_ACTIVE_STATES = "('pending','processing','approved','unknown')"
EVENT_KEYS = ("risk", "threat", "source")
_ADMIN_TEXT = ("adminapi_username", "adminapi_password", "adminapi_summary", "adminapi_tested_at")
_ENV_TEXT = (
    "name", "description", "server", "webapi_username", "webapi_password",
    "dexapi_account", "dexapi_username", "dexapi_password", "cert_fingerprint",
    "webapi_summary", "webapi_tested_at", "dexapi_summary", "dexapi_tested_at",
)
_SCHEMA = (
    "CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)",
    f"""CREATE TABLE environments (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0,1)),
        version INTEGER NOT NULL DEFAULT 1,
        {", ".join(field + " TEXT NOT NULL DEFAULT ''" for field in _ENV_TEXT)}
    )""",
    """CREATE TABLE requests (
        id INTEGER PRIMARY KEY,
        environment_id INTEGER NOT NULL REFERENCES environments(id),
        applicant TEXT NOT NULL,
        department TEXT NOT NULL,
        mac_raw TEXT NOT NULL,
        mac_normalized TEXT NOT NULL,
        list_name TEXT NOT NULL,
        purpose TEXT NOT NULL DEFAULT 'Demo测试',
        status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN
            ('pending','processing','approved','unknown','revoked','api_failed','rejected')),
        current_action TEXT,
        created_at TEXT NOT NULL DEFAULT (datetime('now','localtime')),
        updated_at TEXT NOT NULL DEFAULT (datetime('now','localtime')),
        UNIQUE(environment_id, id)
    )""",
    f"""CREATE UNIQUE INDEX active_request
        ON requests(environment_id, list_name, mac_normalized)
        WHERE status IN {_ACTIVE_STATES}""",
    """CREATE TABLE api_logs (
        id INTEGER PRIMARY KEY,
        environment_id INTEGER NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
        request_id INTEGER,
        action TEXT NOT NULL,
        result TEXT NOT NULL DEFAULT '',
        summary TEXT NOT NULL DEFAULT '',
        details TEXT,
        cleanup_pending INTEGER NOT NULL DEFAULT 0 CHECK(cleanup_pending IN (0,1)),
        created_at TEXT NOT NULL DEFAULT (datetime('now','localtime')),
        FOREIGN KEY(environment_id, request_id) REFERENCES requests(environment_id, id)
    )""",
)

# v1.0 只有一套连接。保留旧历史表，不把历史审批当作当前环境的登记。
_V1_SCHEMA = (
    "CREATE TABLE settings ( key TEXT PRIMARY KEY, value TEXT NOT NULL )",
    """CREATE TABLE requests ( id INTEGER PRIMARY KEY AUTOINCREMENT, applicant TEXT NOT NULL,
        department TEXT NOT NULL, mac_raw TEXT NOT NULL, mac_normalized TEXT NOT NULL,
        list_name TEXT NOT NULL, purpose TEXT DEFAULT 'Demo测试', status TEXT DEFAULT 'pending',
        created_at TEXT DEFAULT (datetime('now','localtime')), updated_at TEXT DEFAULT (datetime('now','localtime')) )""",
    """CREATE TABLE api_logs ( id INTEGER PRIMARY KEY AUTOINCREMENT, request_id INTEGER,
        action TEXT NOT NULL, details TEXT NOT NULL, created_at TEXT DEFAULT (datetime('now','localtime')),
        FOREIGN KEY (request_id) REFERENCES requests(id) )""",
)
_WITH_HISTORY = _SCHEMA[1:] + tuple(
    sql.replace("requests", '"legacy_requests"').replace("api_logs", '"legacy_api_logs"')
    for sql in _V1_SCHEMA
)
_INCOMPATIBLE = "无法确认数据库结构。请停服并备份整个 data 目录，核对旧库和 WAL 等关联文件。全新安装请使用新目录。"


def _check_links(path):
    files = [path.parent, path.parent / ".instance.lock", path]
    files.extend(Path(str(path) + suffix) for suffix in config.DB_SIDECARS)
    if any(file.is_symlink() for file in files):
        raise RuntimeError("数据目录或数据库文件使用了符号链接，请停服并核对 data 目录及关联文件。")


@contextmanager
def instance_lock():
    """持有锁文件的 OS 锁至退出；锁文件留在目录中，不以其存在判定运行状态。"""
    directory = Path(config.DB_DIR)
    _check_links(Path(config.DB_PATH))
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    with (directory / ".instance.lock").open("a+b") as lock:
        try:
            if os.name == "nt":
                import msvcrt
                lock.seek(0)
                msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            raise RuntimeError("无法锁定数据目录，请确认其他 Demo 实例已退出。") from exc
        yield


def _check_schema(db):
    rows = db.execute("SELECT sql FROM sqlite_master WHERE sql IS NOT NULL AND name NOT GLOB 'sqlite_*'")
    actual = {" ".join(row[0].split()) for row in rows}
    for schema in (_SCHEMA, _V1_SCHEMA, _WITH_HISTORY):
        if actual == {" ".join(sql.split()) for sql in schema}:
            return schema
    raise RuntimeError(_INCOMPATIBLE)


def _existing_schema(path):
    # immutable 会忽略已提交但尚未合并到主文件的 WAL。
    wal = Path(str(path) + "-wal")
    uri = path.resolve().as_uri() + "?mode=ro"
    if not wal.exists() or not wal.stat().st_size:
        uri += "&immutable=1"
    try:
        with closing(sqlite3.connect(uri, uri=True)) as db:
            return _check_schema(db)
    except sqlite3.Error as exc:
        raise RuntimeError(_INCOMPATIBLE) from exc


def _upgrade_v1(db):
    from .actions import normalize_server
    from .security import deobfuscate

    if db.execute("PRAGMA quick_check").fetchone()[0] != "ok":
        raise RuntimeError(_INCOMPATIBLE)
    old = dict(db.execute("SELECT key, value FROM settings"))
    old.pop("demo_list_names", None)
    if old.keys() - {"forescout_server", "webapi_username", "webapi_password", "dexapi_username", "dexapi_password"}:
        raise RuntimeError(_INCOMPATIBLE)
    if any(old.values()):
        try:
            values = dict(name="Forescout", server=normalize_server(old.get("forescout_server", "")))
            for service in ("webapi", "dexapi"):
                user, password = old.get(service + "_username", ""), old.get(service + "_password", "")
                if not user and not password:
                    continue
                if not user or not deobfuscate(password):
                    raise ValueError
                if service == "dexapi":
                    user, _, account = user.rpartition("@")
                    if not user or not account:
                        raise RuntimeError("旧版 DEX 用户名缺少 user@account 格式，请先核对原有配置。")
                    values["dexapi_account"] = account
                values[service + "_username"] = user
                values[service + "_password"] = password
        except ValueError:
            raise RuntimeError("旧版连接配置不完整或已损坏，请先核对原有配置。") from None

    db.execute("ALTER TABLE requests RENAME TO legacy_requests")
    db.execute("ALTER TABLE api_logs RENAME TO legacy_api_logs")
    for statement in _SCHEMA[1:]:
        db.execute(statement)
    if any(old.values()):
        set_active(db, save_environment(db, values))
        db.executemany("DELETE FROM settings WHERE key=?", [(key,) for key in old])
    _check_schema(db)


def init_db():
    """仅在启动时初始化目录和 WAL。既有数据库通过结构检查前不修改。"""
    path = Path(config.DB_PATH)
    _check_links(path)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    new = not path.exists()
    if not new:
        schema = _existing_schema(path)
    elif any(Path(str(path) + suffix).exists() for suffix in config.DB_SIDECARS):
        raise RuntimeError("缺少主数据库但存在关联文件。请停服并核对完整的 data 目录，不要单独删除关联文件。")
    path.parent.chmod(0o700)
    if new:
        path.touch(mode=0o600, exist_ok=False)
    path.chmod(0o600)
    with closing(_get_conn()) as db:
        if new:
            with db:
                db.execute("BEGIN")
                for statement in _SCHEMA:
                    db.execute(statement)
        elif schema is _V1_SCHEMA:
            with db:
                db.execute("BEGIN IMMEDIATE")
                # 上次升级可能已提交到 WAL，主文件尚未同步。以事务内的实际结构为准。
                if _check_schema(db) is _V1_SCHEMA:
                    _upgrade_v1(db)
        if db.execute("PRAGMA journal_mode=WAL").fetchone()[0] != "wal":
            raise RuntimeError("无法开启 SQLite WAL 模式，请检查数据目录。")
        if not new:
            with db:
                # 只补全缺失的选择。显式停用、失效的选择及多个候选环境均须保留。
                db.execute("""INSERT INTO settings (key, value)
                              SELECT 'active_environment_id', min(id) FROM environments WHERE enabled=1
                              HAVING count(*)=1 AND NOT EXISTS (
                                  SELECT 1 FROM settings WHERE key='active_environment_id')""")
                # 兼容旧库的详情保留期限。新调用不再写详情，业务记录和摘要不变。
                db.execute("""UPDATE api_logs SET details=NULL WHERE details IS NOT NULL
                              AND datetime(created_at,'utc') <= datetime('now','-7 days')""")


def _get_conn():
    db = sqlite3.connect(config.DB_PATH)
    try:
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
    except sqlite3.Error:
        db.close()
        raise
    return db


@contextmanager
def connection(write=False):
    """页面使用同一快照，写操作整体提交或回滚。"""
    with closing(_get_conn()) as db, db:
        db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
        yield db


def active_id(db):
    row = db.execute("""
        SELECT e.id FROM settings s JOIN environments e ON s.value=e.id
        WHERE s.key='active_environment_id' AND e.enabled=1
    """).fetchone()
    return row[0] if row else 0


def set_active(db, env_id):
    db.execute("INSERT OR REPLACE INTO settings VALUES ('active_environment_id', ?)", (env_id,))


def event_mapping(db, env_id):
    row = db.execute("SELECT value FROM settings WHERE key=?", (f"event_mapping:{env_id}",)).fetchone()
    if row:
        try:
            mapping = json.loads(row[0])
            if isinstance(mapping, dict) and all(isinstance(mapping.get(k), str) for k in EVENT_KEYS):
                return {k: mapping[k] for k in EVENT_KEYS}
        except (ValueError, RecursionError):
            pass
    return {}


def set_event_mapping(db, env_id, mapping):
    key = f"event_mapping:{env_id}"
    if mapping:
        db.execute("INSERT OR REPLACE INTO settings VALUES (?, ?)", (key, json.dumps(mapping)))
    else:
        db.execute("DELETE FROM settings WHERE key=?", (key,))


def _save_admin(db, env_id, values):
    """Admin API 的四个字段按环境保存在 settings，沿用既有表结构。"""
    for field in _ADMIN_TEXT:
        if field in values:
            key = f"{field}:{env_id}"
            if values[field]:
                db.execute("INSERT OR REPLACE INTO settings VALUES (?, ?)", (key, values[field]))
            else:
                db.execute("DELETE FROM settings WHERE key=?", (key,))


def record_test(db, env_id, version, service, summary):
    """只更新最近一次连接测试摘要。"""
    now = db.execute("SELECT datetime('now','localtime')").fetchone()[0]
    if service == "adminapi":
        if env_id != active_id(db) or not db.execute(
                "SELECT 1 FROM environments WHERE id=? AND version=?", (env_id, version)).fetchone():
            return None
        _save_admin(db, env_id, dict(adminapi_summary=summary, adminapi_tested_at=now))
        return now
    if service not in ("webapi", "dexapi"):
        raise ValueError("未知接口")
    updated = db.execute(f"""
        UPDATE environments SET {service}_summary=?, {service}_tested_at=?
        WHERE id=? AND version=? AND enabled=1
          AND id=(SELECT value FROM settings WHERE key='active_environment_id')
    """, (summary, now, env_id, version))
    if not updated.rowcount:
        return None
    return now


def get_environment(db, env_id):
    row = db.execute("SELECT * FROM environments WHERE id=?", (env_id,)).fetchone()
    if not row:
        return None
    keys = {field: f"{field}:{env_id}" for field in _ADMIN_TEXT}
    settings = dict(db.execute("SELECT key, value FROM settings WHERE key IN (?, ?, ?, ?)", tuple(keys.values())))
    return dict(row, **{field: settings.get(key, "") for field, key in keys.items()})


def save_environment(db, values):
    """仅写入提供的固定字段，更新时允许只改变启用状态和版本。"""
    fields = [key for key in (*_ENV_TEXT, "enabled", "version") if key in values]
    args = [values[key] for key in fields]
    if values.get("id"):
        env_id = values["id"]
        if fields:
            updates = ", ".join(f"{key}=?" for key in fields)
            db.execute(f"UPDATE environments SET {updates} WHERE id=?", args + [env_id])
    else:
        placeholders = ", ".join("?" for _ in fields)
        sql = f"INSERT INTO environments ({', '.join(fields)}) VALUES ({placeholders})"
        env_id = db.execute(sql, args).lastrowid
    _save_admin(db, env_id, values)
    return env_id


def list_environments(db):
    rows = db.execute("""
        SELECT id, name, enabled, version,
            EXISTS(SELECT 1 FROM requests WHERE environment_id=e.id) AS has_records,
            EXISTS(SELECT 1 FROM requests WHERE environment_id=e.id
                   AND status IN ('processing','approved','unknown')) AS has_open,
            EXISTS(SELECT 1 FROM api_logs WHERE environment_id=e.id
                   AND cleanup_pending=1) AS has_cleanup
        FROM environments e ORDER BY id
    """)
    return [dict(row) for row in rows]


def delete_environment(db, env_id):
    # 有业务记录时外键会拒绝删除。尚待清理的临时测试记录同样必须保留。
    deleted = db.execute("""DELETE FROM environments WHERE id=? AND NOT EXISTS (
        SELECT 1 FROM api_logs WHERE environment_id=? AND cleanup_pending=1
    )""", (env_id, env_id))
    if deleted.rowcount:
        set_event_mapping(db, env_id, None)
        _save_admin(db, env_id, dict.fromkeys(_ADMIN_TEXT, ""))


def begin_list_check(db, env_id, name, mac):
    """在真实添加前先记录合成 MAC，异常中断后仍可核对。"""
    return db.execute("""
        INSERT INTO api_logs (environment_id, action, result, summary, cleanup_pending)
        VALUES (?, ?, 'checking', ?, 1)
    """, (env_id, "check_list:" + name, mac)).lastrowid


def end_list_check(db, env_id, log_id):
    """无需待核对时移除临时记录，不保存检查历史。"""
    deleted = db.execute("""
        DELETE FROM api_logs WHERE environment_id=? AND id=? AND action GLOB 'check_list:*'
            AND cleanup_pending=1 AND result='checking'
    """, (env_id, log_id))
    if not deleted.rowcount:
        raise sqlite3.IntegrityError("列表检查记录不存在或已处理。")


def pending_cleanups(db, env_id):
    rows = db.execute("""
        SELECT id, action, summary FROM api_logs
        WHERE environment_id=? AND cleanup_pending=1 AND action GLOB 'check_list:*' ORDER BY id
    """, (env_id,))
    return [dict(id=log_id, list_name=action.removeprefix("check_list:"), mac=summary.partition(" ")[0])
            for log_id, action, summary in rows]


def confirm_cleanup(db, env_id, log_id):
    """人工核对只解除指定待清理项，不能据此断定列表可用。"""
    updated = db.execute("""
        UPDATE api_logs SET cleanup_pending=0, result='unchecked',
            summary=CASE WHEN result='checking' THEN '' ELSE substr(summary, instr(summary,' ')+1) END
                    || '已人工核对清理。'
        WHERE environment_id=? AND id=? AND cleanup_pending=1 AND action GLOB 'check_list:*'
    """, (env_id, log_id))
    return updated.rowcount == 1


def add_request(db, env_id, applicant, department, mac_raw, mac_normalized, list_name, purpose):
    """直接登记。旧库未提交到 DEX 的同目标申请仅在重新登记时归档。"""
    db.execute("""
        UPDATE requests SET status='rejected', updated_at=datetime('now','localtime')
        WHERE environment_id=? AND list_name=? AND mac_normalized=? AND status='pending'
    """, (env_id, list_name, mac_normalized))
    created = db.execute(f"""
        INSERT INTO requests (environment_id, applicant, department, mac_raw,
                              mac_normalized, list_name, purpose, status, current_action)
        VALUES (?, ?, ?, ?, ?, ?, ?, 'processing', 'approve')
        ON CONFLICT(environment_id, list_name, mac_normalized)
        WHERE status IN {_ACTIVE_STATES} DO NOTHING
    """, (env_id, applicant, department, mac_raw, mac_normalized, list_name, purpose))
    return created.lastrowid if created.rowcount else None


def transition(db, env_id, rid, expected, status, current_action=None, expected_action=None):
    """按环境、原状态及可选的原动作更新，过期操作返回 False。"""
    updated = db.execute("""
        UPDATE requests SET status=?, current_action=?, updated_at=datetime('now','localtime')
        WHERE environment_id=? AND id=? AND status=? AND (? IS NULL OR current_action=?)
    """, (status, current_action, env_id, rid, expected, expected_action, expected_action))
    return updated.rowcount == 1


def log_request(db, env_id, rid, action, outcome, summary):
    """仅记录登记的处理结果，与状态更新共用写事务。"""
    db.execute("""
        INSERT INTO api_logs (environment_id, request_id, action, result, summary)
        VALUES (?, ?, ?, ?, ?)
    """, (env_id, rid, action, outcome, summary))


def recover_processing(db):
    """仅在启动持有实例锁和写事务时调用。保留原动作供人工核对。"""
    db.execute("""
        INSERT INTO api_logs (environment_id, request_id, action, result, summary)
        SELECT environment_id, id, 'recover', 'unknown', '服务重启，原操作结果未知，请在 Forescout 中核对。'
        FROM requests WHERE status='processing'
    """)
    return db.execute("""
        UPDATE requests SET status='unknown', updated_at=datetime('now','localtime')
        WHERE status='processing'
    """).rowcount


# 同一登记可能多次删除且结果未知，使用最近日志编号区分每次核对。
_REQUEST_SELECT = """
    SELECT r.id, r.environment_id, r.mac_normalized, r.list_name, r.status, r.current_action,
           r.applicant, r.department, r.purpose, r.created_at,
           COALESCE(CASE WHEN r.status='unknown' THEN (
        SELECT CAST(MAX(id) AS TEXT) FROM api_logs
        WHERE environment_id=r.environment_id AND request_id=r.id
    ) END, '') AS confirmation_id
    FROM requests r WHERE r.environment_id=?
"""


def get_requests(db, env_id):
    rows = db.execute(_REQUEST_SELECT + """
        AND r.status IN ('processing','approved','unknown')
        ORDER BY r.created_at DESC, r.id DESC
    """, (env_id,))
    return [dict(row) for row in rows]


def get_request(db, env_id, rid):
    row = db.execute(_REQUEST_SELECT + " AND r.id=?", (env_id, rid)).fetchone()
    return dict(row) if row else None
