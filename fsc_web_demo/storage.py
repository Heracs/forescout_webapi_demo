"""SQLite 存储。环境配置中的密码始终以混淆值读写。"""
import json
import os
import sqlite3
from contextlib import closing, contextmanager
from pathlib import Path

from . import config


_ACTIVE_STATES = "('pending','processing','approved','unknown')"
EVENT_KEYS = ("risk", "threat", "source")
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


@contextmanager
def instance_lock():
    """持有锁文件的 OS 锁至退出；锁文件留在目录中，不以其存在判定运行状态。"""
    directory = Path(config.DB_DIR)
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


def _check_schema(path):
    # 只读检查主文件，不触发 WAL 回放或创建共享内存。新库在启用 WAL 前建表。
    uri = path.resolve().as_uri() + "?mode=ro&immutable=1"
    error = "数据库结构不兼容，请在新目录启动，或停服并核对未撤销记录后手动处理旧库及关联文件。"
    try:
        with closing(sqlite3.connect(uri, uri=True)) as db:
            rows = db.execute("SELECT sql FROM sqlite_master WHERE sql IS NOT NULL AND name NOT GLOB 'sqlite_*'")
            actual = {" ".join(row[0].split()) for row in rows}
    except sqlite3.Error as exc:
        raise RuntimeError(error) from exc
    if actual != {" ".join(sql.split()) for sql in _SCHEMA}:
        raise RuntimeError(error)


def init_db():
    """仅在启动时初始化目录和 WAL。既有数据库通过结构检查前不修改。"""
    path = Path(config.DB_PATH)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    new = not path.exists()
    if not new:
        _check_schema(path)
    elif any(Path(str(path) + suffix).exists() for suffix in ("-wal", "-shm", "-journal")):
        raise RuntimeError("缺少主数据库但存在关联文件，请在新目录启动或停服后手动核对。")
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
        if db.execute("PRAGMA journal_mode=WAL").fetchone()[0] != "wal":
            raise RuntimeError("无法开启 SQLite WAL 模式，请检查数据目录。")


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


def save_details_enabled(db):
    return db.execute("SELECT 1 FROM settings WHERE key='save_details' AND value='yes'").fetchone() is not None


def set_save_details(db, enabled):
    db.execute("INSERT OR REPLACE INTO settings VALUES ('save_details', ?)", ("yes" if enabled else "no",))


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


def record_test(db, env_id, version, service, summary, outcome, details):
    """在同一短事务更新该版本的摘要和调用日志。"""
    if service not in ("webapi", "dexapi"):
        raise ValueError("未知接口")
    now = db.execute("SELECT datetime('now','localtime')").fetchone()[0]
    updated = db.execute(f"""
        UPDATE environments SET {service}_summary=?, {service}_tested_at=?
        WHERE id=? AND version=? AND enabled=1
          AND id=(SELECT value FROM settings WHERE key='active_environment_id')
    """, (summary, now, env_id, version))
    if not updated.rowcount:
        return None
    db.execute("""
        INSERT INTO api_logs (environment_id, action, result, summary, details, created_at)
        VALUES (?, ?, ?, ?, ?, ?)
    """, (env_id, "test_" + service, outcome, summary, details, now))
    return now


def get_environment(db, env_id):
    row = db.execute("SELECT * FROM environments WHERE id=?", (env_id,)).fetchone()
    return dict(row) if row else None


def save_environment(db, values):
    """仅写入提供的固定字段，更新时允许只改变启用状态和版本。"""
    fields = [key for key in (*_ENV_TEXT, "enabled", "version") if key in values]
    args = [values[key] for key in fields]
    if values.get("id"):
        updates = ", ".join(f"{key}=?" for key in fields)
        db.execute(f"UPDATE environments SET {updates} WHERE id=?", args + [values["id"]])
        return values["id"]
    placeholders = ", ".join("?" for _ in fields)
    sql = f"INSERT INTO environments ({', '.join(fields)}) VALUES ({placeholders})"
    return db.execute(sql, args).lastrowid


def list_environments(db):
    rows = db.execute(f"""
        SELECT id, name, enabled, version,
            EXISTS(SELECT 1 FROM requests WHERE environment_id=e.id) AS has_records,
            EXISTS(SELECT 1 FROM requests WHERE environment_id=e.id
                   AND status IN {_ACTIVE_STATES}) AS has_open,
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


def begin_list_check(db, env_id, name, mac):
    """先提交此记录，才可发送添加。待清理期间摘要首个字段为合成 MAC，独立于详情。"""
    return db.execute("""
        INSERT INTO api_logs (environment_id, action, result, summary, cleanup_pending)
        VALUES (?, ?, 'checking', ?, 1)
    """, (env_id, "check_list:" + name, mac)).lastrowid


def finish_list_check(db, env_id, log_id, status, summary, pending, details=None):
    """只有本次检查尚未结束时才可写回结果。不再需要清理时移除合成 MAC。"""
    updated = db.execute("""
        UPDATE api_logs SET result=?, cleanup_pending=?, details=?,
            summary=CASE WHEN ? THEN summary || ' ' ELSE '' END || ?
        WHERE environment_id=? AND id=? AND action GLOB 'check_list:*'
            AND cleanup_pending=1 AND result='checking'
    """, (status, pending, details, pending, summary, env_id, log_id))
    if not updated.rowcount:
        raise sqlite3.IntegrityError("列表检查记录不存在或已处理。")


def list_checks(db, env_id):
    """只取当前环境、最后一次配置失效标记之后各个列表的最新结果。"""
    rows = db.execute("""
        SELECT action, result, cleanup_pending FROM api_logs WHERE id IN (
            SELECT MAX(id) FROM api_logs WHERE environment_id=? AND action GLOB 'check_list:*'
              AND id > (SELECT COALESCE(MAX(id), 0) FROM api_logs
                        WHERE environment_id=? AND action='reset_list_checks')
            GROUP BY action
        )
    """, (env_id, env_id))
    return {action.removeprefix("check_list:"): "review" if pending else result
            for action, result, pending in rows}


def invalidate_list_checks(db, env_id):
    """关键配置变更后不再引用旧检查结果，保留所有待核对目标。"""
    db.execute("""
        INSERT INTO api_logs (environment_id, action, summary)
        SELECT ?, 'reset_list_checks', 'DEX 配置已变化，原列表检查结果已失效。'
        WHERE EXISTS (SELECT 1 FROM api_logs WHERE environment_id=? AND action GLOB 'check_list:*')
    """, (env_id, env_id))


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
    """只忽略有效申请的唯一键冲突，其余写入错误交由调用方回滚。"""
    created = db.execute(f"""
        INSERT INTO requests (environment_id, applicant, department, mac_raw,
                              mac_normalized, list_name, purpose)
        VALUES (?, ?, ?, ?, ?, ?, ?)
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


def log_request(db, env_id, rid, action, outcome, summary, details=None):
    """与业务状态共用写事务，详情仅接收已脱敏的 JSON 或 None。"""
    db.execute("""
        INSERT INTO api_logs (environment_id, request_id, action, result, summary, details)
        VALUES (?, ?, ?, ?, ?, ?)
    """, (env_id, rid, action, outcome, summary, details))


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


# 同一申请可能多次撤销且结果未知，使用最近日志编号区分每次核对。
_REQUEST_SELECT = """
    SELECT r.*, COALESCE(CASE WHEN r.status='unknown' THEN (
        SELECT CAST(MAX(id) AS TEXT) FROM api_logs
        WHERE environment_id=r.environment_id AND request_id=r.id
    ) END, '') AS confirmation_id
    FROM requests r WHERE r.environment_id=?
"""


def get_requests(db, env_id):
    rows = db.execute(_REQUEST_SELECT + " ORDER BY created_at DESC, id DESC", (env_id,))
    return [dict(row) for row in rows]


def get_request(db, env_id, rid):
    row = db.execute(_REQUEST_SELECT + " AND r.id=?", (env_id, rid)).fetchone()
    return dict(row) if row else None


def expire_details(db):
    """空串仅标记已过期。NULL 表示从未保存。保留摘要和临时值清理记录。"""
    db.execute("""
        UPDATE api_logs SET details=''
        WHERE details <> '' AND datetime(created_at,'utc') <= datetime('now','-7 days')
    """)


_DETAIL_STATE = """
    CASE WHEN action IN ('reject','confirm','recover','reset_list_checks') THEN 'local'
         WHEN details IS NULL THEN 'unsaved'
         WHEN details='' OR datetime(created_at,'utc') <= datetime('now','-7 days') THEN 'expired'
         ELSE 'available' END
"""


def get_logs(db, env_id, rid):
    rows = db.execute(f"""
        SELECT id, environment_id, request_id, action, result, created_at,
               CASE WHEN cleanup_pending=0 THEN summary
                    WHEN instr(summary,' ')=0 THEN '临时 MAC 待核对。'
                    ELSE substr(summary,instr(summary,' ')+1) END AS summary,
               {_DETAIL_STATE} AS detail_state
        FROM api_logs WHERE environment_id=? AND request_id IS ? ORDER BY created_at DESC, id DESC
    """, (env_id, rid))
    return [dict(row) for row in rows]


def get_log_detail(db, env_id, log_id):
    return db.execute(f"""
        SELECT {_DETAIL_STATE} AS detail_state, details
        FROM api_logs WHERE environment_id=? AND id=?
    """, (env_id, log_id)).fetchone()
