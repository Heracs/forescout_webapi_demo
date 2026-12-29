# fsc_web_demo/storage.py
"""SQLite 数据持久化"""
import os
import sqlite3
from typing import Optional

from . import config
from .security import obfuscate, deobfuscate

# 需要混淆存储的 key
_OBFUSCATED_KEYS = {"webapi_password", "dexapi_password"}


def _get_conn():
    """创建 SQLite 连接，启用 WAL 模式和外键约束，确保数据目录存在。"""
    os.makedirs(config.DB_DIR, exist_ok=True)
    conn = sqlite3.connect(config.DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def init_db():
    """初始化数据库表。"""
    conn = _get_conn()
    conn.execute("""
        CREATE TABLE IF NOT EXISTS settings (
            key  TEXT PRIMARY KEY,
            value TEXT NOT NULL
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS requests (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            applicant       TEXT NOT NULL,
            department      TEXT NOT NULL,
            mac_raw         TEXT NOT NULL,
            mac_normalized  TEXT NOT NULL,
            list_name       TEXT NOT NULL,
            purpose         TEXT DEFAULT 'Demo测试',
            status          TEXT DEFAULT 'pending',
            created_at      TEXT DEFAULT (datetime('now','localtime')),
            updated_at      TEXT DEFAULT (datetime('now','localtime'))
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS api_logs (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            request_id  INTEGER,
            action      TEXT NOT NULL,
            details     TEXT NOT NULL,
            created_at  TEXT DEFAULT (datetime('now','localtime')),
            FOREIGN KEY (request_id) REFERENCES requests(id)
        )
    """)
    conn.commit()
    conn.close()


# ─── Settings ──────────────────────────────────────────

def get_setting(key: str) -> Optional[str]:
    conn = _get_conn()
    row = conn.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
    conn.close()
    if row is None:
        return None
    val = row["value"]
    if key in _OBFUSCATED_KEYS:
        try:
            val = deobfuscate(val)
        except Exception:
            return None
    return val


def set_setting(key: str, value: str):
    conn = _get_conn()
    if key in _OBFUSCATED_KEYS:
        value = obfuscate(value)
    conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)", (key, value))
    conn.commit()
    conn.close()


def get_all_settings() -> dict:
    """获取所有配置，密码保持混淆。"""
    conn = _get_conn()
    rows = conn.execute("SELECT key, value FROM settings").fetchall()
    conn.close()
    return {r["key"]: r["value"] for r in rows}


def is_configured() -> bool:
    """检查核心配置是否完整。"""
    required = ["forescout_server", "webapi_username", "webapi_password",
                "dexapi_username", "dexapi_password", "demo_list_names"]
    for k in required:
        value = get_setting(k)
        if value is None or not value.strip():
            return False
    return True


# ─── Requests ──────────────────────────────────────────

def add_request(applicant: str, department: str, mac_raw: str,
                mac_normalized: str, list_name: str, purpose: str = "Demo测试") -> Optional[int]:
    """创建申请。同一 MAC + 同一 List 的 pending 申请重复时返回 None。"""
    conn = _get_conn()
    dup = conn.execute(
        "SELECT id FROM requests WHERE mac_normalized=? AND list_name=? AND status='pending'",
        (mac_normalized, list_name)
    ).fetchone()
    if dup:
        conn.close()
        return None
    cur = conn.execute(
        "INSERT INTO requests (applicant, department, mac_raw, mac_normalized, list_name, purpose) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (applicant, department, mac_raw, mac_normalized, list_name, purpose)
    )
    conn.commit()
    rid = cur.lastrowid
    conn.close()
    return rid


def get_pending_requests() -> list:
    conn = _get_conn()
    rows = conn.execute(
        "SELECT * FROM requests WHERE status='pending' ORDER BY created_at DESC"
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def get_all_requests() -> list:
    conn = _get_conn()
    rows = conn.execute("SELECT * FROM requests ORDER BY created_at DESC").fetchall()
    conn.close()
    return [dict(r) for r in rows]


def get_request_by_id(rid: int) -> Optional[dict]:
    conn = _get_conn()
    row = conn.execute("SELECT * FROM requests WHERE id=?", (rid,)).fetchone()
    conn.close()
    return dict(row) if row else None


def update_request_status(rid: int, status: str):
    conn = _get_conn()
    conn.execute(
        "UPDATE requests SET status=?, updated_at=datetime('now','localtime') WHERE id=?",
        (status, rid)
    )
    conn.commit()
    conn.close()


# ─── API Logs ──────────────────────────────────────────

def add_api_log(request_id: Optional[int], action: str, details: str):
    conn = _get_conn()
    conn.execute(
        "INSERT INTO api_logs (request_id, action, details) VALUES (?, ?, ?)",
        (request_id, action, details)
    )
    conn.commit()
    conn.close()


def get_api_logs_by_request(request_id: int) -> list:
    conn = _get_conn()
    rows = conn.execute(
        "SELECT * FROM api_logs WHERE request_id=? ORDER BY id ASC",
        (request_id,)
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]
