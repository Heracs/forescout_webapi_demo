"""常量配置"""

import os
from pathlib import Path

# 服务器
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8000
DB_SIDECARS = ("-wal", "-shm", "-journal")


def _database_path(package):
    """只检查程序包和项目根目录。残留文件和链接也须交给启动检查。"""
    default = package / "data" / "demo.sqlite3"
    for path in (default, package.parent / "data" / default.name):
        if path.parent.is_symlink() or any(os.path.lexists(str(path) + s) for s in ("", *DB_SIDECARS)):
            return path
    return default


DB_PATH = str(_database_path(Path(__file__).resolve().parent))
DB_DIR = os.path.dirname(DB_PATH)

# 各演示环境使用相同的四个专用 Property List。
DEMO_LISTS = ("Demo-Employee", "Demo-Supplier", "Demo-IoT", "Demo-Exception")
DEMO_TAGS = {"risk": "Demo_Risk_Level", "threat": "Demo_Threat_Type", "source": "Demo_Event_Source"}

# 对外 HTTPS，时间单位为秒，长度单位为字节。
LOGIN_TIMEOUT = 10
QUERY_TIMEOUT = 15
DEX_AUTH_TIMEOUT = 10
DEX_WRITE_TIMEOUT = 20
DEX_RESPONSE_LIMIT = 1024 * 1024
WEB_RESPONSE_LIMIT = 8 * 1024 * 1024
PREVIEW_LIMIT = 8192
ERROR_LIMIT = 2048

# 本地固定混淆值，不提供加密保护
OBFUSCATION_KEY = "fsc-demo-local-key-2026"

# SSL 证书路径
SSL_CERT_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ssl_cert")
SSL_CERT_FILE = os.path.join(SSL_CERT_DIR, "cert.pem")
SSL_KEY_FILE = os.path.join(SSL_CERT_DIR, "key.pem")

# 默认端口
DEFAULT_SSL_PORT = 8443
