"""常量配置"""

import os

# 服务器
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8000

# 数据库（存储在 fsc_web_demo/data/ 下）
DB_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")
DB_PATH = os.path.join(DB_DIR, "demo.sqlite3")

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

# 脱敏常量
MASK_PASSWORD = "********"

# 本地固定混淆值，不提供加密保护
OBFUSCATION_KEY = "fsc-demo-local-key-2026"

# SSL 证书路径
SSL_CERT_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ssl_cert")
SSL_CERT_FILE = os.path.join(SSL_CERT_DIR, "cert.pem")
SSL_KEY_FILE = os.path.join(SSL_CERT_DIR, "key.pem")

# 默认端口
DEFAULT_SSL_PORT = 8443
