"""常量配置"""

import os

# 服务器
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8000

# 数据库（存储在 fsc_web_demo/data/ 下）
DB_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")
DB_PATH = os.path.join(DB_DIR, "demo.sqlite3")

# HTTP 超时（秒）
HTTP_TIMEOUT = 15

# 脱敏常量
MASK_PASSWORD = "********"

# 安全 key（用于混淆，本地固定值，不对外暴露）
OBFUSCATION_KEY = "fsc-demo-local-key-2026"

# SSL 证书路径
SSL_CERT_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ssl_cert")
SSL_CERT_FILE = os.path.join(SSL_CERT_DIR, "cert.pem")
SSL_KEY_FILE = os.path.join(SSL_CERT_DIR, "key.pem")

# 默认端口
DEFAULT_SSL_PORT = 8443
