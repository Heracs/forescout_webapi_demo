"""Forescout Web API Demo - 启动入口"""

import argparse
from .config import DEFAULT_HOST, DEFAULT_PORT, DEFAULT_SSL_PORT


def main():
    parser = argparse.ArgumentParser(description="Forescout Web API Demo")
    parser.add_argument("--host", default=DEFAULT_HOST, help="监听地址")
    parser.add_argument("--port", type=int, default=None, help="监听端口")
    parser.add_argument("--ssl", action="store_true", help="启用 HTTPS（需先在 fsc_web_demo/ssl_cert/ 配置本地证书和私钥）")
    args = parser.parse_args()

    if args.ssl:
        port = args.port or DEFAULT_SSL_PORT
    else:
        port = args.port or DEFAULT_PORT

    from .server import start_server
    start_server(args.host, port, ssl_enabled=args.ssl)


if __name__ == "__main__":
    main()
