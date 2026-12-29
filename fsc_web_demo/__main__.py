"""Forescout Web API Demo - 启动入口"""

import argparse
from .config import DEFAULT_HOST, DEFAULT_PORT, DEFAULT_SSL_PORT


def main():
    parser = argparse.ArgumentParser(description="Forescout Web API Demo")
    parser.add_argument("--host", choices=("127.0.0.1", "localhost"),
                        default=DEFAULT_HOST, help="本机回环地址")
    parser.add_argument("--port", type=int, default=None, help="监听端口")
    parser.add_argument("--ssl", action="store_true", help="启用 HTTPS（需先在 fsc_web_demo/ssl_cert/ 配置本地证书和私钥）")
    args = parser.parse_args()

    port = args.port if args.port is not None else (DEFAULT_SSL_PORT if args.ssl else DEFAULT_PORT)
    if not 0 <= port <= 65535:
        parser.error("端口必须在 0 到 65535 之间")

    from .server import start_server
    start_server(args.host, port, ssl_enabled=args.ssl)


if __name__ == "__main__":
    main()
