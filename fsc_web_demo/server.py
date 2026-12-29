# fsc_web_demo/server.py
"""基于 http.server 的 HTTP 路由与请求分发"""
import json
import os
import re
import sqlite3
import ssl
import sys
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from . import __version__, actions, events, storage
from .views import (page_setup, page_scenario1_request, page_scenario1_admin,
                    page_security_event, page_placeholder, _request_row)

STATIC_DIR = Path(__file__).parent / "static"
STATIC_FILES = {
    "/static/app.css": (STATIC_DIR / "app.css", "text/css"),
    "/static/app.js": (STATIC_DIR / "app.js", "text/javascript"),
}


class FormError(ValueError):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status


def request_id(value, label="申请"):
    if not re.fullmatch(r"[0-9]{1,19}", value) or not 0 < int(value) < 2**63:
        raise FormError(400, f"{label}编号无效")
    return int(value)


class FSCRequestHandler(BaseHTTPRequestHandler):
    # 限制空闲浏览器连接等待时间，退出时可以等已接收的请求处理完毕。
    timeout = 10

    def _local_request(self):
        secure = isinstance(self.connection, ssl.SSLSocket)
        port = self.server.server_port
        names = ("127.0.0.1", "localhost")
        allowed = {f"{name}:{port}" for name in names}
        if port == (443 if secure else 80):
            allowed.update(names)
        hosts = self.headers.get_all("Host", [])
        if len(hosts) != 1 or hosts[0].lower() not in allowed:
            return False
        if self.command == "GET":
            return True

        if self.headers.get("Sec-Fetch-Site") in ("cross-site", "same-site"):
            return False
        expected = ("https://" if secure else "http://") + hosts[0].lower()
        origins = self.headers.get_all("Origin", [])
        if origins:
            return len(origins) == 1 and origins[0].lower() == expected
        # 本机命令行客户端可能不发送浏览器来源头。
        refs = self.headers.get_all("Referer", [])
        return not refs or (len(refs) == 1 and refs[0].lower().startswith(expected + "/"))

    def do_GET(self):
        self._dispatch(self._get)

    def do_POST(self):
        self._dispatch(self._post)

    def _dispatch(self, handle):
        try:
            handle()
        except actions.ActionError as exc:
            self._json({"success": False, "message": str(exc), "data": exc.data}, exc.status)
        except FormError as exc:
            self._error(exc.status, str(exc))
        except sqlite3.Error:
            self._error(500, "本地数据库操作失败，请检查当前状态。")

    def _get(self):
        if not self._local_request():
            return self._error(403, "仅允许本机访问")
        path, _, query = self.path.partition("?")
        if path in STATIC_FILES:
            file, mime = STATIC_FILES[path]
            try:
                content = file.read_bytes()
            except OSError:
                return self._error(404, "静态资源不可用")
            self._send(content, mime)
        elif path in ("/", "/demos"):
            self._redirect("/demo/mac-list/request")
        elif path == "/setup":
            new = urllib.parse.parse_qs(query).get("new") == ["1"]
            self._html(page_setup(actions.page_data(), new=new))
        elif path == "/demo/security-event":
            self._html(page_security_event(actions.page_data()))
        elif path == "/demo/mac-list/request":
            self._html(page_scenario1_request(actions.page_data()))
        elif path in ("/demo/mac-list/admin", "/admin/mac-list/requests"):
            self._html(page_scenario1_admin(actions.page_data(include_requests=True)))
        elif match := re.fullmatch(r"/api/preview/(webapi|dexapi)", path):
            self._json(actions.preview(self._request_context(), match[1]))
        elif match := re.fullmatch(r"/api/scenario/mac-list/([^/]*)/preview/(approve|revoke)", path):
            rid = request_id(match[1])
            self._json(actions.preview(self._request_context(), match[2], rid))
        elif path == "/api/setup/logs":
            self._json(actions.history(self._request_context()))
        elif match := re.fullmatch(r"/api/logs/([^/]*)", path):
            log_id = request_id(match[1], "日志")
            self._json(actions.history_detail(self._request_context(), log_id))
        elif path == "/api/scenario/mac-list/requests":
            data = actions.page_data(include_requests=True)
            self._json({"success": True, "data": {"requests": data["requests"]}})
        elif match := re.fullmatch(r"/api/scenario/mac-list/([^/]*)/status", path):
            rid = request_id(match[1])
            self._json(actions.request_status(self._request_context(), rid))
        elif match := re.fullmatch(r"/api/scenario/mac-list/([^/]*)/logs", path):
            rid = request_id(match[1])
            if "X-Environment-Id" in self.headers or "X-Environment-Version" in self.headers:
                self._json(actions.history(self._request_context(), rid))
            else:
                # 保留原有只读摘要入口，详情始终需要当前环境和版本。
                self._json({"success": True, "data": {"logs": actions.request_logs(rid)}})
        elif path == "/scenario/host-query":
            self._html(page_placeholder(actions.page_data(), "场景二：Host Query",
                "按 IP/MAC 查询 Forescout 主机详细信息，包括在线状态、分类、操作系统、所属组等。",
                "scenario2"))
        elif path == "/scenario/policy-recheck":
            self._html(page_placeholder(actions.page_data(), "场景三：Policy Recheck",
                "对指定终端触发 Forescout 策略重检，验证策略匹配结果。",
                "scenario3"))
        else:
            self._error(404, "请求路径不存在")

    def _post(self):
        # 先收完长度受限的正文，避免 HTTPS 提前关闭时丢失 403 / 415 响应。
        body = self._read_body()
        if not self._local_request():
            return self._error(403, "请求来源与本机页面不一致")
        path = self.path.partition("?")[0]
        operation = re.fullmatch(r"/setup/(save|switch|disable|enable|delete)", path)
        certificate = re.fullmatch(r"/api/setup/certificate/(inspect|trust|clear)", path)
        action = re.fullmatch(r"/api/scenario/mac-list/([^/]*)/(approve|reject|revoke|confirm)", path)
        event = re.fullmatch(r"/api/scenario/security-event/([a-z-]+)", path)
        if event and event[1] in events.OPERATIONS:
            return self._json(events.run(self._request_context(), event[1], self._parse_form(body)))
        tests = {"/api/setup/test-webapi": "webapi", "/api/setup/test-dexfsapi": "dexapi"}
        list_actions = {"/api/setup/check-list": actions.check_list,
                        "/api/setup/confirm-cleanup": actions.confirm_cleanup}
        if not (operation or action or certificate or path in tests or path in list_actions
                or path == "/api/scenario/mac-list/submit"):
            return self._error(404, "请求路径不存在")

        form = self._parse_form(body)
        if action:
            rid = request_id(action[1])
            return self._json(actions.process_request(self._request_context(), rid, action[2], form))
        elif not form:
            return self._error(400, "表单不能为空")
        elif operation:
            message = actions.change_environment(operation[1], form)
            return self._json({"success": True, "message": message})
        elif certificate:
            return self._json(actions.certificate(certificate[1], form))
        elif path in tests:
            return self._json(actions.test_connection(tests[path], form))
        elif path in list_actions:
            return self._json(list_actions[path](form))

        self._json(actions.submit_request(form))

    # ─── Helpers ───────────────────────────────────────

    def _request_context(self):
        ids = self.headers.get_all("X-Environment-Id", [])
        versions = self.headers.get_all("X-Environment-Version", [])
        if len(ids) != 1 or len(versions) != 1:
            raise FormError(409, "环境或配置版本缺失或重复，请刷新页面。")
        return {"active_id": ids[0], "active_version": versions[0]}

    def _send(self, content: bytes, mime: str, status: int = 200):
        self.send_response(status)
        self.send_header("Content-Type", mime + "; charset=utf-8")
        self.send_header("Content-Length", str(len(content)))
        self.send_header("Cache-Control", "no-store")
        try:
            self.end_headers()
            self.wfile.write(content)
        except (BrokenPipeError, ConnectionResetError):
            # 浏览器超时或已关闭，业务处理结果由本地状态查询取回。
            self.close_connection = True

    def _html(self, content: str):
        self._send(content.encode("utf-8"), "text/html")

    def _redirect(self, url: str):
        from .template import render_redirect
        self.send_response(302)
        self.send_header("Location", url)
        self.end_headers()
        self.wfile.write(render_redirect(url).encode("utf-8"))

    def _error(self, code: int, msg: str):
        self._json({"success": False, "message": msg}, code)

    def _read_body(self) -> bytes:
        lengths = self.headers.get_all("Content-Length", ["0"])
        if ("Transfer-Encoding" in self.headers or len(lengths) != 1
                or not re.fullmatch(r"[0-9]{1,19}", lengths[0])):
            raise FormError(400, "请求正文长度无效")
        length = int(lengths[0])
        if length > 65536:
            raise FormError(413, "表单过大")
        body = self.rfile.read(length)
        if len(body) != length:
            raise FormError(400, "表单内容不完整")
        return body

    def _parse_form(self, body: bytes) -> dict:
        if body or "Content-Type" in self.headers:
            if (len(self.headers.get_all("Content-Type", [])) != 1
                    or self.headers.get_content_type() != "application/x-www-form-urlencoded"
                    or self.headers.get_content_charset("utf-8") != "utf-8"):
                raise FormError(415, "仅支持 UTF-8 URL 编码表单")
        if not body:
            return {}
        if re.search(rb"%(?![0-9a-fA-F]{2})", body):
            raise FormError(400, "表单编码无效")
        try:
            fields = urllib.parse.parse_qsl(body.decode("utf-8"), keep_blank_values=True,
                                            strict_parsing=True, errors="strict")
        except ValueError as exc:
            raise FormError(400, "表单内容或 UTF-8 编码无效") from exc
        form = dict(fields)
        if "" in form or len(form) != len(fields):
            raise FormError(400, "表单字段名为空或重复")
        return form

    def _json(self, data: dict, status: int = 200):
        result = {"message": "", "data": {}, "api_calls": [], **data}
        if "request" in result["data"]:
            result["data"]["row_html"] = _request_row(result["data"]["request"])
        self._send(json.dumps(result, ensure_ascii=False).encode("utf-8"), "application/json", status)

    def log_message(self, format, *args):
        pass  # suppress default log noise


def start_server(host: str, port: int, ssl_enabled: bool = False):
    from .config import SSL_CERT_FILE, SSL_KEY_FILE
    if host not in ("localhost", "127.0.0.1"):
        raise ValueError("仅允许本机回环地址")
    try:
        with storage.instance_lock():
            storage.init_db()
            with ThreadingHTTPServer(("127.0.0.1", port), FSCRequestHandler) as server:
                # 关闭服务时先等待请求线程退出，最后才释放数据目录锁。
                server.daemon_threads = False
                if ssl_enabled:
                    if not (os.path.isfile(SSL_CERT_FILE) and os.path.isfile(SSL_KEY_FILE)):
                        sys.exit("错误：请先在 ssl_cert 目录配置 cert.pem 和 key.pem。")
                    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                    ctx.load_cert_chain(SSL_CERT_FILE, SSL_KEY_FILE)
                    server.socket = ctx.wrap_socket(server.socket, server_side=True)
                with storage.connection(write=True) as db:
                    storage.recover_processing(db)
                    storage.expire_details(db)
                proto = "https" if ssl_enabled else "http"
                print(f"Forescout Web API Demo v{__version__} running on {proto}://{host}:{server.server_port}", flush=True)
                server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down.")
    except RuntimeError as exc:
        sys.exit(str(exc))
    except (OSError, sqlite3.Error) as exc:
        sys.exit(f"启动失败，请检查端口、数据目录权限、数据库及本地证书。({type(exc).__name__})")
