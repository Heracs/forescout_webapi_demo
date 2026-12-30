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

from . import __version__, actions, events, host_query, storage
from .i18n import request_language, use_language, t
from .views import (page_setup, page_scenario1_request, page_scenario1_admin,
                    page_security_event, page_host_query, page_network_segments, _request_row)

STATIC_DIR = Path(__file__).parent / "static"
STATIC_FILES = {
    "/static/app.css": (STATIC_DIR / "app.css", "text/css"),
    "/static/app.js": (STATIC_DIR / "app.js", "text/javascript"),
}


class FormError(ValueError):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status


def request_id(value):
    if not re.fullmatch(r"[0-9]{1,19}", value) or not 0 < int(value) < 2**63:
        raise FormError(400, t("http.bad_id"))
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
        with use_language(request_language(self.headers)):
            try:
                handle()
            except actions.ActionError as exc:
                self._json({"success": False, "message": str(exc), "data": exc.data}, exc.status)
            except FormError as exc:
                self._error(exc.status, str(exc))
            except sqlite3.Error:
                self._error(500, t("http.db_error"))

    def _get(self):
        if not self._local_request():
            return self._error(403, t("http.local_only"))
        path, _, query = self.path.partition("?")
        if path in STATIC_FILES:
            file, mime = STATIC_FILES[path]
            try:
                content = file.read_bytes()
            except OSError:
                return self._error(404, t("http.asset_unavailable"))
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
        elif path == "/demo/network-segments":
            self._html(page_network_segments(actions.page_data()))
        elif match := re.fullmatch(r"/api/preview/(webapi|dexapi|adminapi)", path):
            self._json(actions.preview(self._request_context(), match[1]))
        elif match := re.fullmatch(r"/api/scenario/mac-list/([^/]*)/status", path):
            rid = request_id(match[1])
            self._json(actions.request_status(self._request_context(), rid))
        elif path in ("/demo/host-query", "/scenario/host-query"):
            self._html(page_host_query(actions.page_data()))
        else:
            self._error(404, t("http.not_found"))

    def _post(self):
        # 先收完长度受限的正文，避免 HTTPS 提前关闭时丢失 403 / 415 响应。
        body = self._read_body()
        if not self._local_request():
            return self._error(403, t("http.origin"))
        path = self.path.partition("?")[0]
        query = re.fullmatch(r"/api/scenario/host-query(?:/(classification|policies|policy))?", path)
        if query:
            return self._json(host_query.run(self._request_context(), self._parse_form(body), query[1]))
        segments = re.fullmatch(r"/api/scenario/network-segments(?:/(preview|confirm))?", path)
        if segments:
            fields = self._parse_form(body)
            if not segments[1]:
                if fields:
                    return self._error(400, t("api.admin.no_parameters"))
            else:
                required = {"operation"}
                if fields.get("operation") in ("create", "add", "delete"):
                    required.add("value")
                    if not fields.get("value", "").strip():
                        return self._error(400, t("http.bad_form"))
                elif fields.get("operation") != "remove":
                    return self._error(400, t("http.bad_form"))
                if segments[1] == "confirm":
                    required.add("revision")
                    if not re.fullmatch(r"[a-f0-9]{64}", fields.get("revision", "")):
                        return self._error(400, t("api.admin.changed"))
                if fields.keys() != required:
                    return self._error(400, t("http.bad_form"))
            return self._json(actions.network_segments(self._request_context(), **fields))
        operation = re.fullmatch(r"/setup/(save|switch|disable|enable|delete)", path)
        action = re.fullmatch(r"/api/scenario/mac-list/([^/]*)/(revoke|confirm)", path)
        event = re.fullmatch(r"/api/scenario/security-event/([a-z-]+)", path)
        if event and event[1] in events.OPERATIONS:
            return self._json(events.run(self._request_context(), event[1], self._parse_form(body)))
        tests = {"/api/setup/test-webapi": "webapi", "/api/setup/test-dexfsapi": "dexapi",
                 "/api/setup/test-adminapi": "adminapi"}
        if not (operation or action or path in tests
                or path in ("/api/setup/confirm-cleanup", "/api/scenario/mac-list/register")):
            return self._error(404, t("http.not_found"))

        form = self._parse_form(body)
        if action:
            rid = request_id(action[1])
            return self._json(actions.process_request(self._request_context(), rid, action[2], form))
        elif not form:
            return self._error(400, t("http.empty_form"))
        elif operation:
            message = actions.change_environment(operation[1], form)
            return self._json({"success": True, "message": message})
        elif path in tests:
            return self._json(actions.test_connection(tests[path], form))
        elif path == "/api/setup/confirm-cleanup":
            return self._json(actions.confirm_cleanup(form))

        self._json(actions.submit_request(form))

    # ─── Helpers ───────────────────────────────────────

    def _request_context(self):
        ids = self.headers.get_all("X-Environment-Id", [])
        versions = self.headers.get_all("X-Environment-Version", [])
        if len(ids) != 1 or len(versions) != 1:
            raise FormError(409, t("http.missing_version"))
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
            raise FormError(400, t("http.bad_length"))
        length = int(lengths[0])
        if length > 65536:
            raise FormError(413, t("http.too_large"))
        body = self.rfile.read(length)
        if len(body) != length:
            raise FormError(400, t("http.incomplete"))
        return body

    def _parse_form(self, body: bytes) -> dict:
        if body or "Content-Type" in self.headers:
            if (len(self.headers.get_all("Content-Type", [])) != 1
                    or self.headers.get_content_type() != "application/x-www-form-urlencoded"
                    or self.headers.get_content_charset("utf-8") != "utf-8"):
                raise FormError(415, t("http.content_type"))
        if not body:
            return {}
        if re.search(rb"%(?![0-9a-fA-F]{2})", body):
            raise FormError(400, t("http.bad_encoding"))
        try:
            fields = urllib.parse.parse_qsl(body.decode("utf-8"), keep_blank_values=True,
                                            strict_parsing=True, errors="strict")
        except ValueError as exc:
            raise FormError(400, t("http.bad_form")) from exc
        form = dict(fields)
        if "" in form or len(form) != len(fields):
            raise FormError(400, t("http.bad_field"))
        return form

    def _json(self, data: dict, status: int = 200):
        result = {"message": "", "data": {}, "api_calls": [], **data}
        if "request" in result["data"]:
            row = result["data"]["request"]
            result["data"]["row_html"] = _request_row(row)
            if not result["data"]["row_html"]:
                # 结束记录只用于核对状态和移除页面行，不再回传登记人信息。
                result["data"]["request"] = {k: row[k] for k in (
                    "id", "environment_id", "status", "mac_normalized", "list_name")}
        self._send(json.dumps(result, ensure_ascii=False).encode("utf-8"), "application/json", status)

    def log_message(self, format, *args):
        pass  # suppress default log noise


def start_server(host: str, port: int, ssl_enabled: bool = False):
    from .config import SSL_CERT_FILE, SSL_KEY_FILE
    if host not in ("localhost", "127.0.0.1"):
        raise ValueError("仅允许本机回环地址")
    try:
        with storage.instance_lock():
            with ThreadingHTTPServer(("127.0.0.1", port), FSCRequestHandler) as server:
                # 关闭服务时先等待请求线程退出，最后才释放数据目录锁。
                server.daemon_threads = False
                if ssl_enabled:
                    if not (os.path.isfile(SSL_CERT_FILE) and os.path.isfile(SSL_KEY_FILE)):
                        sys.exit("错误：请先在 ssl_cert 目录配置 cert.pem 和 key.pem。")
                    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                    ctx.load_cert_chain(SSL_CERT_FILE, SSL_KEY_FILE)
                    server.socket = ctx.wrap_socket(server.socket, server_side=True)
                # 先确认端口与证书可用，再对旧库做原位升级。
                storage.init_db()
                with storage.connection(write=True) as db:
                    storage.recover_processing(db)
                proto = "https" if ssl_enabled else "http"
                print(f"Forescout Web API Demo v{__version__} running on {proto}://{host}:{server.server_port}", flush=True)
                server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down.")
    except RuntimeError as exc:
        sys.exit(str(exc))
    except (OSError, sqlite3.Error) as exc:
        sys.exit(f"启动失败，请检查端口、数据目录权限、数据库及本地证书。({type(exc).__name__})")
