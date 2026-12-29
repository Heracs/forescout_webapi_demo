# fsc_web_demo/server.py
"""基于 http.server 的 HTTP 路由与请求分发"""
import json
import os
import ssl
import sys
import urllib.parse
import cgi
from io import BytesIO
from http.server import HTTPServer, BaseHTTPRequestHandler
from socketserver import ThreadingMixIn


class ThreadingHTTPServer(ThreadingMixIn, HTTPServer):
    """多线程 HTTP 服务器，避免单请求阻塞整个服务"""
    daemon_threads = True

from .storage import (init_db, set_setting, add_request,
                       update_request_status, add_api_log, get_setting, get_request_by_id,
                       get_all_requests)
from .forescout import (webapi_login, webapi_lookup_mac, fsapi_add_list_value,
                        test_fsapi_auth, fsapi_delete_list_value, _now_str)
from .mac import validate_mac, normalize_mac
from .views import page_setup, page_scenario1_request, page_scenario1_admin, page_placeholder


class FSCRequestHandler(BaseHTTPRequestHandler):

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/":
            self._redirect("/demo/mac-list/request")
        elif path == "/demos":
            self._redirect("/demo/mac-list/request")
        elif path == "/setup":
            self._html(page_setup())
        elif path == "/demo/mac-list/request":
            self._html(page_scenario1_request())
        elif path == "/demo/mac-list/admin":
            self._html(page_scenario1_admin())
        elif path == "/admin/mac-list/requests":
            self._html(page_scenario1_admin())
        elif path == "/api/scenario/mac-list/requests":
            self._api_mac_list_requests()
        elif path == "/scenario/host-query":
            self._html(page_placeholder("场景二：Host Query",
                "按 IP/MAC 查询 Forescout 主机详细信息，包括在线状态、分类、操作系统、所属组等。",
                "scenario2"))
        elif path == "/scenario/policy-recheck":
            self._html(page_placeholder("场景三：Policy Recheck",
                "对指定终端触发 Forescout 策略重检，验证策略匹配结果。",
                "scenario3"))
        else:
            self._error(404, "Not found")

    def do_POST(self):
        path = self.path.split("?")[0]
        form = self._parse_form()

        if path == "/api/setup/test-webapi":
            self._api_setup_test_webapi(form)
        elif path == "/api/setup/test-dexfsapi":
            self._api_setup_test_dexfsapi(form)
        elif path == "/api/scenario/mac-list/submit":
            self._api_mac_list_submit(form)
        elif path.startswith("/api/scenario/mac-list/") and path.endswith("/approve"):
            self._api_mac_list_approve(path)
        elif path.startswith("/api/scenario/mac-list/") and path.endswith("/reject"):
            self._api_mac_list_reject(path)
        elif path.startswith("/api/scenario/mac-list/") and path.endswith("/revoke"):
            self._api_mac_list_revoke(path)
        elif path == "/setup/save":
            self._handle_setup_save(form)
        else:
            self._error(404, "Not found")

    def _handle_setup_save(self, form):
        set_setting("forescout_server", form.get("server", "").strip())
        set_setting("webapi_username", form.get("webapi_username", "").strip())
        if form.get("webapi_password", ""):
            set_setting("webapi_password", form.get("webapi_password", ""))
        set_setting("dexapi_username", form.get("dexapi_username", "").strip())
        if form.get("dexapi_password", ""):
            set_setting("dexapi_password", form.get("dexapi_password", ""))
        set_setting("demo_list_names", form.get("demo_list_names", "").strip())
        self._html(page_setup("配置已保存。"))

    # ─── JSON API Handlers ─────────────────────────────

    def _api_setup_test_webapi(self, form):
        from .security import mask_password, mask_jwt
        server = form.get("server", "") or get_setting("forescout_server") or ""
        user = form.get("webapi_username", "") or get_setting("webapi_username") or ""
        pwd = form.get("webapi_password", "") or get_setting("webapi_password") or ""
        if not server:
            form_server = repr(form.get('server', ''))
            stored_server = repr(get_setting('forescout_server'))
            self._json({"success": False, "logs": [
                {"type": "error", "time": "", "message": "未填写服务器地址。请先在左侧表单中填写服务器地址并点击[保存配置]，或直接在输入框中输入后重试。"},
                {"type": "info", "time": "", "message": f"调试信息: 表单server={form_server}, 已存储server={stored_server}"}
            ]})
            return
        result = webapi_login(server, user, pwd, timeout=8)
        if result:
            logs = result.get("logs", [])
            from .forescout import _https_get
            token = result["token"]
            code, data = _https_get(
                f"https://{server}/api/hostfields",
                {"Authorization": token, "Accept": "application/hal+json"}
            )
            if code == 200:
                hostfields = json.loads(data)
                count = len(hostfields.get('hostFields', []))
                logs.append({"type": "info", "time": _now_str(),
                            "message": f"验证查询 GET /api/hostfields → HTTP {code}, {count} 个字段"})
            self._json({"success": True, "logs": logs})
        else:
            self._json({"success": False, "logs": [
                {"type": "error", "time": "", "message": "Web API 登录失败，请确认服务器地址和凭据"}
            ]})

    def _api_setup_test_dexfsapi(self, form):
        server = form.get("server", "") or get_setting("forescout_server") or ""
        user = form.get("dexapi_username", "") or get_setting("dexapi_username") or ""
        pwd = form.get("dexapi_password", "") or get_setting("dexapi_password") or ""
        if not server:
            form_server = repr(form.get('server', ''))
            stored_server = repr(get_setting('forescout_server'))
            self._json({"success": False, "logs": [
                {"type": "error", "time": "", "message": "未填写服务器地址。请先在左侧表单中填写服务器地址并点击[保存配置]。"},
                {"type": "info", "time": "", "message": f"调试信息: 表单server={form_server}, 已存储server={stored_server}"}
            ]})
            return
        result = test_fsapi_auth(server, user, pwd)
        self._json({"success": result["success"], "logs": result.get("logs", [])})

    def _api_mac_list_submit(self, form):
        applicant = form.get("applicant", "").strip()
        department = form.get("department", "").strip()
        mac_raw = form.get("mac", "").strip()
        list_name = form.get("list_name", "").strip()
        purpose = form.get("purpose", "").strip() or "Demo测试"

        valid, err = validate_mac(mac_raw)
        if not valid:
            self._json({"success": False, "logs": [
                {"type": "error", "time": _now_str(), "message": err}
            ]})
            return

        normalized = normalize_mac(mac_raw)
        rid = add_request(applicant, department, mac_raw, normalized, list_name, purpose)
        if rid is None:
            self._json({"success": False, "logs": [
                {"type": "error", "time": _now_str(), "message": "已存在相同 MAC + List 的待审批申请，请勿重复提交。"}
            ]})
            return

        logs = [
            {"type": "info", "time": _now_str(), "message": "MAC 申请已提交"},
            {"type": "info", "time": _now_str(), "message": f"原始 MAC: {mac_raw} → 规范化: {normalized}"},
            {"type": "success", "time": _now_str(), "message": f"申请已创建，编号：{rid}，状态：pending"},
        ]
        self._json({"success": True, "logs": logs, "data": {"rid": rid}})

    def _api_mac_list_approve(self, path):
        rid = int(path.rsplit("/", 2)[-2])
        req = get_request_by_id(rid)
        if not req:
            self._json({"success": False, "logs": [
                {"type": "error", "time": _now_str(), "message": "申请不存在"}
            ]})
            return
        if req["status"] != "pending":
            self._json({"success": False, "logs": [
                {"type": "error", "time": _now_str(), "message": "只有 pending 状态的申请可以批准"}
            ]})
            return

        server = get_setting("forescout_server")
        du = get_setting("dexapi_username")
        dp = get_setting("dexapi_password")
        all_logs = []

        # Step 1: Web API login
        token_result = webapi_login(server, get_setting("webapi_username"),
                                    get_setting("webapi_password"))
        if token_result:
            all_logs.extend(token_result.get("logs", []))
            token = token_result["token"]
            # Step 2: best-effort MAC lookup
            lookup_result = webapi_lookup_mac(server, token, req["mac_normalized"])
            if lookup_result:
                all_logs.extend(lookup_result.get("logs", []))
                add_api_log(rid, "mac_lookup",
                    json.dumps({"status": "ok", "mac": req["mac_normalized"],
                                "ip": lookup_result.get("ip")}))
            else:
                all_logs.append({"type": "info", "time": _now_str(),
                                "message": "MAC 主机信息未找到（继续执行）"})
                add_api_log(rid, "mac_lookup",
                    json.dumps({"status": "not_found", "mac": req["mac_normalized"]}))

        # Step 3: FSAPI add_list_values
        result = fsapi_add_list_value(server, du, dp, req["list_name"], req["mac_normalized"])
        all_logs.extend(result.get("logs", []))
        if result["success"]:
            update_request_status(rid, "approved")
            add_api_log(rid, "fsapi_add_list",
                json.dumps({"success": True, "http_code": result["http_code"]}))
        else:
            update_request_status(rid, "api_failed")
            add_api_log(rid, "fsapi_add_list",
                json.dumps({"success": False, "http_code": result["http_code"]}))

        self._json({"success": result["success"], "logs": all_logs})

    def _api_mac_list_reject(self, path):
        rid = int(path.rsplit("/", 2)[-2])
        req = get_request_by_id(rid)
        if not req:
            self._json({"success": False, "logs": [
                {"type": "error", "time": _now_str(), "message": "申请不存在"}
            ]})
            return
        if req["status"] != "pending":
            self._json({"success": False, "logs": [
                {"type": "error", "time": _now_str(), "message": "只有 pending 状态的申请可以拒绝"}
            ]})
            return
        update_request_status(rid, "rejected")
        self._json({"success": True, "logs": [
            {"type": "success", "time": _now_str(), "message": f"申请 #{rid} 已拒绝"}
        ]})

    def _api_mac_list_revoke(self, path):
        rid = int(path.rsplit("/", 2)[-2])
        req = get_request_by_id(rid)
        if not req:
            self._json({"success": False, "logs": [
                {"type": "error", "time": _now_str(), "message": "申请不存在"}
            ]})
            return
        if req["status"] != "approved":
            self._json({"success": False, "logs": [
                {"type": "error", "time": _now_str(), "message": "只有 approved 状态的申请可以撤销"}
            ]})
            return

        server = get_setting("forescout_server")
        du = get_setting("dexapi_username")
        dp = get_setting("dexapi_password")

        result = fsapi_delete_list_value(server, du, dp, req["list_name"], req["mac_normalized"])
        if result["success"]:
            update_request_status(rid, "revoked")
            add_api_log(rid, "fsapi_delete_list",
                json.dumps({"success": True, "http_code": result["http_code"]}))
        else:
            add_api_log(rid, "fsapi_delete_list",
                json.dumps({"success": False, "http_code": result["http_code"]}))

        self._json({"success": result["success"], "logs": result.get("logs", [])})

    def _api_mac_list_requests(self):
        all_reqs = get_all_requests()
        self._json({"success": True, "data": {"requests": all_reqs}})

    # ─── Helpers ───────────────────────────────────────

    def _html(self, content: str):
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()
        self.wfile.write(content.encode("utf-8"))

    def _redirect(self, url: str):
        from .template import render_redirect
        self.send_response(302)
        self.send_header("Location", url)
        self.end_headers()
        self.wfile.write(render_redirect(url).encode("utf-8"))

    def _error(self, code: int, msg: str):
        self.send_response(code)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.end_headers()
        self.wfile.write(msg.encode("utf-8"))

    def _plain_text(self, content: str):
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.end_headers()
        self.wfile.write(content.encode("utf-8"))

    def _parse_form(self) -> dict:
        length = int(self.headers.get("Content-Length", 0))
        data = self.rfile.read(length)
        content_type = self.headers.get("Content-Type", "")
        if content_type.startswith("multipart/form-data"):
            fields = cgi.FieldStorage(
                fp=BytesIO(data),
                headers=self.headers,
                environ={
                    "REQUEST_METHOD": "POST",
                    "CONTENT_TYPE": content_type,
                    "CONTENT_LENGTH": str(length),
                },
                keep_blank_values=True,
                encoding="utf-8",
            )
            form = {}
            for key in fields.keys():
                item = fields[key]
                if isinstance(item, list):
                    item = item[0]
                form[key] = item.value
            return form
        return dict(urllib.parse.parse_qsl(
            data.decode("utf-8"), keep_blank_values=True))

    def _json(self, data: dict):
        self.send_response(200)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.end_headers()
        self.wfile.write(json.dumps(data, ensure_ascii=False).encode("utf-8"))

    def log_message(self, format, *args):
        pass  # suppress default log noise


def start_server(host: str, port: int, ssl_enabled: bool = False):
    from .config import SSL_CERT_FILE, SSL_KEY_FILE
    init_db()
    server = ThreadingHTTPServer((host, port), FSCRequestHandler)

    if ssl_enabled:
        if not os.path.exists(SSL_CERT_FILE):
            print(f"错误：SSL 证书文件未找到: {SSL_CERT_FILE}", file=sys.stderr)
            sys.exit(1)
        if not os.path.exists(SSL_KEY_FILE):
            print(f"错误：SSL 私钥文件未找到: {SSL_KEY_FILE}", file=sys.stderr)
            sys.exit(1)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(SSL_CERT_FILE, SSL_KEY_FILE)
        server.socket = ctx.wrap_socket(server.socket, server_side=True)

    proto = "https" if ssl_enabled else "http"
    print(f"FSC Web Demo running on {proto}://{host}:{port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down.")
        server.server_close()
