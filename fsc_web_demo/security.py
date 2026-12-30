# fsc_web_demo/security.py
"""本地密码混淆、脱敏及出站 HTTPS"""
import base64
import hashlib
import http.client
import socket
import ssl
import time
from contextlib import closing

from .config import DEX_RESPONSE_LIMIT, WEB_RESPONSE_LIMIT, OBFUSCATION_KEY, MASK_PASSWORD

_KEY = (OBFUSCATION_KEY * 4).encode()  # 足够长度


def _xor_bytes(data: bytes) -> bytes:
    return bytes(b ^ _KEY[i % len(_KEY)] for i, b in enumerate(data))


def obfuscate(plain: str) -> str:
    """简单混淆：base64 + XOR。不是加密，仅防止明文存储。"""
    b = plain.encode("utf-8")
    return base64.urlsafe_b64encode(_xor_bytes(b)).decode("ascii")


def deobfuscate(encoded: str) -> str:
    """还原混淆字符串；不忽略已损坏的编码字符。"""
    b = base64.b64decode(encoded.encode("ascii"), altchars=b"-_", validate=True)
    return _xor_bytes(b).decode("utf-8")


def mask_password(pwd: str) -> str:
    """密码统一脱敏。"""
    return MASK_PASSWORD


# 登录令牌、Basic 认证头和密码一律整体隐藏。
mask_basic_auth = mask_jwt = mask_password


# 仅在本次 Demo 进程内记住自签名证书，无需用户在页面操作。
_demo_peers = {}


def _connect(server, timeout, fingerprint):
    pin = fingerprint or _demo_peers.get(server)
    if not pin:
        conn = http.client.HTTPSConnection(server, 443, timeout=timeout, context=ssl.create_default_context())
        conn.auto_open = False
        try:
            conn.connect()
            return conn
        except ssl.SSLCertVerificationError as exc:
            conn.close()
            # 仅接受自签名叶证书。其他证书错误不降级，握手阶段尚未发送 HTTP。
            if getattr(exc, "verify_code", None) != 18:
                raise
        except OSError:
            conn.close()
            raise

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    conn = http.client.HTTPSConnection(server, 443, timeout=timeout, context=context)
    conn.auto_open = False
    try:
        conn.connect()
        cert = conn.sock.getpeercert(binary_form=True)
        if not cert:
            raise ssl.SSLError("服务器未提供证书")
        actual = hashlib.sha256(cert).hexdigest()
        if actual != (pin or _demo_peers.setdefault(server, actual)):
            raise ssl.SSLCertVerificationError("服务器证书已变化")
        return conn
    except OSError:
        conn.close()
        raise


def https_request(server, method, path, headers, body, timeout, fingerprint=""):
    """单次发送，不跟随重定向。开始发送后，即使断线也不能断言写入未发生。"""
    started = time.monotonic()
    result = dict(status=None, body=b"", sent=False, error="", too_large=False)
    limit = DEX_RESPONSE_LIMIT if path.startswith("/fsapi/") else WEB_RESPONSE_LIMIT
    try:
        with closing(_connect(server, timeout, fingerprint)) as conn:
            result["sent"] = True
            conn.request(method, path, body=body, headers=headers)
            with closing(conn.getresponse()) as response:
                result["status"] = response.status
                expected = response.length
                content = response.read(limit + 1)
                if len(content) > limit:
                    result.update(too_large=True, error="响应超过读取上限。", size_bytes=len(content))
                elif expected is not None and len(content) != expected:
                    result["error"] = "响应传输不完整。"
                else:
                    result["body"] = content
    except ssl.SSLCertVerificationError:
        result["error"] = "服务器证书已变化或验证失败，未发送凭据。请核对服务器地址和证书。"
    except (socket.timeout, TimeoutError):
        result["error"] = "请求超时。"
    except ssl.SSLError:
        result["error"] = "TLS 连接失败，请检查服务器证书及 HTTPS 配置。"
    except (OSError, http.client.HTTPException, ValueError):
        result["error"] = "连接失败或响应不完整，请检查服务器及网络。"
    result["elapsed_ms"] = round((time.monotonic() - started) * 1000)
    return result
