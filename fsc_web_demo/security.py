# fsc_web_demo/security.py
"""密码简单混淆与敏感信息脱敏"""
import base64

from .config import OBFUSCATION_KEY, MASK_PASSWORD

_KEY = (OBFUSCATION_KEY * 4).encode()  # 足够长度


def _xor_bytes(data: bytes) -> bytes:
    return bytes(b ^ _KEY[i % len(_KEY)] for i, b in enumerate(data))


def obfuscate(plain: str) -> str:
    """简单混淆：base64 + XOR。不是加密，仅防止明文存储。"""
    b = plain.encode("utf-8")
    return base64.urlsafe_b64encode(_xor_bytes(b)).decode("ascii")


def deobfuscate(encoded: str) -> str:
    """还原混淆字符串。"""
    b = base64.urlsafe_b64decode(encoded.encode("ascii"))
    return _xor_bytes(b).decode("utf-8")


def mask_password(pwd: str) -> str:
    """密码统一脱敏。"""
    return MASK_PASSWORD


def mask_basic_auth(header: str) -> str:
    """Basic Auth Header 脱敏：保留前12字符 + ****masked****"""
    if len(header) <= 12:
        return "****masked****"
    return header[:12] + "****masked****"


def mask_jwt(token: str) -> str:
    """JWT Token 脱敏：保留前20字符 + ***masked***"""
    if len(token) <= 20:
        return "***masked***"
    return token[:20] + "***masked***"
