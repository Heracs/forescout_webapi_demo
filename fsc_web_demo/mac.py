# fsc_web_demo/mac.py
"""MAC 地址校验与标准化"""
import re

_MAC_HEX_PATTERN = re.compile(r"^[0-9a-fA-F]{12}$")


def _clean(raw: str) -> str:
    """去除分隔符 (:-.)，转小写。"""
    return re.sub(r"[:\-\.]", "", raw).lower()


def normalize_mac(raw: str) -> str:
    """去除分隔符 (:-.)，转小写。校验失败时抛出 ValueError。

    Raises:
        ValueError: 如果输入不是合法的 MAC 地址格式。
    """
    if not raw or not isinstance(raw, str):
        raise ValueError(f"非法MAC地址格式: {raw}")
    cleaned = _clean(raw)
    if not _MAC_HEX_PATTERN.match(cleaned):
        raise ValueError(f"非法MAC地址格式: {raw}")
    return cleaned


def validate_mac(raw: str) -> tuple:
    """校验 MAC 地址格式。返回 (valid: bool, message: str)。"""
    if not raw or not isinstance(raw, str):
        return (False, "非法MAC地址格式")
    cleaned = _clean(raw)
    if _MAC_HEX_PATTERN.match(cleaned):
        return (True, "")
    return (False, "非法MAC地址格式")
