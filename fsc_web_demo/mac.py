"""终端单播 MAC 地址校验与标准化。"""
import re

# 支持连续 12 位、六组两位（分隔符一致）及三组四位点分格式。
_MAC_PATTERN = re.compile(
    r"[0-9a-f]{12}"
    r"|[0-9a-f]{2}([:.-])[0-9a-f]{2}(?:\1[0-9a-f]{2}){4}"
    r"|[0-9a-f]{4}(?:\.[0-9a-f]{4}){2}"
)


def normalize_mac(raw: str) -> str:
    """返回 12 位小写地址。错误提示不回显原始输入。"""
    value = raw.strip().lower() if isinstance(raw, str) else ""
    if not _MAC_PATTERN.fullmatch(value):
        raise ValueError("非法MAC地址格式")
    cleaned = re.sub(r"[:.-]", "", value)
    if cleaned == "000000000000":
        raise ValueError("不能使用全零 MAC 地址")
    if cleaned == "ffffffffffff":
        raise ValueError("不能使用广播 MAC 地址")
    if int(cleaned[:2], 16) & 1:
        raise ValueError("不能使用组播 MAC 地址")
    return cleaned


def validate_mac(raw: str) -> tuple:
    """校验 MAC 地址格式。返回 (valid: bool, message: str)。"""
    try:
        normalize_mac(raw)
    except ValueError as exc:
        return False, str(exc)
    return True, ""
