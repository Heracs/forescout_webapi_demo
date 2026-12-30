"""Small, request-scoped translations shared by HTML, JSON responses and app.js."""
import json
import re
from contextlib import contextmanager
from contextvars import ContextVar
from pathlib import Path


_LOCALES = Path(__file__).with_name("locales")
MESSAGES = {lang: json.loads((_LOCALES / (lang + ".json")).read_text(encoding="utf-8"))
            for lang in ("en", "zh-CN")}
_current = ContextVar("language", default="en")


def request_language(headers):
    # An open tab keeps its UI language if another tab changes the preference.
    if headers.get("X-Demo-Language") in MESSAGES:
        return headers["X-Demo-Language"]
    for part in headers.get("Cookie", "").split(";"):
        key, _, value = part.strip().partition("=")
        if key == "fsc_lang" and value in MESSAGES:
            return value

    # Match only the highest-ranked language. zh-SG,zh-CN;q=0.8 stays English.
    best, weight = "", 0
    for item in headers.get("Accept-Language", "").lower().split(","):
        match = re.fullmatch(r"([a-z]+(?:-[a-z0-9]+)*|\*)(?:\s*;\s*q=(0(?:\.\d{0,3})?|1(?:\.0{0,3})?))?", item.strip())
        if match:
            quality = float(match[2] or "1")
            if quality > weight:
                best, weight = match[1], quality
    return "zh-CN" if best in ("zh-cn", "zh-hans-cn") else "en"


@contextmanager
def use_language(lang):
    token = _current.set(lang)
    try:
        yield
    finally:
        _current.reset(token)


def language():
    return _current.get()


def t(key, **values):
    text = MESSAGES[language()].get(key) or MESSAGES["en"][key]
    return text.format(**values) if values else text


def client_messages():
    # JSON in a non-executable script element must not contain a literal </script>.
    entries = {k: t(k) for k in MESSAGES["en"] if k.startswith("js.")}
    return json.dumps(entries, separators=(",", ":")).replace("<", "\\u003c")
