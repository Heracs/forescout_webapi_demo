"""Language selection and bilingual HTTP flows with no external connections."""
import json
import re
from unittest.mock import patch
from urllib.parse import urlencode

from fsc_web_demo import i18n
from test_events import API, EVENT, MAPPING, TARGET, catalog, host
from test_forescout import TOKEN, transport
from test_hosts import DELETED, UPDATED
from test_server import (DEX_TEST, ENV_HEADERS, MAC_PATH, PAIR, database, dex_reply,
                         environment, post, registration, request, response)


def test_browser_language_priority():
    for preference in (None, "en", "zh", "zh-TW", "zh-SG,zh-CN;q=0.8", "zh-HK", "zh-MO",
                       "zh-Hans", "zh-Hans-SG", "fr,zh-CN", "zh-CN;q=0", "zh-CN;q=0.4,en;q=0.5"):
        headers = {"Accept-Language": preference} if preference else {}
        assert i18n.request_language(headers) == "en", preference
    for preference in ("zh-CN", "ZH-Hans-CN", "en;q=0.5, zh-CN;q=0.9", "zh-CN, en"):
        assert i18n.request_language({"Accept-Language": preference}) == "zh-CN"


def test_language_cookie_and_open_tab():
    headers = {"Accept-Language": "zh-CN", "Cookie": "a=b; fsc_lang=en"}
    assert post("/setup/save", expected=400, **headers)["message"] == "The form is empty"
    headers["X-Demo-Language"] = "zh-CN"
    assert post("/setup/save", expected=400, **headers)["message"] == "表单不能为空"
    headers.update({"X-Demo-Language": "fr", "Cookie": "fsc_lang=other"})
    assert post("/setup/save", expected=400, **headers)["message"] == "表单不能为空"
    assert post("/setup/save", expected=400, **{"Accept-Language": None})["message"] == "The form is empty"


def test_dictionary_keys_are_unique():
    for lang, messages in i18n.MESSAGES.items():
        source = (i18n._LOCALES / (lang + ".json")).read_text(encoding="utf-8")
        assert len(json.loads(source, object_pairs_hook=list)) == len(messages), lang


def test_dictionary_keys_placeholders_and_fallback():
    en, zh = i18n.MESSAGES["en"], i18n.MESSAGES["zh-CN"]
    assert en.keys() == zh.keys()
    for key in en:
        assert en[key].strip() and zh[key].strip()
        assert sorted(re.findall(r"\{\w+\}", en[key])) == sorted(re.findall(r"\{\w+\}", zh[key])), key
    with i18n.use_language("zh-CN"), patch.dict(en, {"js.test": "Fallback </script>"}):
        assert i18n.t("js.test") == "Fallback </script>"
        assert "</script>" not in i18n.client_messages()
        assert json.loads(i18n.client_messages())["js.test"] == "Fallback </script>"


def test_existing_pages_use_selected_language_and_keep_environment():
    with database():
        post("/setup/save", urlencode(environment("实验 <A>")).encode())
        for lang, label in (("en", "Host Query"), ("zh-CN", "终端信息查询")):
            for path in ("/setup", "/demo/mac-list/request", "/demo/mac-list/admin",
                         "/demo/security-event", "/demo/host-query", "/demo/network-segments"):
                status, _, content = request(path, method="GET", Cookie="fsc_lang=" + lang)
                page = content.decode()
                assert status == 200 and f'<html lang="{lang}">' in page and label in page
                assert page.index("实验 &lt;A&gt;") < page.index('id="language-select"')
                assert f'value="{lang}" selected' in page
                assert "sample-dex" not in page
                if path == "/setup":
                    assert ("server and account are unchanged" if lang == "en" else "服务器和账号未变") in page
                    assert ("Test Admin API" if lang == "en" else "测试 Admin API") in page
                if path == "/demo/network-segments":
                    assert ("Configure an Admin API account" if lang == "en" else "请先配置 Admin API") in page
                    assert 'id="refresh-segments"' not in page


def _demo_flow(lang):
    login = response(TOKEN)
    replies = [login, catalog(("Demo_Risk_Level", "Risk")), dex_reply(), *PAIR * 5,
               UPDATED, login, host(), DELETED, DELETED, DELETED, login, host()]
    headers = dict(ENV_HEADERS, Cookie="fsc_lang=" + lang)

    def run(path, body=b""):
        result = post(path, body, **headers)
        assert result["success"], path
        return result["data"]

    def event(action, form):
        return run(API + action, urlencode(form).encode())

    with database(), transport(*replies) as send, patch("secrets.token_hex", return_value="0011223344"):
        form = environment()
        post("/setup/save", urlencode(form).encode(), Cookie=headers["Cookie"])
        form.update(active_id=1, active_version=1, environment_id=1, version=1)
        run("/api/setup/test-webapi", urlencode(form).encode())
        checks = run(DEX_TEST, urlencode(form).encode())["checks"]
        assert len(checks) == 4 and all(item["status"] == "available" for item in checks)
        data = run(MAC_PATH + "/register", registration(applicant="测试 <A>"))
        assert data["request"]["applicant"] == "测试 <A>"
        assert ("Delete" if lang == "en" else "删除") in data["row_html"]
        assert run(MAC_PATH + "/1/revoke")["status"] == "revoked"
        headers["X-Environment-Version"] = str(event("mapping", MAPPING)["version"])
        assert event("preview-update", EVENT)["preview"]
        event("update", dict(EVENT, confirm="yes"))
        assert event("query", TARGET)["values"] == {MAPPING["risk"]: "HIGH"}
        event("clear", dict(TARGET, confirm="yes"))
        run("/api/scenario/host-query", urlencode({"address": TARGET["address"]}).encode())
        assert send.call_count == len(replies)
        return send.call_args_list


def test_language_does_not_change_forescout_requests():
    assert _demo_flow("en") == _demo_flow("zh-CN")
