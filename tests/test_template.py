"""用展示数据验证 HTML，页面不会自行连接数据库。"""
from pathlib import Path
import sys
import re

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from fsc_web_demo import __version__
from fsc_web_demo.i18n import use_language
from fsc_web_demo.template import render_setup_redirect
from fsc_web_demo.views import (page_setup, page_scenario1_request, page_scenario1_admin,
                                page_security_event, page_host_query, page_network_segments)


def sample(**values):
    env = dict(id=4, version=8, enabled=True, name="测试 A", description="",
               server="a.invalid", webapi_username="", webapi_password_set=False,
               dexapi_account="demo", dexapi_username="demo-editor", dexapi_password_set=True,
               has_records=False, has_open=False, has_cleanup=False,
               webapi_summary="", webapi_tested_at="", dexapi_summary="", dexapi_tested_at="")
    env.update(values)
    return dict(active=env, environments=[env], requests=[])


def test_host_query_requires_only_web_api():
    for data in (dict(active=None), sample()):
        html = page_host_query(data)
        assert 'href="/setup"' in html and 'id="host-address"' not in html
    web = sample(webapi_password_set=True, webapi_username="hidden-web",
                 dexapi_password_set=False, name='QA <lab>')
    html = page_host_query(web)
    assert 'aria-current="page">终端信息查询' in html and 'QA &lt;lab&gt;' in html
    single = html.split('action="/api/scenario/host-query"', 1)[1].split("</form>", 1)[0]
    assert single.count("<input ") == 1 and 'name="address"' in single
    assert 'name="address"' in html and "192.168.1.100" in html and ">查询</button>" in html
    assert "hidden-web" not in html and 'id="host-result"' in html and 'id="log-panel"' in html
    for view in (page_setup, page_security_event, page_scenario1_request, page_scenario1_admin):
        assert 'href="/demo/host-query">终端信息查询' in view(web)


def test_dex_only_and_fixed_lists():
    html = page_scenario1_request(sample())
    assert "测试 A" in html
    assert 'action="/api/scenario/mac-list/register"' in html
    assert 'name="active_id" value="4"' in html and 'name="active_version" value="8"' in html
    assert ">提交登记</button>" in html and "暂未开放" not in html
    assert "终端登记" in html and "登记管理" in html and "审批" not in html
    assert html.index('name="mac"') < html.index('name="list_name"') < html.index('name="applicant"')
    assert re.findall(r'<(?:input|select)[^>]* name="([^"]+)"[^>]* required', html) == ["mac", "list_name"]
    for name, default in (("applicant", "演示用户"), ("department", "IT"), ("purpose", "Demo测试")):
        assert f'name="{name}" placeholder="{default}"' in html
    for name in ("Demo-Employee", "Demo-Supplier", "Demo-IoT", "Demo-Exception"):
        assert f'<option value="{name}">' in html
    assert "demo_list_names" not in page_setup(sample())


def test_network_tree_requires_only_admin_api():
    for data in (dict(active=None), sample()):
        html = page_network_segments(data)
        assert 'href="/setup"' in html and 'id="refresh-segments"' not in html
        assert 'id="segment-add"' not in html and 'id="segment-confirm"' not in html
        assert 'id="segment-cidr"' not in html and 'id="segment-remove"' not in html
    admin = sample(adminapi_username="admin-hidden", adminapi_password_set=True, dexapi_password_set=False)
    for lang, title in (("zh-CN", "网络网段管理"), ("en", "Network Segments")):
        with use_language(lang):
            for view in (page_setup, page_security_event, page_host_query, page_scenario1_request):
                assert f'href="/demo/network-segments">{title}' in view(admin)
            html = page_network_segments(admin)
            assert f'aria-current="page">{title}' in html and 'id="segment-tree"' in html
            assert 'id="refresh-segments"' in html and 'id="log-panel"' in html
            assert "admin-hidden" not in html
            assert re.search(r'<div id="segment-confirm"[^>]* hidden>', html)
            assert '<pre class="segment-ranges"></pre>' in html
            assert ('>取消</button>' if lang == "zh-CN" else '>Cancel</button>') in html


def test_network_demo_node_uses_one_batch_form_above_tree():
    admin = sample(adminapi_password_set=True)
    for lang, hint, create, add, remove in (
        ("zh-CN", "每行一个网段", "创建演示节点并添加网段", "添加网段", "删除演示节点及网段"),
        ("en", "one subnet per line", "Create demo node and add subnets", "Add subnets", "Delete demo node and subnets"),
    ):
        with use_language(lang):
            html = page_network_segments(admin)
            assert '<div id="segment-controls" hidden>' in html
            assert html.index('id="segment-add"') < html.index('id="segment-tree"')
            form = html.split('<form id="segment-add"', 1)[1].split("</form>", 1)[0]
            assert form.count("<textarea") == 1 and form.count('type="submit"') == 1
            assert 'id="segment-create"' not in html
            assert "Demo-IPAM · IPv4 CIDR" in form and hint in form
            assert re.search(r'<textarea id="segment-cidr" name="value"[^>]* required></textarea>', form)
            assert 'placeholder="10.0.0.0/26&#10;10.0.0.64/26"' in form
            assert f'data-create="{create}" data-add="{add}"' in form
            assert re.search(fr'<button type="button" id="segment-remove"[^>]* hidden>{remove}</button>', form)


def test_setup_page_escapes_saved_values():
    data = sample(name='"><script>alert(1)</script>', webapi_username='" onfocus="alert(1)',
                  dexapi_username='<dex>', dexapi_summary='<测试成功>', dexapi_tested_at="2026-01-01",
                  webapi_password="never-render-this", dexapi_password="never-render-that",
                  adminapi_username="<api-admin>", adminapi_password_set=True, adminapi_password="never-render-admin")
    html = page_setup(data)
    assert '"><script>alert(1)</script>' not in html
    assert '" onfocus="alert(1)' not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html and "&lt;dex&gt;" in html
    assert "&lt;测试成功&gt;" in html and "2026-01-01" in html
    assert "never-render" not in html and html.count('type="password"') == 3
    assert 'name="adminapi_username" value="&lt;api-admin&gt;"' in html
    assert 'name="adminapi_password"' in html and "&lt;api-admin&gt;" not in page_setup(data, new=True)


def test_new_environment_is_blank_and_carries_context():
    data = sample()
    html = page_setup(data, new=True)
    assert 'name="active_id" value="4"' in html and 'name="active_version" value="8"' in html
    assert 'name="environment_id" value="0"' in html and 'name="version" value="0"' in html
    assert "a.invalid" not in html and "demo-editor" not in html
    assert 'data-action="/setup/delete"' in html and 'data-confirm="确定删除' in html


def test_connection_tests_only_show_live_controls():
    data = sample()
    data["save_details"] = True
    for new in (True, False):
        html = page_setup(data, new=new)
        assert html.count('data-action="/api/setup/test-webapi"') == 1
        assert html.count('data-action="/api/setup/test-dexfsapi"') == 1
        assert html.count('data-action="/api/setup/test-adminapi"') == 1
        assert 'disabled>测试' not in html
        assert "自动检查四个演示列表" in html and "测试 MAC" in html and "触发策略" in html
        for removed in ('name="description"', 'type="checkbox"', "save_details", "check_lists", "测试历史", "7 天", "list-checks"):
            assert removed not in html


def test_old_list_results_do_not_disable_requests():
    data = sample()
    data["list_checks"] = {"Demo-Supplier": "missing", "Demo-IoT": "denied"}
    request = page_scenario1_request(data)
    assert "未检查" not in request and "缺失" not in request
    for name in ("Demo-Employee", "Demo-Supplier", "Demo-IoT", "Demo-Exception"):
        assert f'<option value="{name}">{name}</option>' in request


def test_cleanup_keeps_original_target_and_escapes_values():
    data = sample(name="测试 <甲>", has_cleanup=True)
    data["pending_cleanups"] = [dict(id=51, list_name="Demo-IoT", mac="020000000001")]
    html = page_setup(data)
    assert 'data-action="/api/setup/confirm-cleanup"' in html and 'data-log-id="51"' in html
    assert "测试 &lt;甲&gt; · Demo-IoT · 020000000001" in html
    assert "仅更新本地" in html and "/setup/delete" not in html
    assert "020000000001" not in page_setup(data, new=True)


def test_setup_never_exposes_certificate_controls():
    pin = "ab" * 32
    data = sample(cert_fingerprint=pin)
    for new in (True, False):
        html = page_setup(data, new=new)
        assert all(token not in html for token in (pin, "/certificate/", "SHA-256", "指纹"))


def test_protected_environments():
    for flags in (dict(has_records=True, has_open=True), dict(has_cleanup=True)):
        html = page_setup(sample(**flags))
        assert 'readonly' in html and '/setup/delete' not in html
        assert 'data-confirm="仍有待' in html
    data = sample()
    data["environments"].append(dict(id=5, name="测试 B", version=3, enabled=False,
                                     has_records=True, has_open=False, has_cleanup=False))
    html = page_setup(data)
    assert 'data-action="/setup/enable"' in html and '/setup/switch' not in html
    data["environments"][-1]["enabled"] = True
    assert 'data-action="/setup/switch"' in page_setup(data)


def test_setup_redirect_is_fragment_not_full_document():
    fragment = render_setup_redirect()
    assert "<!DOCTYPE html>" not in fragment
    assert "未完成初始化配置" in fragment
    data = dict(active=None, environments=[], requests=[])
    for render in (page_scenario1_request, page_scenario1_admin):
        assert fragment in render(data)
    assert 'name="active_id" value="0"' in page_setup(data)
    web = sample(dexapi_password_set=False, webapi_password_set=True)
    assert "未配置 DEX" in page_scenario1_request(web)


def test_registration_management_only_shows_live_rows():
    data = sample()
    assert '<p class="empty-requests">暂无登记记录' in page_scenario1_admin(data)
    for rid, status in enumerate(("unknown", "pending", "approved", "processing", "rejected", "revoked", "api_failed"), 1):
        data["requests"].insert(0, dict(id=rid, environment_id=4, applicant=f"用户{rid}",
            department="研发", mac_normalized="020000000001", list_name="Demo-IoT",
            status=status, current_action="approve" if status in ("processing", "unknown") else None,
            confirmation_id=9, purpose="<展示>", created_at="2026-01-01"))
    html = page_scenario1_admin(data)
    assert html.count('data-rid=') == 3 and html.index("用户4") < html.index("用户3") < html.index("用户1")
    assert '<p class="empty-requests" hidden>' in html and "&lt;展示&gt;" in html
    for action in ("3/revoke", "4/status", "1/confirm"):
        assert f'data-action="/api/scenario/mac-list/{action}"' in html
    assert "已登记" in html and html.count(">删除</button>") == 1
    assert 'data-decision="present"' in html and 'data-decision="absent"' in html
    assert "4/confirm" not in html and "1/revoke" not in html
    for removed in ("审批", "批准", "历史记录", "data-history", "data-preview", "/approve", "/reject"):
        assert removed not in html
    assert "已放行" not in html and "已隔离" not in html


def test_example_addresses_in_setup_and_event():
    data = sample()
    assert 'placeholder="192.168.1.10 或域名"' in page_setup(data, new=True)
    assert 'placeholder="IPv4 地址，例如 192.168.1.100"' in page_security_event(data)
    assert 'value="a.invalid"' in page_setup(data)


def test_walkthrough_and_preview_controls():
    data = sample()
    for render in (page_setup, page_scenario1_request, page_scenario1_admin):
        html = render(data)
        assert "Forescout Web API Demo" in html and f"v{__version__}" in html
        assert '<body data-environment-id="4" data-environment-version="8">' in html
        assert 'id="inspector"' in html and 'id="expand-panel"' in html
        assert 'id="log-panel"' in html and "API 调用过程" in html
        if render != page_setup:
            assert "MAB" in html and "策略" in html and "预登记" in html
    setup = page_setup(data)
    assert "data-history" not in setup
    no_env = page_setup(dict(active=None, environments=[], requests=[]))
    assert '<body data-environment-id="0" data-environment-version="0">' in no_env
    assert "data-history" not in no_env
    for page in (setup, no_env):
        for service in ("webapi", "dexapi", "adminapi"):
            assert page.count(f'data-preview="{service}"') == 1
        assert "未发送" in page


def test_manual_confirmation_keeps_original_action_and_escapes_target():
    data = sample(name='A"><script>alert(1)</script>')
    data["requests"] = [dict(id=12, environment_id=4, applicant="张三", department="研发",
        mac_normalized="020000000001", list_name="Demo-IoT", status="unknown",
        current_action="revoke", confirmation_id=15, purpose="<展示>", created_at="2026-01-01")]
    html = page_scenario1_admin(data)
    assert 'data-current-action="revoke"' in html
    assert 'data-confirmation-id="15"' in html
    assert "12/confirm" in html and "12/revoke" not in html
    assert "<script>alert(1)" not in html and "&lt;展示&gt;" in html
    assert "无法确认" in html and "仅更新本地" in html


def test_pages_use_local_assets():
    for render in (page_setup, page_scenario1_request, page_scenario1_admin):
        html = render(sample())
        assert 'href="/static/app.css"' in html
        assert 'src="/static/app.js"' in html
        assert "<style>" not in html and "<script>" not in html
        assert "onclick=" not in html and "onsubmit=" not in html


if __name__ == "__main__":
    with use_language("zh-CN"):
        for name, fn in list(globals().items()):
            if name.startswith("test_"):
                fn()
                print(name, "PASSED")
