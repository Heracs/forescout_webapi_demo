# fsc_web_demo/template.py
"""HTML 模板辅助函数 — 导航栏、布局、表单"""

import html

from . import __version__
from .config import DEMO_LISTS


def h(value) -> str:
    """Escape text for safe HTML output."""
    return html.escape("" if value is None else str(value), quote=True)


# ─── Navbar ────────────────────────────────────────────────────────────────────

def _navbar(environment, active: str = "") -> str:
    """Render navigation bar. active highlights the current page key."""
    nav_items = [
        ("系统初始化", "/setup", "setup"),
        ("MAC 准入登记", "/demo/mac-list/request", "mac-list"),
        ("终端查询", "", "host-query"),
        ("策略重检", "", "policy-recheck"),
    ]

    # Scenario 2 & 3 are disabled (no backend yet)
    disabled_keys = {"host-query", "policy-recheck"}

    links_parts = []
    for label, url, key in nav_items:
        if key in disabled_keys:
            links_parts.append(f'<span class="disabled" aria-disabled="true">{h(label)}</span>')
        elif key == active:
            links_parts.append(f'<span class="active" aria-current="page">{h(label)}</span>')
        else:
            links_parts.append(f'<a href="{h(url)}">{h(label)}</a>')

    if environment:
        badge = f'<span class="badge badge-info">当前环境 · {h(environment["name"])}</span>'
    else:
        badge = '<span class="badge badge-warn">未选择环境</span>'

    return f"""<nav class="navbar" aria-label="演示导航">
  <a href="/demos" class="navbar-title">Forescout Web API Demo <small>v{h(__version__)}</small></a>
  <div class="navbar-links">{"".join(links_parts)}</div>
  {badge}
</nav>"""


def render_split_page(environment, title: str, left_body: str, right_body: str = "",
                      scenario_desc: str = "", sub_tabs: str = "",
                      active_nav: str = "") -> str:
    """业务和接口同屏，显示、预览及历史共用当前环境。"""
    current = environment or {}
    history = ('<button type="button" data-history>测试历史</button>'
               if active_nav == "setup" and environment else "")
    return f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>{h(title)} — Forescout Web API Demo</title>
  <link rel="stylesheet" href="/static/app.css">
  <script src="/static/app.js" defer></script>
</head>
<body data-environment-id="{h(current.get('id', 0))}" data-environment-version="{h(current.get('version', 0))}">
  {_navbar(environment, active_nav)}
  {scenario_desc}
  {sub_tabs}
  <main class="split-main">
    <section class="split-left" aria-label="{h(title)}">{left_body}</section>
    <aside class="split-right" id="inspector" aria-label="API 调用过程">
      <div class="panel-toolbar">
        <h2>API 调用过程</h2>
        {history}
        <button type="button" id="expand-panel" aria-controls="log-panel" aria-expanded="false">放大</button>
      </div>
      <div id="log-panel" class="log-panel" aria-live="polite">{right_body}</div>
    </aside>
  </main>
</body>
</html>"""


def render_sub_tabs(tabs: list) -> str:
    """Render sub-tabs navigation.

    tabs is a list of (label, url, is_active) tuples.
    Active tab is a span (no link), inactive tabs are links.
    """
    items = []
    for label, url, is_active in tabs:
        if is_active:
            items.append(f'<span class="sub-tab active">{h(label)}</span>')
        else:
            items.append(f'<a class="sub-tab" href="{h(url)}">{h(label)}</a>')
    return '<div class="sub-tabs">' + "".join(items) + '</div>'


def render_log_placeholder(title="等待操作", hint=""):
    return f'<div class="log-placeholder"><strong>{h(title)}</strong>{h(hint)}</div>'

def render_redirect(url: str) -> str:
    safe_url = h(url)
    return f"""<!DOCTYPE html>
<html><head><meta http-equiv="refresh" content="0;url={safe_url}"></head>
<body>Redirecting to <a href="{safe_url}">{safe_url}</a></body></html>"""


def render_setup_redirect() -> str:
    return """
    <div class="card">
      <h2>未完成初始化配置</h2>
      <div class="warning-box">
        请先选择一个已启用的环境，或新建环境并保存 Forescout 连接配置。
      </div>
      <a href="/setup" class="btn btn-primary">前往初始化配置</a>
    </div>
    """


def status_label(status: str) -> str:
    labels = {"pending": "待审批", "processing": "处理中", "unknown": "结果未知",
              "approved": "已批准", "rejected": "已拒绝", "revoked": "已撤销", "api_failed": "添加失败"}
    cls = f"status-{status}" if status in labels else ""
    return f'<span class="{h(cls)}">{h(labels.get(status, status))}</span>'


LIST_SCENES = {"Demo-Employee": "员工设备登记", "Demo-Supplier": "供应商设备登记",
               "Demo-IoT": "IoT、打印机等设备登记", "Demo-Exception": "例外准入登记"}
LIST_STATUS = {"available": "可用", "missing": "缺失", "denied": "无权限", "review": "需核对",
               "exists": "成员已存在，未删除", "failed": "检查失败", "unchecked": "未检查"}


def list_options(checks=None) -> str:
    checks = checks or {}
    options = []
    for name in DEMO_LISTS:
        status = checks.get(name, "unchecked")
        disabled = " disabled" if status == "missing" else ""
        label = LIST_STATUS.get(status, "未检查")
        options.append(f'<option value="{h(name)}"{disabled}>{h(name)} · {label}</option>')
    return "\n".join(options)
