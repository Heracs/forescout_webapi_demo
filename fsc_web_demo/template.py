# fsc_web_demo/template.py
"""HTML 模板辅助函数 — 导航栏、布局、表单"""

import html

from . import __version__
from .config import DEMO_LISTS
from .i18n import client_messages, language, t


def h(value) -> str:
    """Escape text for safe HTML output."""
    return html.escape("" if value is None else str(value), quote=True)


# ─── Navbar ────────────────────────────────────────────────────────────────────

def _navbar(environment, active: str = "") -> str:
    """Render navigation bar. active highlights the current page key."""
    nav_items = [
        (t("ui.nav.setup"), "/setup", "setup"),
        (t("ui.nav.mac"), "/demo/mac-list/request", "mac-list"),
        (t("ui.nav.event"), "/demo/security-event", "security-event"),
        (t("ui.nav.query"), "/demo/host-query", "host-query"),
        (t("ui.nav.segments"), "/demo/network-segments", "network-segments"),
    ]

    links_parts = []
    for label, url, key in nav_items:
        if key == active:
            links_parts.append(f'<span class="active" aria-current="page">{h(label)}</span>')
        else:
            links_parts.append(f'<a href="{h(url)}">{h(label)}</a>')

    if environment:
        badge = f'<span class="badge badge-info">{t("ui.nav.current")} · {h(environment["name"])}</span>'
    else:
        badge = f'<span class="badge badge-warn">{t("ui.nav.none")}</span>'

    return f"""<nav class="navbar" aria-label="{t('ui.nav.label')}">
  <a href="/demos" class="navbar-title">Forescout Web API Demo <small>v{h(__version__)}</small></a>
  <div class="navbar-links">{"".join(links_parts)}</div>
  <div class="nav-settings">
    {badge}
    <select id="language-select" aria-label="{t('ui.nav.language')}">
      <option lang="en" value="en"{' selected' if language() == 'en' else ''}>English</option>
      <option lang="zh-CN" value="zh-CN"{' selected' if language() == 'zh-CN' else ''}>简体中文</option>
    </select>
  </div>
</nav>"""


def render_split_page(environment, title: str, left_body: str, right_body: str = "",
                      scenario_desc: str = "", sub_tabs: str = "",
                      active_nav: str = "") -> str:
    """业务和接口同屏，显示和预览共用当前环境。"""
    current = environment or {}
    return f"""<!DOCTYPE html>
<html lang="{language()}">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>{h(title)} — Forescout Web API Demo</title>
  <link rel="stylesheet" href="/static/app.css">
  <script type="application/json" id="i18n">{client_messages()}</script>
  <script src="/static/app.js" defer></script>
</head>
<body data-environment-id="{h(current.get('id', 0))}" data-environment-version="{h(current.get('version', 0))}">
  {_navbar(environment, active_nav)}
  {scenario_desc}
  {sub_tabs}
  <main class="split-main">
    <section class="split-left" aria-label="{h(title)}">{left_body}</section>
    <aside class="split-right" id="inspector" aria-label="{t('ui.panel.title')}">
      <div class="panel-toolbar">
        <h2>{t('ui.panel.title')}</h2>
        <button type="button" id="expand-panel" aria-controls="log-panel" aria-expanded="false">{t('ui.panel.expand')}</button>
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


def render_log_placeholder(title=None, hint=""):
    if title is None:
        title = t("ui.panel.waiting")
    return f'<div class="log-placeholder"><strong>{h(title)}</strong>{h(hint)}</div>'


def render_redirect(url: str) -> str:
    safe_url = h(url)
    return f"""<!DOCTYPE html>
<html lang="{language()}"><head><meta http-equiv="refresh" content="0;url={safe_url}"></head>
<body>{t('ui.redirect')} <a href="{safe_url}">{safe_url}</a></body></html>"""


def render_setup_redirect() -> str:
    return f"""
    <div class="card">
      <h2>{t("ui.setup.required")}</h2>
      <div class="warning-box">
        {t("ui.setup.hint")}
      </div>
      <a href="/setup" class="btn btn-primary">{t("ui.setup.open")}</a>
    </div>
    """


def status_label(status: str) -> str:
    known = status in ("processing", "unknown", "approved")
    cls = f"status-{status}" if known else ""
    label = t(f"ui.status.{status}") if known else status
    return f'<span class="{h(cls)}">{h(label)}</span>'


def list_options() -> str:
    return "\n".join(f'<option value="{h(name)}">{h(name)}</option>' for name in DEMO_LISTS)
