# fsc_web_demo/template.py
"""HTML 模板辅助函数 — 导航栏、脱敏日志、表单、JS 交互"""

import html

from .storage import get_all_settings, is_configured


def h(value) -> str:
    """Escape text for safe HTML output."""
    return html.escape("" if value is None else str(value), quote=True)


# ─── CSS ──────────────────────────────────────────────────────────────────────

CSS = """
<style>
  *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
         background: #f5f5f5; color: #333; padding: 0; }

  /* ===== Navbar ===== */
  .navbar { background: #1a237e; color: #fff; padding: 0 20px; height: 48px;
            display: flex; align-items: center; gap: 20px; }
  .navbar-title { font-weight: 700; font-size: 14px; color: #fff; text-decoration: none;
                  white-space: nowrap; }
  .navbar-links { display: flex; gap: 4px; flex: 1; }
  .navbar a { color: #fff; text-decoration: none; font-size: 13px; padding: 6px 12px;
              border-radius: 6px; white-space: nowrap; }
  .navbar a.active { background: rgba(255,255,255,0.15); }
  .navbar a.disabled { color: #90a4ae; cursor: default; text-decoration: none; }
  .navbar .badge { padding: 4px 10px; border-radius: 999px; font-size: 11px;
                   white-space: nowrap; }
  .badge-ok { background: #c8e6c9; color: #1b5e20; }
  .badge-warn { background: #fff3e0; color: #e65100; }
  .badge-info { background: #e3f2fd; color: #0d47a1; }

  /* ===== Scenario Description ===== */
  .scenario-desc { background: #e8eaf6; color: #283593; padding: 10px 20px;
                   border-bottom: 1px solid #c5cae9; font-size: 13px; }

  /* ===== Sub-tabs ===== */
  .sub-tabs { display: flex; gap: 0; background: #fff; border-bottom: 1px solid #d0d7de;
              padding: 0 20px; }
  .sub-tab { display: inline-block; padding: 10px 18px; text-decoration: none; font-size: 13px;
             color: #757575; border-bottom: 3px solid transparent; cursor: pointer; }
  .sub-tab:hover { color: #333; }
  .sub-tab.active { color: #1a237e; border-bottom-color: #1a237e; font-weight: 600; }

  /* ===== Split Layout ===== */
  .split-main { display: flex; min-height: calc(100vh - 130px); }
  .split-left { flex: 1; padding: 20px; }
  .split-right { flex: 1; background: #fafbfc; border-left: 1px solid #d0d7de;
                 padding: 20px; max-height: calc(100vh - 200px); overflow-y: auto; }

  /* ===== Form Components ===== */
  .card { background: #fff; border-radius: 10px; padding: 20px; margin-bottom: 16px;
          box-shadow: 0 1px 3px rgba(0,0,0,.1); }
  .card h2 { margin-bottom: 14px; color: #1a237e; font-size: 18px; }
  .card h3 { margin-bottom: 10px; color: #333; font-size: 15px; }
  .form-group { margin-bottom: 12px; }
  .form-group label { display: block; font-weight: 600; margin-bottom: 4px; font-size: 13px; }
  .form-group input, .form-group select
    { width: 100%; padding: 8px 12px; border: 1px solid #ccc; border-radius: 6px; font-size: 14px; }
  .btn { padding: 8px 18px; border: none; border-radius: 6px; cursor: pointer;
         font-size: 14px; font-weight: 600; text-decoration: none; display: inline-block; }
  .btn:disabled { opacity: 0.6; cursor: not-allowed; }
  .btn-primary { background: #1a237e; color: #fff; }
  .btn-success { background: #2e7d32; color: #fff; }
  .btn-danger { background: #b71c1c; color: #fff; }
  .btn-gray { background: #757575; color: #fff; }
  .btn:hover:not(:disabled) { opacity: .85; }
  .warning-box { padding: 12px; border: 1px solid #f0ad4e; background: #fff8e1;
                 border-radius: 8px; margin-bottom: 16px; font-size: 14px; }
  .field-hint { font-size: 11px; color: #999; margin-top: 2px; }
  table { width: 100%; border-collapse: collapse; }
  th, td { padding: 10px 8px; text-align: left; border-bottom: 1px solid #ddd; font-size: 13px; }
  th { background: #f5f5f5; font-weight: 600; }

  /* ===== Status Labels ===== */
  .status-pending { color: #e65100; font-weight: 600; }
  .status-approved { color: #2e7d32; font-weight: 600; }
  .status-rejected { color: #b71c1c; font-weight: 600; }
  .status-revoked { color: #6a1b9a; font-weight: 600; }
  .status-api_failed { color: #b71c1c; font-weight: 600; }

  /* ===== Log Panel (GitHub light theme) ===== */
  .log-panel { background: #fafbfc; border: 1px solid #d0d7de; border-radius: 8px;
               padding: 16px; font-family: 'SF Mono', Menlo, Consolas, monospace;
               font-size: 12px; line-height: 1.55; min-height: 120px; }

  .log-entry { margin-bottom: 4px; word-break: break-all; }
  .log-time { color: #0550ae; }

  .log-method-post { color: #cf222e; font-weight: 600; }
  .log-method-get { color: #8250df; font-weight: 600; }
  .log-url { color: #8250df; }

  .log-status-ok { color: #1a7f37; font-weight: 600; }
  .log-status-err { color: #cf222e; font-weight: 600; }

  .log-detail { color: #57606a; border-left: 3px solid #d0d7de; padding-left: 12px;
                margin: 4px 0; white-space: pre-wrap; font-family: inherit; }

  .log-tag-info { background: #ddf4ff; color: #0969da; font-weight: 600; padding: 1px 6px;
                  border-radius: 4px; font-size: 10px; }
  .log-tag-ok { background: #dafbe1; color: #1a7f37; font-weight: 600; padding: 1px 6px;
                border-radius: 4px; font-size: 10px; }
  .log-tag-err { background: #ffebe9; color: #cf222e; font-weight: 600; padding: 1px 6px;
                 border-radius: 4px; font-size: 10px; }

  .log-success { color: #1a7f37; font-weight: 600; }
  .log-error { color: #cf222e; font-weight: 600; }

  .log-separator { border-top: 1px dashed #d0d7de; margin: 8px 0; }

  .log-placeholder { text-align: center; color: #8b949e; padding: 40px 20px; font-size: 13px;
                     font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }

  /* ===== Placeholder Page ===== */
  .placeholder-page { display: flex; align-items: center; justify-content: center;
                      min-height: 400px; color: #8b949e; font-size: 16px; }
</style>
"""


# ─── JS_COMMON ─────────────────────────────────────────────────────────────────

JS_COMMON = """<script>
function renderLogEntry(entry) {
    var div = document.createElement('div');
    div.className = 'log-entry';
    var html = '';
    var timeHtml = '<span class="log-time">' + (entry.time || '') + '</span> ';

    if (entry.type === 'request') {
        var methodClass = (entry.method === 'POST' || entry.method === 'DELETE')
            ? 'log-method-post' : 'log-method-get';
        html = timeHtml +
            '<span class="' + methodClass + '">' + (entry.method || '') + '</span> ' +
            '<span class="log-url">' + (entry.url || '') + '</span>';
        div.innerHTML = html;
        if (entry.header || entry.body) {
            var detail = document.createElement('div');
            detail.className = 'log-detail';
            detail.textContent = (entry.header || '') +
                (entry.header && entry.body ? '\\n' : '') + (entry.body || '');
            div.appendChild(detail);
        }
    } else if (entry.type === 'response') {
        var statusClass = (entry.status_code >= 200 && entry.status_code < 300)
            ? 'log-status-ok' : 'log-status-err';
        html = timeHtml +
            '<span class="' + statusClass + '">HTTP ' + (entry.status_code || '') + '</span> ' +
            (entry.body || '');
        div.innerHTML = html;
    } else if (entry.type === 'info') {
        html = timeHtml +
            '<span class="log-tag-info">INFO</span> ' + (entry.message || '');
        div.innerHTML = html;
    } else if (entry.type === 'success') {
        html = timeHtml +
            '<span class="log-tag-ok">OK</span> ' + (entry.message || '');
        div.innerHTML = html;
    } else if (entry.type === 'error') {
        html = timeHtml +
            '<span class="log-tag-err">ERR</span> ' + (entry.message || '');
        div.innerHTML = html;
    }
    return div;
}

function renderLogs(logs, panelId) {
    var panel = document.getElementById(panelId);
    if (!panel) return;
    panel.innerHTML = '';
    var i = 0;
    function next() {
        if (i < logs.length) {
            panel.appendChild(renderLogEntry(logs[i]));
            i++;
            panel.scrollTop = panel.scrollHeight;
            setTimeout(next, 200);
        }
    }
    next();
}

function submitForm(form, action, logPanelId, resultAreaId) {
    var btns = form.querySelectorAll('button');
    btns.forEach(function(b) { b.disabled = true; });

    var resultArea = resultAreaId ? document.getElementById(resultAreaId) : null;
    if (resultArea) resultArea.innerHTML =
        '<div class="log-placeholder">正在处理...</div>';

    var panel = document.getElementById(logPanelId);
    if (panel) panel.innerHTML =
        '<div class="log-placeholder">正在处理...</div>';

    var controller = new AbortController();
    var timeout = setTimeout(function() { controller.abort(); }, 12000);

    return fetch(action, {
        method: 'POST',
        body: new FormData(form),
        signal: controller.signal
    })
    .then(function(resp) {
        clearTimeout(timeout);
        if (!resp.ok) {
            return resp.json().then(function(data) {
                if (panel) {
                    panel.innerHTML = '<div class="log-entry"><span class="log-error">' +
                        'HTTP ' + resp.status + ': ' + (data.error || '请求失败') +
                        '</span></div>';
                }
                if (resultArea) resultArea.innerHTML = '';
                btns.forEach(function(b) { b.disabled = false; });
                return data;
            }).catch(function() {
                throw new Error('HTTP ' + resp.status + ' 请求失败');
            });
        }
        return resp.json();
    })
    .then(function(data) {
        if (data.logs) {
            renderLogs(data.logs, logPanelId);
        }
        if (resultArea && data.result_html) {
            resultArea.innerHTML = data.result_html;
        }
        btns.forEach(function(b) { b.disabled = false; });
        return data;
    })
    .catch(function(e) {
        clearTimeout(timeout);
        var msg = e.name === 'AbortError'
            ? '请求超时（12 秒），请检查服务器连接。'
            : '请求失败: ' + e.message;
        if (panel) {
            panel.innerHTML = '<div class="log-entry"><span class="log-error">' +
                msg + '</span></div>';
        }
        if (resultArea) resultArea.innerHTML = '';
        btns.forEach(function(b) { b.disabled = false; });
        throw e;
    });
}

function submitAction(url, logPanelId) {
    var panel = document.getElementById(logPanelId);
    if (panel) panel.innerHTML =
        '<div class="log-placeholder">正在处理...</div>';

    var controller = new AbortController();
    var timeout = setTimeout(function() { controller.abort(); }, 12000);

    return fetch(url, {
        method: 'POST',
        signal: controller.signal
    })
    .then(function(resp) {
        clearTimeout(timeout);
        if (!resp.ok) {
            return resp.json().then(function(data) {
                if (panel) {
                    panel.innerHTML = '<div class="log-entry"><span class="log-error">' +
                        'HTTP ' + resp.status + ': ' + (data.error || '操作失败') +
                        '</span></div>';
                }
                return data;
            }).catch(function() {
                throw new Error('HTTP ' + resp.status + ' 操作失败');
            });
        }
        return resp.json();
    })
    .then(function(data) {
        if (data.logs) {
            renderLogs(data.logs, logPanelId);
        }
        if (data.success) {
            setTimeout(function() { location.reload(); }, 1000);
        }
        return data;
    })
    .catch(function(e) {
        clearTimeout(timeout);
        var msg = e.name === 'AbortError'
            ? '请求超时（12 秒），请重新操作。'
            : '请求失败: ' + e.message;
        if (panel) {
            panel.innerHTML = '<div class="log-entry"><span class="log-error">' +
                msg + '</span></div>';
        }
        throw e;
    });
}
</script>
"""


# ─── Navbar ────────────────────────────────────────────────────────────────────

def _navbar(active: str = "") -> str:
    """Render navigation bar. active highlights the current page key."""
    configured = is_configured()

    nav_items = [
        ("系统初始化", "/setup", "setup"),
        ("场景一：MAC List", "/demo/mac-list/request", "mac-list"),
        ("场景二：Host Query", "", "host-query"),
        ("场景三：Policy Recheck", "", "policy-recheck"),
    ]

    # Scenario 2 & 3 are disabled (no backend yet)
    disabled_keys = {"host-query", "policy-recheck"}

    links_parts = []
    for label, url, key in nav_items:
        if key in disabled_keys:
            links_parts.append(f'<a class="disabled">{h(label)}</a>')
        elif key == active:
            links_parts.append(f'<a class="active">{h(label)}</a>')
        else:
            links_parts.append(f'<a href="{h(url)}">{h(label)}</a>')

    if configured:
        settings = get_all_settings()
        server = settings.get("forescout_server", "")
        badge = f'<span class="badge badge-ok">{h(server)}</span>'
    else:
        badge = '<span class="badge badge-warn">未配置</span>'

    return f"""<div class="navbar">
  <a href="/demos" class="navbar-title">FSC Demo</a>
  <div class="navbar-links">{"".join(links_parts)}</div>
  {badge}
</div>"""


def render_split_page(title: str, left_body: str, right_body: str = "",
                      scenario_desc: str = "", sub_tabs: str = "",
                      active_nav: str = "", with_js: bool = True) -> str:
    """Render split-layout page: navbar + scenario_desc + sub_tabs + left/right columns.

    right_body goes inside the log-panel on the right side.
    When with_js=True (default), includes JS_COMMON for interactive features.
    """
    js_block = JS_COMMON if with_js else ""
    return f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>{h(title)} — FSC Web Demo</title>
  {CSS}
</head>
<body>
  {_navbar(active_nav)}
  {scenario_desc}
  {sub_tabs}
  <div class="split-main">
    <div class="split-left">{left_body}</div>
    <div class="split-right">
      <div id="log-panel" class="log-panel">{right_body}</div>
    </div>
  </div>
  {js_block}
</body>
</html>"""


# ─── New Helper Functions ──────────────────────────────────────────────────────

def render_scenario_desc(text: str) -> str:
    """Render scenario description bar below the navbar."""
    return f'<div class="scenario-desc">{h(text)}</div>'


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


def render_log_placeholder() -> str:
    """Render a placeholder message shown before any API log is generated."""
    return '<div class="log-placeholder">点击操作按钮后，API 调用日志将在此显示</div>'


# ─── Compatibility Functions (unchanged from Phase 1) ──────────────────────────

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
        当前 Demo 需要先配置 Forescout 连接信息和可用 List 名称。
      </div>
      <a href="/setup" class="btn btn-primary">前往初始化配置</a>
    </div>
    """


def status_label(status: str) -> str:
    cls = f"status-{status}" if status in ("pending", "approved", "rejected", "revoked", "api_failed") else ""
    return f'<span class="{h(cls)}">{h(status)}</span>'


def list_options(selected: str = "") -> str:
    """从配置中读取 demo_list_names 并生成 <option> 列表。"""
    raw = get_all_settings().get("demo_list_names") or ""
    names = [n.strip() for n in raw.split(",") if n.strip()]
    opts = []
    for n in names:
        sel = ' selected' if n == selected else ''
        opts.append(f'<option value="{h(n)}"{sel}>{h(n)}</option>')
    return "\n".join(opts)
