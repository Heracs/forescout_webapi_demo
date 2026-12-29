# fsc_web_demo/views.py
"""HTML 页面渲染 — 左右分栏布局"""
from __future__ import annotations

from .template import (
    render_split_page, render_scenario_desc,
    render_sub_tabs, status_label, list_options,
    render_log_placeholder, render_setup_redirect, h
)
from .storage import (
    get_all_settings, is_configured, get_all_requests
)


# ─── 系统初始化 ──────────────────────────────────────

def page_setup(msg: str = "") -> str:
    settings = get_all_settings()
    server = settings.get("forescout_server", "")
    wu = settings.get("webapi_username", "")
    du = settings.get("dexapi_username", "")
    lst = settings.get("demo_list_names", "Employee,Supplier")
    msg_html = f'<div class="warning-box">{h(msg)}</div>' if msg else ""

    left = f"""{msg_html}
    <div class="card">
      <h2>Forescout 连接配置</h2>
      <form id="setup-form">
        <div class="form-group">
          <label>Forescout 服务器地址</label>
          <input name="server" value="{h(server)}" placeholder="192.0.2.10" required>
        </div>
        <div class="form-group">
          <label>Web API 用户名</label>
          <input name="webapi_username" value="{h(wu)}" required>
        </div>
        <div class="form-group">
          <label>Web API 密码</label>
          <input name="webapi_password" type="password" placeholder="已配置则无需重复输入">
        </div>
        <div class="form-group">
          <label>DEX FSAPI 用户名</label>
          <input name="dexapi_username" value="{h(du)}" required>
        </div>
        <div class="form-group">
          <label>DEX FSAPI 密码</label>
          <input name="dexapi_password" type="password" placeholder="已配置则无需重复输入">
        </div>
        <div class="form-group">
          <label>Demo 可用 List（逗号分隔）</label>
          <input name="demo_list_names" value="{h(lst)}" required>
        </div>
        <div style="display:flex;gap:8px;margin-top:14px;">
          <button type="button" class="btn btn-primary" onclick="saveSetup()">保存配置</button>
          <button type="button" class="btn btn-success" onclick="testSetup('test-webapi')">测试 Web API</button>
          <button type="button" class="btn btn-success" onclick="testSetup('test-dexfsapi')">测试 DEX</button>
        </div>
      </form>
      <div id="save-result" style="margin-top:10px;"></div>
    </div>
    <script>
    async function testSetup(action) {{
      const form = document.getElementById('setup-form');
      await submitForm(form, '/api/setup/' + action, 'log-panel');
    }}
    async function saveSetup() {{
      const form = document.getElementById('setup-form');
      const resultDiv = document.getElementById('save-result');
      const fd = new FormData(form);
      try {{
        const resp = await fetch('/setup/save', {{ method: 'POST', body: fd }});
        resultDiv.innerHTML = '<div style="color:#2e7d32;margin-top:8px;">配置已保存。</div>';
      }} catch(e) {{
        resultDiv.innerHTML = '<div style="color:#b71c1c;margin-top:8px;">保存失败: ' + e.message + '</div>';
      }}
    }}
    </script>"""

    return render_split_page(
        "系统初始化", left, render_log_placeholder(),
        active_nav="setup"
    )


# ─── 场景一：MAC List — 用户申请 ─────────────────────

_SCENARIO1_DESC = render_scenario_desc(
    "场景一：终端 MAC 加入 Forescout Property List — 用户提交 MAC 地址，MAC 自动规范化，"
    "管理员审批后通过 FSAPI 将 MAC 写入目标列表。展现 Web API（JWT + REST）与 DEX FSAPI"
    "（Basic Auth + XML）双通道协同。"
)


def page_scenario1_request() -> str:
    if not is_configured():
        return render_split_page("MAC List 申请 — 未配置",
            render_setup_redirect(), "", active_nav="mac-list")

    left = f"""<div class="card">
      <h2>终端 MAC 加入 Forescout List — 申请</h2>
      <form id="request-form">
        <div class="form-group">
          <label>申请人姓名</label>
          <input name="applicant" required placeholder="张三">
        </div>
        <div class="form-group">
          <label>申请人部门</label>
          <input name="department" required placeholder="IT">
        </div>
        <div class="form-group">
          <label>终端 MAC 地址</label>
          <input name="mac" required placeholder="020000abcdef 或 02:00:00:ab:cd:ef">
          <div class="field-hint">支持格式：无分隔符、冒号、短横线、点号。自动转为小写无分隔符。</div>
        </div>
        <div class="form-group">
          <label>目标 List</label>
          <select name="list_name" required>
            <option value="">— 请选择 —</option>
            {list_options()}
          </select>
        </div>
        <div class="form-group">
          <label>用途（可不填）</label>
          <input name="purpose" placeholder="Demo测试">
        </div>
        <div style="display:flex;gap:8px;margin-top:14px;">
          <button type="button" class="btn btn-primary" onclick="doSubmit()">提交申请</button>
          <button type="button" class="btn btn-gray" onclick="document.getElementById('request-form').reset()">清空</button>
        </div>
      </form>
      <div id="result-area" style="display:none;margin-top:14px;"></div>
    </div>
    <script>
    async function doSubmit() {{
      const form = document.getElementById('request-form');
      const data = await submitForm(form, '/api/scenario/mac-list/submit', 'log-panel');
      if (data && data.success && data.data) {{
        const div = document.getElementById('result-area');
        div.style.display = 'block';
        div.innerHTML = '<div style="padding:12px;border:1px solid #a5d6a7;background:#e8f5e9;border-radius:8px;">'
          + '申请已提交。编号：<strong>' + data.data.rid + '</strong>，状态：' + '{status_label("pending")}'
          + '<br><small style="color:#666;">请切换到 <a href="/admin/mac-list/requests">管理审批</a> 查看。</small></div>';
      }}
    }}
    </script>"""

    sub_tabs = render_sub_tabs([
        ("用户申请", "", True),
        ("管理审批", "/admin/mac-list/requests", False),
    ])
    return render_split_page(
        "MAC List 申请", left, render_log_placeholder(),
        scenario_desc=_SCENARIO1_DESC, sub_tabs=sub_tabs,
        active_nav="mac-list"
    )


# ─── 场景一：MAC List — 管理审批 ─────────────────────

def page_scenario1_admin() -> str:
    if not is_configured():
        return render_split_page("管理审批 — 未配置",
            render_setup_redirect(), "", active_nav="mac-list")

    all_reqs = get_all_requests()
    pending = [r for r in all_reqs if r["status"] == "pending"]
    history = [r for r in all_reqs if r["status"] != "pending"]

    left = '<div class="card"><h2>管理审批 — MAC List</h2>'

    if not pending and not history:
        left += "<p>暂无申请记录。</p>"
    else:
        if pending:
            left += "<h3>待审批</h3><table><tr><th>ID</th><th>申请人</th><th>部门</th><th>MAC</th><th>List</th><th>用途</th><th>操作</th></tr>"
            for r in pending:
                left += (
                    f'<tr><td>{h(r["id"])}</td><td>{h(r["applicant"])}</td><td>{h(r["department"])}</td>'
                    f'<td style="font-family:monospace;">{h(r["mac_normalized"])}</td><td>{h(r["list_name"])}</td>'
                    f'<td>{h(r["purpose"] or "—")}</td>'
                    f'<td style="white-space:nowrap;">'
                    f'<button class="btn btn-success" style="padding:4px 10px;font-size:12px;" '
                    f'onclick="doAction(\'/api/scenario/mac-list/{r["id"]}/approve\')">批准</button> '
                    f'<button class="btn btn-danger" style="padding:4px 10px;font-size:12px;" '
                    f'onclick="doAction(\'/api/scenario/mac-list/{r["id"]}/reject\')">拒绝</button>'
                    f'</td></tr>'
                )
            left += "</table>"

        if history:
            left += "<h3 style='margin-top:20px;'>历史</h3><table><tr><th>ID</th><th>申请人</th><th>MAC</th><th>List</th><th>状态</th><th>时间</th><th>操作</th></tr>"
            for r in history:
                action = ""
                if r["status"] == "approved":
                    action = (
                        f'<button class="btn btn-danger" style="padding:4px 10px;font-size:12px;" '
                        f'onclick="doAction(\'/api/scenario/mac-list/{r["id"]}/revoke\')">撤销</button>'
                    )
                left += (
                    f'<tr><td>{h(r["id"])}</td><td>{h(r["applicant"])}</td>'
                    f'<td style="font-family:monospace;">{h(r["mac_normalized"])}</td><td>{h(r["list_name"])}</td>'
                    f'<td>{status_label(r["status"])}</td><td>{h(r["updated_at"])}</td>'
                    f'<td>{action}</td></tr>'
                )
            left += "</table>"

    left += '</div>'
    left += '''
    <script>
    async function doAction(url) {
      await submitAction(url, 'log-panel');
    }
    </script>'''

    sub_tabs = render_sub_tabs([
        ("用户申请", "/demo/mac-list/request", False),
        ("管理审批", "", True),
    ])
    return render_split_page(
        "管理审批", left, render_log_placeholder(),
        scenario_desc=_SCENARIO1_DESC, sub_tabs=sub_tabs,
        active_nav="mac-list"
    )


# ─── 占位场景页 ──────────────────────────────────────

def page_placeholder(title: str, description: str, active_nav: str) -> str:
    left = f"""<div class="card placeholder-page" style="align-items:flex-start;min-height:300px;">
      <h3>{h(title)}</h3>
      <p>{h(description)}</p>
      <p style="margin-top:12px;color:#999;">即将推出...</p>
    </div>"""
    return render_split_page(title, left, render_log_placeholder(), active_nav=active_nav)
