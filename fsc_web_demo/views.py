"""从当前页面的环境快照生成 HTML，不读取数据库或凭据。"""
from .config import DEMO_TAGS
from .template import (
    h, list_options, render_log_placeholder, render_setup_redirect,
    render_split_page, render_sub_tabs, status_label,
)


def _context(active, target):
    active, target = active or {}, target or {}
    return f"""
      <input type="hidden" name="active_id" value="{h(active.get('id', 0))}">
      <input type="hidden" name="active_version" value="{h(active.get('version', 0))}">
      <input type="hidden" name="environment_id" value="{h(target.get('id', 0))}">
      <input type="hidden" name="version" value="{h(target.get('version', 0))}">"""


def _environment_row(active, env):
    current = active and active["id"] == env["id"]
    state = "当前" if current else ("可用" if env["enabled"] else "已停用")
    if env["has_cleanup"]:
        state += " · 待清理"
    name = h(env["name"])
    buttons = []
    if env["enabled"]:
        if not current:
            buttons.append('<button type="button" class="btn btn-primary" data-action="/setup/switch">切换</button>')
        warn = "仍有待处理或未删除的登记。" if env["has_open"] else ""
        if env["has_cleanup"]:
            warn += "仍有待核对的清理记录。"
        buttons.append(f'<button type="button" class="btn btn-gray" data-action="/setup/disable" '
                       f'data-confirm="{warn}确定停用「{name}」吗？">停用</button>')
    else:
        buttons.append('<button type="button" class="btn btn-primary" data-action="/setup/enable">启用</button>')
    if not env["has_records"] and not env["has_cleanup"]:
        buttons.append(f'<button type="button" class="btn btn-danger" data-action="/setup/delete" '
                       f'data-confirm="确定删除环境「{name}」及其本地配置吗？此操作无法撤销。">删除</button>')
    return f"""<tr{" id='active-environment'" if current else ""}><td>{name}</td><td>{state}</td><td class="row-actions">
        <form method="post">{_context(active, env)}{" ".join(buttons)}</form>
      </td></tr>"""


def _environments(data):
    rows = "".join(_environment_row(data["active"], env) for env in data["environments"])
    if not rows:
        return ""
    return f"""<details class="card environments"{'' if data['active'] else ' open'}>
      <summary>环境管理 · {len(data['environments'])} 个环境</summary>
      <table><tr><th>环境</th><th>状态</th><th>操作</th></tr>{rows}</table>
      <p class="field-hint">切换后可编辑该环境。有业务或待清理记录时，只能停用，不能删除。</p>
    </details>"""


def _accounts(env):
    fields = []
    for key, label in (("webapi", "Web API"), ("dexapi", "DEX")):
        configured = env.get(key + "_password_set")
        summary = env.get(key + "_summary") or "未测试"
        tested = env.get(key + "_tested_at", "")
        status = f"已配置 · {h(summary)} {h(tested)}" if configured else "未配置"
        account = ""
        if key == "dexapi":
            account = f"""<div class="form-group">
              <label for="dexapi_account">DEX Account Name</label>
              <input id="dexapi_account" name="dexapi_account" value="{h(env.get('dexapi_account'))}">
            </div>"""
        role = "查询终端及属性" if key == "webapi" else "管理准入列表和终端属性"
        fields.append(f"""
          <div class="service-title">
            <h3>{label} <span>{role}</span></h3>
            <button type="button" data-preview="{key}">预览 {label} {"请求" if key == "webapi" else "认证请求"}</button>
          </div>
          <small class="service-state" id="{key}-summary">{status}</small>
          <div class="field-grid">
            {account}
            <div class="form-group">
              <label for="{key}_username">{label} 用户名</label>
              <input id="{key}_username" name="{key}_username" value="{h(env.get(key + '_username'))}">
            </div>
            <div class="form-group">
              <label for="{key}_password">{label} 密码</label>
              <input id="{key}_password" name="{key}_password" type="password" autocomplete="new-password"
                     placeholder="{'留空沿用已存密码' if configured else '尚未设置'}">
            </div>
          </div>""")
    return "".join(fields)


def _pending_cleanups(env, data):
    if not env:
        return ""
    pending = []
    for item in data.get("pending_cleanups", []):
        target = f'{h(env["name"])} · {h(item["list_name"])} · {h(item["mac"])}'
        pending.append(f"""<div><code>{target}</code>
            <button type="button" class="btn btn-gray" data-action="/api/setup/confirm-cleanup"
                    data-log-id="{h(item['id'])}">已核对清理</button></div>""")
    return f"""
      <details id="pending-cleanups" data-environment="{h(env["name"])}"{"" if pending else " hidden"}>
        <summary>未确认清理的临时 MAC</summary>
        <p>请在原环境核对以下列表。确认临时值已不存在后再标记，仅更新本地记录。</p>
        {"".join(pending)}
      </details>"""


def page_setup(data, new=False):
    active = data["active"]
    env = {} if new else active or {}
    locked = env.get("has_records") or env.get("has_cleanup")
    lock_hint = '<p class="field-hint">已有业务或待清理记录。更换服务器请新建环境。</p>' if locked else ""
    cancel = '<a class="btn btn-gray" href="/setup">返回当前环境</a>' if new and active else ""
    create = '<a href="/setup?new=1">新建环境</a>' if env else ""
    left = f"""{_environments(data)}<div class="card">
      <div class="setup-title"><h2>{"编辑当前环境" if env else "新建环境"}</h2>{create}</div>
      <div id="save-result" class="form-result" role="status"></div>
      <form id="setup-form" method="post" action="/setup/save" autocomplete="off">
        {_context(active, env)}
        <div class="field-grid">
          <div class="form-group">
            <label for="name">环境名称</label>
            <input id="name" name="name" value="{h(env.get('name'))}" required>
          </div>
          <div class="form-group">
            <label for="server">Forescout 服务器地址</label>
            <input id="server" name="server" value="{h(env.get('server'))}" placeholder="192.168.1.10 或域名"
                   required {"readonly" if locked else ""}>
          </div>
        </div>
        {lock_hint}
        {_accounts(env)}
        <p class="field-hint">DEX 认证通过后自动检查四个演示列表，临时增删测试 MAC，可能触发策略。</p>
        <div class="form-actions">
          <button type="submit" class="btn btn-primary">{"保存配置" if env else "保存并启用"}</button>
          {cancel}
          <button type="button" class="btn btn-success" data-service="webapi" data-action="/api/setup/test-webapi">测试 Web API</button>
          <button type="button" class="btn btn-success" data-service="dexapi" data-action="/api/setup/test-dexfsapi">测试 DEX</button>
        </div>
        <p class="field-hint">可单独配置任一 API。测试不保存表单，密码仅在本机混淆保存。</p>
        {_pending_cleanups(env, data)}
      </form>
    </div>"""
    guide = render_log_placeholder("测试连接，查看调用过程",
        "Web API 可查看终端字段，DEX 可检查演示列表。预览标记为“未发送”。")
    return render_split_page(active, "系统初始化", left, guide, active_nav="setup")


_SCENARIO1_DESC = """<header class="scenario-desc">
    <div><h1>MAB 白名单预登记</h1>
    <p>终端无需提前上线。提交后通过 DEX 直接写入 Forescout 列表，实际准入取决于现场策略。</p></div>
  </header>"""


def _mac_page(active, body, admin=False):
    tabs = render_sub_tabs([
        ("终端登记", "/demo/mac-list/request", not admin),
        ("登记管理", "/admin/mac-list/requests", admin),
    ])
    if not active or not active.get("dexapi_password_set"):
        guide = render_log_placeholder("先配置 DEX", "MAC 准入登记只需 DEX 账号。")
    elif admin:
        guide = render_log_placeholder("从列表删除 MAC",
            "确认删除后，可在这里查看 DEX 删除请求和 Forescout 回执。")
    else:
        guide = render_log_placeholder("将 MAC 加入列表",
            "提交登记后，可在这里查看 DEX 添加请求和 Forescout 回执。")
    return render_split_page(active, "登记管理" if admin else "终端登记", body, guide,
                             scenario_desc=_SCENARIO1_DESC, sub_tabs=tabs, active_nav="mac-list")


def page_scenario1_request(data):
    active = data["active"]
    if not active:
        return _mac_page(None, render_setup_redirect())
    if not active["dexapi_password_set"]:
        return _mac_page(active, '<div class="warning-box">当前环境未配置 DEX，'
                         '<a href="/setup">前往初始化配置</a></div>')
    left = f"""<div class="card">
      <h2>登记终端 MAC</h2>
      <form id="request-form" method="post" action="/api/scenario/mac-list/register">
        {_context(active, active)}
        <div class="form-group">
          <label for="mac">终端 MAC 地址</label>
          <input id="mac" name="mac" required placeholder="020000abcdef 或 02:00:00:ab:cd:ef">
        </div>
        <div class="form-group">
          <label for="list_name">目标列表</label>
          <select id="list_name" name="list_name" required>
            <option value="">— 请选择 —</option>
            {list_options()}
          </select>
          <div class="field-hint">请使用专用演示列表和测试终端。</div>
        </div>
        <div class="field-grid">
          <div class="form-group">
            <label for="applicant">姓名（可选）</label>
            <input id="applicant" name="applicant" placeholder="演示用户">
          </div>
          <div class="form-group">
            <label for="department">部门（可选）</label>
            <input id="department" name="department" placeholder="IT">
          </div>
          <div class="form-group">
            <label for="purpose">用途（可选）</label>
            <input id="purpose" name="purpose" placeholder="Demo测试">
          </div>
        </div>
        <div class="form-actions">
          <button type="submit" class="btn btn-primary">提交登记</button>
          <button type="reset" class="btn btn-gray">清空</button>
        </div>
      </form>
      <div id="result-area" class="form-result" role="status"></div>
    </div>"""
    return _mac_page(active, left)


def _request_row(row):
    status = row["status"]
    if status not in ("approved", "processing", "unknown"):
        return ""
    rid = h(row["id"])
    url = f"/api/scenario/mac-list/{rid}"
    current = row["current_action"] or ""
    operation = {"approve": "登记", "revoke": "删除"}.get(current, "")
    if status == "approved":
        actions = f'<button class="btn btn-danger" data-action="{url}/revoke">删除</button>'
    elif status == "processing":
        actions = f'<button class="btn btn-gray" data-action="{url}/status">查询进度</button>'
    else:
        actions = f"""<details data-confirmation-id="{h(row['confirmation_id'])}"><summary>核对{operation}结果</summary>
          <small>请先在 Forescout 核对。仅更新本地记录，无法确认时请保留未知。</small>
          <button class="btn btn-primary" data-action="{url}/confirm" data-decision="present">列表中存在</button>
          <button class="btn btn-gray" data-action="{url}/confirm" data-decision="absent">列表中不存在</button>
        </details>"""
    return f"""<tr data-rid="{rid}" data-status="{h(status)}"
        data-current-action="{h(current)}" data-list="{h(row['list_name'])}" data-mac="{h(row['mac_normalized'])}">
      <td class="request-title"><span class="mac">{h(row["mac_normalized"])}</span>
          <strong>{h(row["list_name"])}</strong></td>
      <td class="request-detail"><span>{h(row["applicant"])} · {h(row["department"])} · {h(row["purpose"] or "—")}</span>
        <time>{h(row["created_at"])}</time></td>
      <td class="request-status">{status_label(status)}</td>
      <td class="row-actions">{actions}</td></tr>"""


def page_scenario1_admin(data):
    active = data["active"]
    if not active:
        return _mac_page(None, render_setup_redirect(), admin=True)
    rows = "".join(_request_row(row) for row in data["requests"])
    left = f"""<div class="card" id="registrations" data-environment-name="{h(active['name'])}">
        <h2>登记管理</h2>
        <p class="field-hint">仅显示本环境的登记和待核对记录。删除前请确认该 MAC 可由 Demo 从原列表移除。</p>
        <div class="form-result" role="status"></div>
        <table class="requests" aria-label="终端登记记录"><tbody>{rows}</tbody></table>
        <p class="empty-requests"{' hidden' if rows else ''}>暂无登记记录。<a href="/demo/mac-list/request">登记终端</a></p>
      </div>"""
    return _mac_page(active, left, admin=True)


def page_security_event(data):
    active = data["active"]
    title = "安全事件联动"
    guide = render_log_placeholder("先预览，再发送",
        "上报或清除时先查看 DEX 请求 XML。查询终端属性可查看 Web API 返回的 JSON。")
    desc = """<header class="scenario-desc">
      <div><h1>第三方安全事件联动</h1>
        <p>模拟安全系统发现威胁，通过 DEX 更新终端风险属性。请在 Forescout Console 核对策略处置。</p></div>
    </header>"""
    left = _event_card(active, data.get("mapping", {})) if active else render_setup_redirect()
    return render_split_page(active, title, left, guide, scenario_desc=desc, active_nav="security-event")


def _event_card(active, mapping):
    web = active.get("webapi_password_set")
    dex = active.get("dexapi_password_set")
    hint = ""
    if not web or not dex:
        reason = ("未配置 Web API。可手填属性标签，按 IP 上报或清除。" if not web
                  else "未配置 DEX。可以查询终端属性，无法上报或清除。")
        hint = f'<p class="warning-box">{reason} <a href="/setup">前往初始化配置</a></p>'
    tags = []
    for key, label in (("risk", "风险等级"), ("threat", "威胁类型"), ("source", "事件来源")):
        tags.append(f"""<div class="form-group">
          <label for="tag-{key}">{label}{"（必填）" if key == "risk" else "（可选）"}</label>
          <input id="tag-{key}" name="{key}" value="{h(mapping.get(key))}" maxlength="128"
                 placeholder="{DEMO_TAGS[key]}"{" required" if key == "risk" else ""}>
        </div>""")
    return f"""<div class="card" id="security-event" data-environment="{h(active['name'])}"
        data-web="{int(bool(web))}" data-dex="{int(bool(dex))}">
      {hint}
      <form id="event-form" autocomplete="off" method="post">
        <div class="setup-title">
          <h2><label for="event-address">目标终端</label></h2>
          <div class="address-mode" role="radiogroup" aria-label="终端地址类型">
            <label><input type="radio" name="kind" value="ip" checked>IP 地址</label>
            <label><input type="radio" name="kind" value="mac"{"" if web else " disabled"}>MAC 地址</label>
          </div>
        </div>
        <div class="form-group event-address">
          <input id="event-address" name="address" placeholder="IPv4 地址，例如 192.168.1.100" required>
          <button type="button" data-event="locate" hidden>定位终端</button>
        </div>
        <p id="event-location" class="field-hint" role="status"></p>
        <h2>模拟安全事件</h2>
        <div class="field-grid">
          <div class="form-group">
            <label for="event-source">事件来源 <small hidden>未映射</small></label>
            <input id="event-source" name="source" value="NDR" maxlength="128">
          </div>
          <div class="form-group">
            <label for="event-level">风险等级</label>
            <select id="event-level" name="level">
              <option>HIGH</option><option>MEDIUM</option><option>LOW</option>
            </select>
          </div>
        </div>
        <div class="form-group">
          <label for="event-threat">威胁类型 <small hidden>未映射</small></label>
          <input id="event-threat" name="threat" value="C2 Communication" maxlength="128">
        </div>
        <div class="form-actions" id="event-actions">
          <button type="button" class="btn btn-primary" data-event="preview-update" disabled>上报风险</button>
          <button type="button" class="btn btn-danger" data-event="preview-clear" disabled>清除风险</button>
          <button type="button" class="btn" data-event="query" disabled>查询终端属性</button>
        </div>
        <p id="event-hint" class="field-hint"></p>
        <div id="event-confirm" class="warning-box" hidden>
          <strong></strong><p></p>
          <div class="form-actions">
            <button type="button" class="btn btn-primary" data-event="confirm"></button>
            <button type="button" class="btn" data-event="cancel">取消</button>
          </div>
        </div>
      </form>
      <div class="form-result" role="status"></div>
      <details id="event-config"{"" if mapping.get("risk") else " open"}>
        <summary>Forescout 属性配置</summary>
        <p class="field-hint">仅使用演示专用的单值字符串属性。风险等级必填，其他两项可选。</p>
        <form id="event-mapping" method="post" autocomplete="off">
          <button type="button" data-event="fields"{"" if web else " hidden disabled"}>重新读取属性</button>
          {"".join(tags)}
          <button type="submit" class="btn btn-primary">确认映射</button>
        </form>
      </details>
    </div>"""


def page_host_query(data):
    active = data["active"]
    desc = """<header class="scenario-desc">
      <div><h1>终端信息查询</h1>
        <p>通过 Web API 查询告警中的 IP 或 MAC，了解终端身份、接入位置和安全风险。</p></div>
    </header>"""
    if not active:
        left = render_setup_redirect()
    elif not active.get("webapi_password_set"):
        left = """<div class="card">
          <p class="warning-box">请先在系统初始化中配置 Web API 账号。</p>
          <a href="/setup" class="btn btn-primary">前往初始化配置</a></div>"""
    else:
        left = """<div class="card" id="host-query">
          <form id="host-query-form" class="form-group" action="/api/scenario/host-query" method="post" autocomplete="off">
            <input id="host-address" name="address" aria-label="IP 或 MAC 地址"
                   placeholder="请输入 IP 或 MAC 地址，例如 192.168.1.100" maxlength="64" required>
            <button type="submit" class="btn btn-primary">查询</button>
          </form>
          <div class="form-result" role="status"></div>
          <div id="host-result"></div>
        </div>"""
    guide = render_log_placeholder("查询单台终端",
        "查询后可在这里查看 Web API 登录、终端查询请求和返回的 JSON。")
    return render_split_page(active, "终端信息查询", left, guide, scenario_desc=desc, active_nav="host-query")
