"""从当前页面的环境快照生成 HTML，不读取数据库或凭据。"""
import json

from .config import DEMO_LISTS
from .template import (
    LIST_SCENES, LIST_STATUS, h, list_options, render_log_placeholder, render_setup_redirect,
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
        warn = "仍有待处理或未撤销的申请。" if env["has_open"] else ""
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
            <button type="button" data-preview="{key}">预览 {label} {"请求" if key == "webapi" else "零目标请求"}</button>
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


def _certificate(env):
    pin = env.get("cert_fingerprint")
    current = ""
    trust = ""
    if pin:
        current = f"""<div id="saved-cert">已固定的 SHA-256 指纹<code>{h(pin)}</code>
          <button type="button" class="btn btn-gray" data-action="/api/setup/certificate/clear"
                  data-confirm="恢复系统证书验证并清除两项测试摘要？未保存的修改将丢失。">恢复系统验证</button></div>"""
    if env:
        trust = """<button type="button" id="trust-cert" hidden class="btn btn-primary"
                   data-action="/api/setup/certificate/trust"
                   data-confirm="已通过独立可信渠道核对完整指纹，确认固定该证书？这会清除两项测试摘要，未保存的修改将丢失。">已核对，固定证书</button>"""
    return f"""<details class="certificate" data-server="{h(env.get('server'))}">
      <summary>HTTPS 证书 · {"已固定证书" if pin else "默认系统验证"}</summary>
      <p class="field-hint">默认验证证书链和主机名。使用自签证书时，请先获取 SHA-256 指纹并通过独立可信渠道核对。</p>
      {current}
      <button type="button" class="btn btn-gray" data-action="/api/setup/certificate/inspect">获取指纹（不发送凭据）</button>
      <code id="inspected-cert" aria-live="polite"></code>
      {trust}
    </details>"""


def _list_checks(env, data):
    enabled = env.get("dexapi_password_set")
    option = f"""<label class="detail-setting">
        <input type="checkbox" name="check_lists" value="yes"{"" if enabled else " disabled"}>
        同时检查四个演示列表（可选）</label>
      <p class="field-hint">默认只做零目标认证，无需列表或自定义属性。选测需先保存 DEX 配置，
        认证通过后会在专用列表中真实增删临时 MAC，可能触发策略。</p>"""
    if not env:
        return option
    checks = data.get("list_checks", {})
    rows = []
    for name in DEMO_LISTS:
        status = checks.get(name, "unchecked")
        rows.append(f"""<div id="check-{name}" data-status="{h(status)}">
            {name} · <strong>{LIST_STATUS.get(status, "未检查")}</strong>
            <small>影响{LIST_SCENES[name]}，请在 Forescout 创建该列表后重新检查。</small>
          </div>""")
    pending = []
    for item in data.get("pending_cleanups", []):
        target = f'{h(env["name"])} · {h(item["list_name"])} · {h(item["mac"])}'
        pending.append(f"""<div><code>{target}</code>
            <button type="button" class="btn btn-gray" data-action="/api/setup/confirm-cleanup"
                    data-log-id="{h(item['id'])}">已核对清理</button></div>""")
    return option + f"""
      <div id="list-checks" data-labels="{h(json.dumps(LIST_STATUS, ensure_ascii=False))}" aria-live="polite">
        <b>已保存环境的最近检查结果</b>{"".join(rows)}
      </div>
      <div id="pending-cleanups" class="warning-box" data-environment="{h(env["name"])}"{"" if pending else " hidden"}>
        <strong>临时 MAC 待核对</strong>
        <p>请在原环境核对以下列表。确认临时值已不存在后再标记，仅更新本地记录。</p>
        {"".join(pending)}
      </div>"""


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
            <label for="description">说明（可选）</label>
            <input id="description" name="description" value="{h(env.get('description'))}">
          </div>
        </div>
        <div class="form-group">
          <label for="server">Forescout 服务器地址</label>
          <input id="server" name="server" value="{h(env.get('server'))}" placeholder="192.0.2.10 或域名"
                 required {"readonly" if locked else ""}>
          {lock_hint}
        </div>
        {_certificate(env)}
        {_accounts(env)}
        <p class="field-hint">两套 API 可单独配置。更换服务器或账号时，请重填相应密码。密码仅在本机可逆混淆保存，未加密。</p>
        <label class="detail-setting"><input type="checkbox" name="save_details" value="yes"{' checked' if data.get('save_details') else ''}>
          保存脱敏调用详情 7 天（所有环境，保存配置后生效）</label>
        {_list_checks(env, data)}
        <div class="form-actions">
          <button type="submit" class="btn btn-primary">{"保存配置" if env else "保存并启用"}</button>
          {cancel}
          <button type="button" class="btn btn-success" data-service="webapi" data-action="/api/setup/test-webapi">测试 Web API</button>
          <button type="button" class="btn btn-success" data-service="dexapi" data-action="/api/setup/test-dexfsapi">测试 DEX</button>
        </div>
        <p class="field-hint">保存只更新本机配置。测试不会保存表单。Web API 验证登录和字段读取权限。</p>
      </form>
    </div>"""
    guide = render_log_placeholder("先预览请求，再测试连接",
        "预览标记为“未发送”。测试 Web API 可查看字段清单，测试 DEX 默认只验证零目标认证。")
    return render_split_page(active, "系统初始化", left, guide, active_nav="setup")


_SCENARIO1_DESC = """<header class="scenario-desc">
    <div><h1>MAB 白名单预登记</h1>
    <p>设备首次接入前即可登记 MAC，批准后由 DEX 写入列表。实际准入取决于现场策略。</p></div>
    <ol><li>提交申请</li><li>审批写入</li><li>核对策略</li></ol>
  </header>"""


def _mac_page(active, title, body, admin=False):
    tabs = render_sub_tabs([
        ("用户申请", "/demo/mac-list/request", not admin),
        ("管理审批", "/admin/mac-list/requests", admin),
    ])
    if not active or not active.get("dexapi_password_set"):
        guide = render_log_placeholder("先配置 DEX", "演示 MAC 准入登记只需 DEX 账号，无需 Web API 账号。")
    elif admin:
        guide = render_log_placeholder("选择申请，预览列表变更",
            "预览不会发送请求。批准或撤销后，可在这里核对目标列表、XML 报文与 Forescout 回执。")
    else:
        guide = render_log_placeholder("设备无需提前上线",
            "提交申请只保存本地记录。进入“管理审批”，即可预览 DEX 将发送的 XML 请求。")
    return render_split_page(active, title, body, guide,
                             scenario_desc=_SCENARIO1_DESC, sub_tabs=tabs, active_nav="mac-list")


def page_scenario1_request(data):
    active = data["active"]
    if not active:
        return _mac_page(None, "MAC List 申请", render_setup_redirect())
    if not active["dexapi_password_set"]:
        return _mac_page(active, "MAC List 申请", '<div class="warning-box">当前环境未配置 DEX，'
                         '<a href="/setup">前往初始化配置</a></div>')
    checks = data.get("list_checks", {})
    hints = "".join(f'<p class="status-unknown">{name} 缺失，影响{LIST_SCENES[name]}。'
                    '请在 Forescout 创建该列表后重新检查。</p>'
                    for name in DEMO_LISTS if checks.get(name) == "missing")
    left = f"""<div class="card">
      <h2>登记终端 MAC</h2>
      <form id="request-form" method="post" action="/api/scenario/mac-list/submit">
        {_context(active, active)}
        <div class="field-grid">
          <div class="form-group">
            <label for="applicant">申请人姓名</label>
            <input id="applicant" name="applicant" required pattern=".*\\S.*" title="请输入姓名" placeholder="张三">
          </div>
          <div class="form-group">
            <label for="department">申请人部门</label>
            <input id="department" name="department" required pattern=".*\\S.*" title="请输入部门" placeholder="IT">
          </div>
        </div>
        <div class="form-group">
          <label for="mac">终端 MAC 地址</label>
          <input id="mac" name="mac" required placeholder="020000abcdef 或 02:00:00:ab:cd:ef">
          <div class="field-hint">请仅使用受控测试设备的单播 MAC，支持连续、冒号、短横线和点分写法。</div>
        </div>
        <div class="form-group">
          <label for="list_name">目标列表</label>
          <select id="list_name" name="list_name" required>
            <option value="">— 请选择 —</option>
            {list_options(checks)}
          </select>
          <div class="field-hint">{hints}未检查的列表仍可申请，请先确认专用列表已建好。
            <a href="/setup">前往初始化检查</a></div>
        </div>
        <div class="form-group">
          <label for="purpose">用途（可不填）</label>
          <input id="purpose" name="purpose" placeholder="Demo测试">
        </div>
        <div class="form-actions">
          <button type="submit" class="btn btn-primary">提交申请</button>
          <button type="reset" class="btn btn-gray">清空</button>
        </div>
      </form>
      <div id="result-area" class="form-result" role="status"></div>
    </div>"""
    return _mac_page(active, "MAC List 申请", left)


_GROUPS = {"pending": "待审批", "processing": "处理中", "unknown": "需要确认", "history": "历史记录"}


def _request_row(row):
    rid = h(row["id"])
    status = row["status"]
    url = f"/api/scenario/mac-list/{rid}"
    current = row["current_action"] if status in ("processing", "unknown") else ""
    operation = {"approve": "批准", "revoke": "撤销"}.get(current, "")
    actions = ""
    if status == "pending":
        actions = ('<button type="button" data-preview="approve">预览批准</button> '
                   f'<button class="btn btn-success" data-action="{url}/approve">批准</button> '
                   f'<button class="btn btn-danger" data-action="{url}/reject">拒绝</button>')
    elif status == "approved":
        actions = ('<button type="button" data-preview="revoke">预览撤销</button> '
                   f'<button class="btn btn-danger" data-action="{url}/revoke">撤销</button>')
    elif status == "processing":
        actions = f'<button class="btn btn-gray" data-action="{url}/status">查询进度</button>'
    elif status == "unknown" and operation:
        actions = f"""<details data-confirmation-id="{h(row['confirmation_id'])}"><summary>确认执行结果</summary>
          <small>请先在 Forescout 核对。仅更新本地记录，无法确认时请保留未知。</small>
          <button class="btn btn-primary" data-action="{url}/confirm" data-decision="present">列表中存在</button>
          <button class="btn btn-gray" data-action="{url}/confirm" data-decision="absent">列表中不存在</button>
        </details>"""
    return f"""<tr data-rid="{rid}" data-created="{h(row['created_at'])}" data-status="{h(status)}"
        data-current-action="{h(current)}" data-list="{h(row['list_name'])}" data-mac="{h(row['mac_normalized'])}">
      <td class="request-title"><span class="mac">{h(row["mac_normalized"])}</span>
          <strong>{h(row["list_name"])}</strong> {status_label(status)} {operation}</td>
      <td class="request-detail">#{rid} · {h(row["applicant"])} · {h(row["department"])} · {h(row["purpose"] or "—")}
        <time>{h(row["created_at"])}</time></td>
      <td><button type="button" data-history>调用记录</button></td>
      <td class="row-actions">{actions}</td></tr>"""


def page_scenario1_admin(data):
    active = data["active"]
    if not active:
        return _mac_page(None, "管理审批", render_setup_redirect(), admin=True)
    groups = {key: [] for key in _GROUPS}
    # 存储层已按创建时间和 ID 倒序读取，分组时保留顺序。
    for row in data["requests"]:
        groups.get(row["status"], groups["history"]).append(_request_row(row))
    left = f"""<div class="card" id="approvals" data-environment-id="{h(active['id'])}"
        data-environment-version="{h(active['version'])}" data-environment-name="{h(active['name'])}">
        <h2>管理审批</h2>
        <p class="field-hint">添加成功不代表首次添加。撤销会从 Forescout 列表删除该 MAC，请先确认归属。</p>
        <div class="form-result" role="status"></div>"""
    if not data["requests"]:
        left += '<p class="empty-requests">暂无申请记录。<a href="/demo/mac-list/request">登记第一台设备</a></p>'
    else:
        for key, rows in groups.items():
            hidden = "" if rows else " hidden"
            left += (f'<section data-group="{key}"{hidden}><h3>{_GROUPS[key]}</h3>'
                     f'<table class="requests" aria-label="{_GROUPS[key]}">'
                     f'<tbody>{"".join(rows)}</tbody></table></section>')
    return _mac_page(active, "管理审批", left + "</div>", admin=True)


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
    for key, label, example in (("risk", "风险等级", "Demo_Risk_Level"),
                                ("threat", "威胁类型", "Demo_Threat_Type"),
                                ("source", "事件来源", "Demo_Event_Source")):
        tags.append(f"""<div class="form-group">
          <label for="tag-{key}">{label}{"（必填）" if key == "risk" else "（可选）"}</label>
          <input id="tag-{key}" name="{key}" value="{h(mapping.get(key))}" maxlength="128"
                 placeholder="{example}"{" required" if key == "risk" else ""}>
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
          <input id="event-address" name="address" placeholder="IPv4 地址，例如 192.0.2.100" required>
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
        <p class="field-hint">请仅使用演示专用的单值字符串属性。可手填 Property Tag，或读取候选属性后选择。</p>
        <form id="event-mapping" method="post" autocomplete="off">
          <button type="button" data-event="fields"{"" if web else " disabled"}>读取 Forescout 属性</button>
          {"".join(tags)}
          <button type="submit" class="btn btn-primary">保存属性配置</button>
        </form>
      </details>
    </div>"""


def page_placeholder(data, title, description, active_nav):
    left = f"""<div class="card placeholder-page">
      <h3>{h(title)}</h3>
      <p>{h(description)}</p>
      <p>即将推出...</p>
    </div>"""
    return render_split_page(data["active"], title, left, render_log_placeholder(), active_nav=active_nav)
