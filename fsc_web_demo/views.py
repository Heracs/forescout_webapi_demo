"""从当前页面的环境快照生成 HTML，不读取数据库或凭据。"""
from .config import DEMO_TAGS
from .i18n import t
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
    state = t("ui.env.current") if current else t("ui.env.available" if env["enabled"] else "ui.env.disabled")
    if env["has_cleanup"]:
        state += " · " + t("ui.env.pending")
    name = h(env["name"])
    buttons = []
    if env["enabled"]:
        if not current:
            buttons.append(f'<button type="button" class="btn btn-primary" data-action="/setup/switch">{t("ui.env.switch")}</button>')
        warnings = []
        if env["has_open"]:
            warnings.append(t("ui.env.activeRecords"))
        if env["has_cleanup"]:
            warnings.append(t("ui.env.pendingCleanup"))
        warnings.append(t("ui.env.disablePrompt", name=env["name"]))
        prompt = h(" ".join(warnings))
        buttons.append(f'<button type="button" class="btn btn-gray" data-action="/setup/disable" '
                       f'data-confirm="{prompt}">{t("ui.env.disable")}</button>')
    else:
        buttons.append(f'<button type="button" class="btn btn-primary" data-action="/setup/enable">{t("ui.env.enable")}</button>')
    if not env["has_records"] and not env["has_cleanup"]:
        prompt = h(t("ui.env.deletePrompt", name=env["name"]))
        buttons.append(f'<button type="button" class="btn btn-danger" data-action="/setup/delete" '
                       f'data-confirm="{prompt}">{t("ui.delete")}</button>')
    return f"""<tr{" id='active-environment'" if current else ""}><td>{name}</td><td>{state}</td><td class="row-actions">
        <form method="post">{_context(active, env)}{" ".join(buttons)}</form>
      </td></tr>"""


def _environments(data):
    rows = "".join(_environment_row(data["active"], env) for env in data["environments"])
    if not rows:
        return ""
    return f"""<details class="card environments"{'' if data['active'] else ' open'}>
      <summary>{t("ui.env.count", count=len(data["environments"]))}</summary>
      <table><tr><th>{t("ui.env.column")}</th><th>{t("ui.env.status")}</th><th>{t("ui.env.actions")}</th></tr>{rows}</table>
      <p class="field-hint">{t("ui.env.instructions")}</p>
    </details>"""


def _accounts(env):
    fields = []
    for key, label, role, preview in (
        ("webapi", "Web API", t("ui.setup.webRole"), t("ui.setup.previewWeb")),
        ("dexapi", "DEX", t("ui.setup.dexRole"), t("ui.setup.previewDex")),
        ("adminapi", "Admin API", t("ui.setup.adminRole"), t("ui.setup.previewAdmin")),
    ):
        configured = env.get(key + "_password_set")
        summary = env.get(key + "_summary") or t("ui.setup.notTested")
        tested = env.get(key + "_tested_at", "")
        status = f'{t("ui.setup.configured")} · {h(summary)} {h(tested)}' if configured else t("ui.setup.notConfigured")
        account = ""
        if key == "dexapi":
            account = f"""<div class="form-group">
              <label for="dexapi_account">DEX Account Name</label>
              <input id="dexapi_account" name="dexapi_account" value="{h(env.get('dexapi_account'))}">
            </div>"""
        fields.append(f"""
          <div class="service-title">
            <h3>{label} <span>{role}</span></h3>
            <button type="button" data-preview="{key}">{preview}</button>
          </div>
          <small class="service-state" id="{key}-summary">{status}</small>
          <div class="field-grid">
            {account}
            <div class="form-group">
              <label for="{key}_username">{t("ui.setup.username", service=label)}</label>
              <input id="{key}_username" name="{key}_username" value="{h(env.get(key + '_username'))}">
            </div>
            <div class="form-group">
              <label for="{key}_password">{t("ui.setup.password", service=label)}</label>
              <input id="{key}_password" name="{key}_password" type="password" autocomplete="new-password"
                     placeholder="{t('ui.setup.reuse' if configured else 'ui.setup.unset')}">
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
                    data-log-id="{h(item['id'])}">{t("ui.setup.confirmCleanup")}</button></div>""")
    return f"""
      <details id="pending-cleanups" data-environment="{h(env["name"])}"{"" if pending else " hidden"}>
        <summary>{t("ui.setup.pendingMac")}</summary>
        <p>{t("ui.setup.cleanupHint")}</p>
        {"".join(pending)}
      </details>"""


def page_setup(data, new=False):
    active = data["active"]
    env = {} if new else active or {}
    locked = env.get("has_records") or env.get("has_cleanup")
    lock_hint = f'<p class="field-hint">{t("ui.setup.serverLocked")}</p>' if locked else ""
    cancel = f'<a class="btn btn-gray" href="/setup">{t("ui.setup.back")}</a>' if new and active else ""
    create = f'<a href="/setup?new=1">{t("ui.setup.create")}</a>' if env else ""
    left = f"""{_environments(data)}<div class="card">
      <div class="setup-title"><h2>{t("ui.setup.edit" if env else "ui.setup.create")}</h2>{create}</div>
      <div id="save-result" class="form-result" role="status"></div>
      <form id="setup-form" method="post" action="/setup/save" autocomplete="off">
        {_context(active, env)}
        <div class="field-grid">
          <div class="form-group">
            <label for="name">{t("ui.setup.name")}</label>
            <input id="name" name="name" value="{h(env.get('name'))}" required>
          </div>
          <div class="form-group">
            <label for="server">{t("ui.setup.server")}</label>
            <input id="server" name="server" value="{h(env.get('server'))}" placeholder="{t("ui.setup.serverExample")}"
                   required {"readonly" if locked else ""}>
          </div>
        </div>
        {lock_hint}
        {_accounts(env)}
        <p class="field-hint">{t("ui.setup.listWarning")}</p>
        <div class="form-actions">
          <button type="submit" class="btn btn-primary">{t("ui.setup.save" if env else "ui.setup.activate")}</button>
          {cancel}
          <button type="button" class="btn btn-success" data-service="webapi" data-action="/api/setup/test-webapi">{t("ui.setup.testWeb")}</button>
          <button type="button" class="btn btn-success" data-service="dexapi" data-action="/api/setup/test-dexfsapi">{t("ui.setup.testDex")}</button>
          <button type="button" class="btn btn-success" data-service="adminapi" data-action="/api/setup/test-adminapi">{t("ui.setup.testAdmin")}</button>
        </div>
        <p class="field-hint">{t("ui.setup.passwordHint")}</p>
        {_pending_cleanups(env, data)}
      </form>
    </div>"""
    guide = render_log_placeholder(t("ui.setup.testGuide"), t("ui.setup.testHint"))
    return render_split_page(active, t("ui.nav.setup"), left, guide, active_nav="setup")


def _mac_page(active, body, admin=False):
    desc = f"""<header class="scenario-desc">
      <div><h1>{t("ui.mac.title")}</h1><p>{t("ui.mac.intro")}</p></div>
    </header>"""
    tabs = render_sub_tabs([
        (t("ui.mac.register"), "/demo/mac-list/request", not admin),
        (t("ui.mac.manage"), "/admin/mac-list/requests", admin),
    ])
    if not active or not active.get("dexapi_password_set"):
        guide = render_log_placeholder(t("ui.mac.setup"), t("ui.mac.setupHint"))
    elif admin:
        guide = render_log_placeholder(t("ui.mac.remove"), t("ui.mac.removeHint"))
    else:
        guide = render_log_placeholder(t("ui.mac.add"), t("ui.mac.addHint"))
    return render_split_page(active, t("ui.mac.manage" if admin else "ui.mac.register"), body, guide,
                             scenario_desc=desc, sub_tabs=tabs, active_nav="mac-list")


def page_scenario1_request(data):
    active = data["active"]
    if not active:
        return _mac_page(None, render_setup_redirect())
    if not active["dexapi_password_set"]:
        return _mac_page(active, f'<div class="warning-box">{t("ui.mac.noDex")}'
                         f'<a href="/setup">{t("ui.setup.open")}</a></div>')
    left = f"""<div class="card">
      <h2>{t("ui.mac.heading")}</h2>
      <form id="request-form" method="post" action="/api/scenario/mac-list/register">
        {_context(active, active)}
        <div class="form-group">
          <label for="mac">{t("ui.mac.address")}</label>
          <input id="mac" name="mac" required placeholder="{t("ui.mac.example")}">
        </div>
        <div class="form-group">
          <label for="list_name">{t("ui.mac.list")}</label>
          <select id="list_name" name="list_name" required>
            <option value="">{t("ui.mac.choose")}</option>
            {list_options()}
          </select>
          <div class="field-hint">{t("ui.mac.listHint")}</div>
        </div>
        <div class="field-grid">
          <div class="form-group">
            <label for="applicant">{t("ui.mac.applicant")}</label>
            <input id="applicant" name="applicant" placeholder="{t("registration.applicant_default")}">
          </div>
          <div class="form-group">
            <label for="department">{t("ui.mac.department")}</label>
            <input id="department" name="department" placeholder="IT">
          </div>
          <div class="form-group">
            <label for="purpose">{t("ui.mac.purpose")}</label>
            <input id="purpose" name="purpose" placeholder="{t("registration.purpose_default")}">
          </div>
        </div>
        <div class="form-actions">
          <button type="submit" class="btn btn-primary">{t("ui.mac.submit")}</button>
          <button type="reset" class="btn btn-gray">{t("ui.mac.clear")}</button>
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
    if status == "approved":
        actions = f'<button class="btn btn-danger" data-action="{url}/revoke">{t("ui.delete")}</button>'
    elif status == "processing":
        actions = f'<button class="btn btn-gray" data-action="{url}/status">{t("ui.mac.check")}</button>'
    else:
        review = t({"approve": "ui.mac.reviewAdd", "revoke": "ui.mac.reviewDelete"}.get(current, "ui.mac.review"))
        actions = f"""<details data-confirmation-id="{h(row['confirmation_id'])}"><summary>{review}</summary>
          <small>{t("ui.mac.reviewHint")}</small>
          <button class="btn btn-primary" data-action="{url}/confirm" data-decision="present">{t("ui.mac.present")}</button>
          <button class="btn btn-gray" data-action="{url}/confirm" data-decision="absent">{t("ui.mac.absent")}</button>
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
        <h2>{t("ui.mac.manage")}</h2>
        <p class="field-hint">{t("ui.mac.manageHint")}</p>
        <div class="form-result" role="status"></div>
        <table class="requests" aria-label="{t("ui.mac.records")}"><tbody>{rows}</tbody></table>
        <p class="empty-requests"{' hidden' if rows else ''}>{t("ui.mac.empty")}<a href="/demo/mac-list/request">{t("ui.mac.new")}</a></p>
      </div>"""
    return _mac_page(active, left, admin=True)


def page_security_event(data):
    active = data["active"]
    title = t("ui.nav.event")
    guide = render_log_placeholder(t("ui.event.guide"), t("ui.event.guideHint"))
    desc = f"""<header class="scenario-desc">
      <div><h1>{t("ui.event.title")}</h1>
        <p>{t("ui.event.intro")}</p></div>
    </header>"""
    left = _event_card(active, data.get("mapping", {})) if active else render_setup_redirect()
    return render_split_page(active, title, left, guide, scenario_desc=desc, active_nav="security-event")


def _event_card(active, mapping):
    web = active.get("webapi_password_set")
    dex = active.get("dexapi_password_set")
    hint = ""
    if not web or not dex:
        reason = t("ui.event.noWeb" if not web else "ui.event.noDex")
        hint = f'<p class="warning-box">{reason} <a href="/setup">{t("ui.setup.open")}</a></p>'
    tags = []
    for key in ("risk", "threat", "source"):
        label = t(f"ui.event.{key}")
        tags.append(f"""<div class="form-group">
          <label for="tag-{key}">{label}{t("ui.event.required" if key == "risk" else "ui.event.optional")}</label>
          <input id="tag-{key}" name="{key}" value="{h(mapping.get(key))}" maxlength="128"
                 placeholder="{DEMO_TAGS[key]}"{" required" if key == "risk" else ""}>
        </div>""")
    return f"""<div class="card" id="security-event" data-environment="{h(active['name'])}"
        data-web="{int(bool(web))}" data-dex="{int(bool(dex))}">
      {hint}
      <form id="event-form" autocomplete="off" method="post">
        <div class="setup-title">
          <h2><label for="event-address">{t("ui.event.target")}</label></h2>
          <div class="address-mode" role="radiogroup" aria-label="{t("ui.event.addressType")}">
            <label><input type="radio" name="kind" value="ip" checked>{t("ui.event.ip")}</label>
            <label><input type="radio" name="kind" value="mac"{"" if web else " disabled"}>{t("ui.event.mac")}</label>
          </div>
        </div>
        <div class="form-group address-row">
          <input id="event-address" name="address" placeholder="{t("ui.event.ipExample")}" required>
          <button type="button" data-event="locate" hidden>{t("ui.event.locate")}</button>
        </div>
        <p id="event-location" class="field-hint" role="status"></p>
        <h2>{t("ui.event.simulate")}</h2>
        <div class="field-grid">
          <div class="form-group">
            <label for="event-source">{t("ui.event.source")} <small hidden>{t("ui.event.unmapped")}</small></label>
            <input id="event-source" name="source" value="NDR" maxlength="128">
          </div>
          <div class="form-group">
            <label for="event-level">{t("ui.event.risk")}</label>
            <select id="event-level" name="level">
              <option>HIGH</option><option>MEDIUM</option><option>LOW</option>
            </select>
          </div>
        </div>
        <div class="form-group">
          <label for="event-threat">{t("ui.event.threat")} <small hidden>{t("ui.event.unmapped")}</small></label>
          <input id="event-threat" name="threat" value="C2 Communication" maxlength="128">
        </div>
        <div class="form-actions" id="event-actions">
          <button type="button" class="btn btn-primary" data-event="preview-update" disabled>{t("ui.event.report")}</button>
          <button type="button" class="btn btn-danger" data-event="preview-clear" disabled>{t("ui.event.clear")}</button>
          <button type="button" class="btn" data-event="query" disabled>{t("ui.event.query")}</button>
        </div>
        <p id="event-hint" class="field-hint"></p>
        <div id="event-confirm" class="warning-box" hidden>
          <strong></strong><p></p>
          <div class="form-actions">
            <button type="button" class="btn btn-primary" data-event="confirm"></button>
            <button type="button" class="btn" data-event="cancel">{t("ui.event.cancel")}</button>
          </div>
        </div>
      </form>
      <div class="form-result" role="status"></div>
      <details id="event-config"{"" if mapping.get("risk") else " open"}>
        <summary>{t("ui.event.properties")}</summary>
        <p class="field-hint">{t("ui.event.propertyHint")}</p>
        <form id="event-mapping" method="post" autocomplete="off">
          <button type="button" data-event="fields"{"" if web else " hidden disabled"}>{t("ui.event.reload")}</button>
          {"".join(tags)}
          <button type="submit" class="btn btn-primary">{t("ui.event.confirm")}</button>
        </form>
      </details>
    </div>"""


def _classification_form():
    fields = []
    for name, label, examples in (
        ("prim_classification", "ui.query.function", ("Computer", "Printer", "Phone")),
        ("os_classification", "ui.query.os", ("Windows", "Linux", "macOS")),
        ("vendor_classification", "ui.query.vendor", ("VMware", "Apple", "Cisco")),
    ):
        options = "".join(f'<option value="{item}"></option>' for item in examples)
        fields.append(f"""<div class="form-group">
          <label for="{name}">{t(label)}</label>
          <input id="{name}" name="{name}" list="{name}-choices" placeholder="{examples[0]}">
          <datalist id="{name}-choices">{options}</datalist>
        </div>""")
    return f"""<form id="classification-form" action="/api/scenario/host-query/classification"
                     method="post" autocomplete="off" hidden>
      <div class="field-grid">{"".join(fields)}</div>
      <p class="field-hint">{t("ui.query.classHint")}</p>
      <div class="form-actions">
        <button type="submit" class="btn btn-primary">{t("ui.query.search")}</button>
      </div>
    </form>"""


def _policy_form():
    return f"""<form id="policy-form" action="/api/scenario/host-query/policy"
                     method="post" autocomplete="off" hidden>
      <div class="form-group policy-filter">
        <input type="search" name="filter" aria-label="{t("ui.query.find")}" placeholder="{t("ui.query.find")}" disabled>
        <button type="button" data-catalog="/api/scenario/host-query/policies">{t("ui.query.refresh")}</button>
      </div>
      <div class="form-group">
        <label for="query-policy">{t("ui.query.policy")}</label>
        <select id="query-policy" name="policy" required disabled></select>
      </div>
      <div class="form-group">
        <label for="query-rule">{t("ui.query.rule")}</label>
        <select id="query-rule" name="rule" disabled></select>
      </div>
      <p class="field-hint">{t("ui.query.policyHint")}</p>
      <div class="form-actions">
        <button type="submit" class="btn btn-primary" disabled>{t("ui.query.search")}</button>
      </div>
    </form>"""


def page_host_query(data):
    active = data["active"]
    tabs = ""
    desc = f"""<header class="scenario-desc">
      <div><h1>{t("ui.nav.query")}</h1>
        <p>{t("ui.query.overview")}</p></div>
    </header>"""
    if not active:
        left = render_setup_redirect()
    elif not active.get("webapi_password_set"):
        left = f"""<div class="card">
          <p class="warning-box">{t("ui.query.noWeb")}</p>
          <a href="/setup" class="btn btn-primary">{t("ui.setup.open")}</a></div>"""
    else:
        tabs = f"""<div class="sub-tabs" id="query-tabs">
          <button class="sub-tab active" aria-pressed="true" aria-controls="host-query-form">{t("ui.query.single")}</button>
          <button class="sub-tab" aria-pressed="false" aria-controls="classification-form">{t("ui.query.classification")}</button>
          <button class="sub-tab" aria-pressed="false" aria-controls="policy-form">{t("ui.query.byPolicy")}</button>
        </div>"""
        left = f"""<div class="card" id="host-query">
          <form id="host-query-form" class="form-group" action="/api/scenario/host-query" method="post" autocomplete="off">
            <input id="host-address" name="address" aria-label="{t("ui.query.address")}"
                   placeholder="{t("ui.query.example")}" maxlength="64" required>
            <button type="submit" class="btn btn-primary">{t("ui.query.search")}</button>
          </form>
          {_classification_form()}
          {_policy_form()}
          <div class="form-result" role="status"></div>
          <div id="host-result"></div>
        </div>"""
    guide = render_log_placeholder(t("ui.nav.query"), t("ui.query.guideHint"))
    return render_split_page(active, t("ui.nav.query"), left, guide,
                             scenario_desc=desc, sub_tabs=tabs, active_nav="host-query")


def page_network_segments(data):
    active = data["active"]
    title = t("ui.nav.segments")
    desc = f"""<header class="scenario-desc">
      <div><h1>{title}</h1><p>{t("ui.segments.overview")}</p></div>
    </header>"""
    if not active:
        left = render_setup_redirect()
    elif not active.get("adminapi_password_set"):
        left = f"""<div class="card">
          <p class="warning-box">{t("env.admin_required")}</p>
          <a href="/setup" class="btn btn-primary">{t("ui.setup.open")}</a></div>"""
    else:
        left = f"""<div class="card" id="network-segments">
          <div class="setup-title">
            <h2>{t("ui.segments.tree")}</h2>
            <button type="button" id="refresh-segments" class="btn btn-primary">{t("ui.segments.refresh")}</button>
          </div>
          <div class="form-result" role="status"></div>
          <div id="segment-controls" hidden>
            <p id="segment-missing" class="field-hint" hidden>{t("ui.segments.missing")}</p>
            <form id="segment-add" class="form-group" method="post" autocomplete="off">
              <label for="segment-cidr">{t("ui.segments.cidr")}</label>
              <textarea id="segment-cidr" name="value" rows="3" spellcheck="false"
                        placeholder="10.0.0.0/26&#10;10.0.0.64/26" required></textarea>
              <div class="form-actions">
                <button type="submit" class="btn btn-success"
                        data-create="{t("ui.segments.create")}" data-add="{t("ui.segments.add")}"></button>
                <button type="button" id="segment-remove" class="btn btn-danger" hidden>{t("ui.segments.remove")}</button>
              </div>
            </form>
          </div>
          <div id="segment-confirm" class="warning-box" hidden>
            <strong></strong>
            <pre class="segment-ranges"></pre>
            <div class="form-actions">
              <button type="button" id="segment-apply"></button>
              <button type="button" id="segment-cancel">{t("ui.segments.cancel")}</button>
            </div>
          </div>
          <div id="segment-tree"></div>
        </div>"""
    return render_split_page(active, title, left, render_log_placeholder(title, t("ui.segments.guide")),
                             scenario_desc=desc, active_nav="network-segments")
