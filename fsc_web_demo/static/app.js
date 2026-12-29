"use strict";

const panel = document.getElementById("log-panel");
const result = document.querySelector(".form-result");
const form = document.querySelector("#setup-form, #request-form");
const approvals = document.getElementById("approvals");
const cert = document.querySelector(".certificate");
const trust = document.getElementById("trust-cert");
const inspector = document.getElementById("inspector");
const expand = document.getElementById("expand-panel");
let stale = false;
let latest = []; // 仅保留当前页面最后一次操作的展示，历史查询不覆盖它。

// 只通知变更，不传递环境信息。旧页面不能把迟到的响应附到新环境。
const changes = "BroadcastChannel" in window ? new BroadcastChannel("fsc-environment") : null;
if (changes) changes.onmessage = () => {
    stale = true;
    if (expand) setExpanded(false);
    document.querySelectorAll("button").forEach(button => { button.disabled = true; });
    document.querySelectorAll('input[type="password"]').forEach(input => { input.value = ""; });
    if (result) result.textContent = "";
    document.getElementById("event-confirm")?.setAttribute("hidden", "");
    document.getElementById("event-location")?.replaceChildren();
    panel.replaceChildren();
    latest = [];
    clearFingerprint();
    const notice = textNode("a", "badge badge-warn", "环境配置已变更，点击刷新");
    notice.href = location.href;
    document.querySelector(".navbar .badge").replaceWith(notice);
};
window.addEventListener("pagehide", () => { stale = true; changes?.close(); });
window.addEventListener("pageshow", event => { if (event.persisted) location.reload(); });

if (form?.id === "setup-form") {
    try {
        const message = sessionStorage.getItem("fsc-setup-result");
        sessionStorage.removeItem("fsc-setup-result");
        if (message) showResult(message, true);
    } catch {
        // 浏览器禁用会话存储时仍可编辑配置。
    }
}

// 日志内容来自外部响应，只作为文本展示。
function textNode(tag, className, text) {
    const node = document.createElement(tag);
    node.className = className;
    node.textContent = text;
    return node;
}

function tool(label, action, style = "") {
    const button = textNode("button", style, label);
    button.type = "button";
    button.addEventListener("click", action);
    return button;
}

function switchGroup(labels, select) {
    const group = textNode("div", "log-switch", "");
    labels.forEach((label, index) => group.append(tool(label, () => select(index))));
    return group;
}

function highlight(line, xml) {
    const row = textNode("span", "code-line", "");
    const pattern = xml ? /<\/?[\w:-]+|[\w:-]+(?==)|"[^"]*"|\/?>/g
        : /"(?:\\.|[^"\\])*"|\b(?:null|true|false)\b|-?\d+(?:\.\d+)?/g;
    let pos = 0;
    for (const match of line.matchAll(pattern)) {
        const token = match[0];
        const end = match.index + token.length;
        const key = xml ? !token.startsWith('"') : line[end] === ":";
        const style = key ? "code-key" : token.startsWith('"') ? "code-string" : "code-value";
        row.append(line.slice(pos, match.index), textNode("span", style, token));
        pos = end;
    }
    row.append(line.slice(pos) || (line ? "" : " "));
    return row;
}

// 只为展示缩进，解析失败时保留服务端提供的脱敏原文。
function pretty(raw) {
    if (/^\s*[\[{]/.test(raw)) return JSON.stringify(JSON.parse(raw), null, 2);
    if (!/^\s*</.test(raw)) return raw;
    if (/<!DOCTYPE/i.test(raw) ||
        new DOMParser().parseFromString(raw, "application/xml").querySelector("parsererror")) {
        throw new Error();
    }
    let depth = 0;
    return raw.trim().split(/(?<=>)\s*(?=<)/).map(part => {
        if (/^<\//.test(part)) depth--;
        const line = "  ".repeat(Math.min(depth, 32)) + part;
        if (/^<[\w:]/.test(part) && !/(?:\/>|<\/[^>]+>)$/.test(part)) depth++;
        return line;
    }).join("\n");
}

function fieldSearch(names) {
    const box = textNode("div", "field-search", "");
    const input = textNode("input", "", "");
    input.type = "search";
    input.placeholder = "搜索终端字段，例如 ip、mac、os";
    input.setAttribute("aria-label", "搜索终端字段");
    const count = textNode("span", "", "");
    const list = textNode("ul", "field-list", "");
    const filter = () => {
        const needle = input.value.trim().toLowerCase();
        const matches = names.filter(name => name.toLowerCase().includes(needle));
        count.textContent = matches.length + " / " + names.length + " 个字段"
            + (matches.length > 100 ? " · 显示前 100 个" : "");
        list.replaceChildren();
        for (const name of matches.slice(0, 100)) list.append(textNode("li", "", name));
    };
    input.addEventListener("input", filter);
    filter();
    box.append(input, count, list);
    return box;
}

async function copyText(value, button, target) {
    try {
        await navigator.clipboard.writeText(value);
        button.textContent = "已复制脱敏正文";
    } catch {
        if (!target.isConnected || stale) return;
        const area = textNode("textarea", "copy-fallback", value);
        area.readOnly = true;
        area.setAttribute("aria-label", "请手动复制以下脱敏正文");
        button.textContent = "请手动复制";
        target.querySelector(".copy-fallback")?.remove();
        target.prepend(area);
        area.select();
    }
}

function renderBody(call) {
    const box = textNode("div", "log-body", "");
    const tabs = textNode("div", "log-tabs", "");
    const body = textNode("div", "", "");
    let response = call.outcome !== "preview" && Boolean(call.response) &&
        (call.api !== "DEX" || call.outcome !== "success");
    let raw = false;
    const sides = switchGroup(["Request", "Response"], index => { response = !!index; draw(); });
    const modes = switchGroup(["Pretty", "Raw"], index => { raw = !!index; draw(); });
    const copy = tool("复制脱敏正文", () => {
        const value = response ? call.copy_response : call.copy_request;
        if (value) copyText(value, copy, body);
    }, "log-copy");
    tabs.append(sides, modes, copy);
    box.append(tabs, body);
    if (call.outcome === "preview") sides.lastElementChild.disabled = true;

    function draw() {
        body.replaceChildren();
        const value = response ? call.response : call.request;
        const safe = response ? call.copy_response : call.copy_request;
        copy.hidden = !safe;
        copy.textContent = response && call.fields ? "复制字段计数" : "复制脱敏正文";
        if (!response) {
            const headers = Object.entries(call.request_headers || {})
                .map(([name, text]) => name + ": " + text);
            if (headers.length) body.append(textNode("pre", "log-headers", headers.join("\n")));
        } else if (call.fields?.length) {
            body.append(fieldSearch(call.fields));
        }
        const label = response ? (call.api === "DEX" ? "响应 · 脱敏 STATUS 摘录，复制仅保留状态码" :
            call.fields ? "响应 · 字段名摘录，搜索覆盖全部字段，复制仅保留计数" : "响应 · 脱敏摘要")
            : "请求正文 · 已隐藏认证信息";
        body.append(textNode("div", "log-meta", label));
        if (!value) {
            body.append(textNode("div", "log-message", response ? "无可展示的回执。" : "无请求正文。"));
        } else {
            let shown = value;
            if (!raw) {
                try {
                    shown = pretty(value);
                } catch {
                    raw = true;
                    body.append(textNode("div", "log-time", "格式化失败，已切换为脱敏原文。"));
                }
            }
            const code = textNode("pre", "log-code", "");
            const xml = /^\s*</.test(shown);
            for (const line of shown.split("\n")) code.append(highlight(line, xml));
            // 键盘复制与按钮使用同一份二次脱敏的报文。
            code.addEventListener("copy", event => {
                event.preventDefault();
                if (safe) event.clipboardData?.setData("text/plain", safe);
            });
            body.append(code);
        }
        for (const [group, second] of [[sides, response], [modes, raw]]) {
            group.firstElementChild.setAttribute("aria-pressed", String(!second));
            group.lastElementChild.setAttribute("aria-pressed", String(second));
        }
    }
    draw();
    return box;
}

function renderCall(call, index, current) {
    const row = textNode("details", "log-entry", "");
    const top = textNode("summary", "", "");
    const preview = call.outcome === "preview";
    const outcomes = {success: "成功", failed: "失败", not_executed: "未执行", unknown: "结果未知", preview: "预览 · 未发送"};
    const style = preview ? "log-preview" : call.outcome === "success" ? "log-status-ok" : "log-status-err";
    row.dataset.outcome = call.outcome;
    top.append(textNode("strong", "log-title", [index + 1, call.api, call.step].join(" · ")),
        textNode("span", style, outcomes[call.outcome] || "需核对"),
        textNode("div", "log-url", call.method + " " + call.path));
    if (!preview) {
        const info = [];
        if (call.http_status != null) info.push("HTTP " + call.http_status);
        else info.push(call.sent ? "未收到 HTTP 响应" : "请求未发送");
        if (call.fsapi_code) info.push(call.fsapi_code);
        if (call.elapsed_ms != null) info.push(call.elapsed_ms + " ms");
        if (call.size_bytes != null) info.push((call.too_large ? "≥ " : "") + call.size_bytes + " B");
        top.append(textNode("div", "log-meta", info.join(" · ")));
    }
    row.append(top, textNode("div", "log-message", call.message));
    if (call.fsapi_message) row.append(textNode("div", "log-meta", call.fsapi_message));
    row.append(renderBody(call));
    row.open = current || call.outcome !== "success";
    return row;
}

function addCalls(target, calls) {
    if (!calls.length) return;
    const prior = target.querySelectorAll('.log-entry[data-outcome="success"]');
    prior.forEach(item => { item.open = false; });
    const offset = target.querySelectorAll(".log-entry").length;
    calls.forEach((call, index) => {
        try {
            target.append(renderCall(call, offset + index, index === calls.length - 1));
        } catch {
            target.append(textNode("div", "log-error", call.message + " 详情无法展示，请核对记录，勿重发。"));
        }
    });
}

// 预览、历史和明细只查询本地服务。页面或所选记录变化后丢弃迟到的结果。
function environmentHeaders() {
    return {
        "X-Environment-Id": document.body.dataset.environmentId,
        "X-Environment-Version": document.body.dataset.environmentVersion
    };
}

function focusPanel() {
    panel.scrollTop = 0;
    if (window.matchMedia("(max-width: 850px)").matches) inspector.scrollIntoView({block: "start"});
}

const historyLabels = {
    unsaved: "当时未保存详情，仅保留摘要。",
    expired: "详情已超过 7 天，仅保留摘要。",
    local: "本地处理，未调用 Forescout API。"
};

function historyRow(log) {
    const group = textNode("div", "log-history", "");
    const actions = {approve: "批准", revoke: "撤销", reject: "拒绝", confirm: "人工核对",
        recover: "启动恢复", test_webapi: "Web API 测试", test_dexapi: "DEX 认证",
        reset_list_checks: "列表检查结果已失效", event_update: "上报风险", event_clear: "清除风险",
        event_locate: "定位终端", event_query: "查询终端属性", event_fields: "读取 DEX 属性"};
    const label = actions[log.action] || log.action.replace("check_list:", "列表检查 · ");
    group.append(textNode("strong", "log-title", label + " · " + log.created_at),
        textNode("div", "log-message", log.summary));
    if (log.detail_state !== "available") {
        group.append(textNode("div", "log-meta", historyLabels[log.detail_state] || "仅保留摘要。"));
        return group;
    }
    const detail = textNode("div", "", "");
    const button = tool("查看详情", () => {
        if (detail.childElementCount) {
            detail.replaceChildren();
            button.textContent = "查看详情";
        } else {
            button.textContent = "收起详情";
            loadInspector("/api/logs/" + log.id, detail);
        }
    });
    group.append(button, detail);
    return group;
}

async function loadInspector(url, target) {
    const loading = textNode("div", "log-time", "正在读取…");
    target.replaceChildren(loading);
    try {
        const {response, data} = await sendRequest(url, {method: "GET", headers: environmentHeaders()});
        if (stale || !loading.isConnected) return;
        if (!response.ok || !data.success) {
            loading.className = "log-error";
            loading.textContent = data.message || "读取失败，请刷新后核对。";
            return;
        }
        const {logs, detail_state} = data.data;
        if (logs) {
            if (logs.length) target.replaceChildren(...logs.map(historyRow));
            else loading.textContent = "暂无记录。";
        } else if (data.api_calls?.length) {
            loading.remove();
            addCalls(target, data.api_calls);
        } else {
            loading.textContent = historyLabels[detail_state] || data.message || "无可展示的详情。";
        }
    } catch {
        loading.textContent = "未能读取本地详情。请刷新后核对，未发送外部请求。";
    }
}

function inspectCall(button) {
    if (stale || button.disabled) return;
    const row = button.closest("tr[data-rid]");
    const preview = button.dataset.preview;
    const base = row ? "/api/scenario/mac-list/" + row.dataset.rid : "/api";
    const url = preview ? base + "/preview/" + preview : row ? base + "/logs" : "/api/setup/logs";
    const title = row ? "申请 #" + row.dataset.rid + " · " + row.dataset.list : "系统初始化";
    const head = textNode("div", preview ? "log-preview" : "log-time",
        title + (preview ? " · 请求预览，未发送" : " · 历史记录"));
    const target = textNode("div", "", "");
    if (result) result.textContent = "";
    panel.replaceChildren(head, target);
    if (latest.length) panel.insertBefore(tool("返回最近操作", () => {
        panel.replaceChildren(...latest);
        focusPanel();
    }), target);
    focusPanel();
    loadInspector(url, target);
}

function setExpanded(open) {
    inspector.classList.toggle("is-expanded", open);
    expand.setAttribute("aria-expanded", String(open));
    expand.textContent = open ? "还原" : "放大";
    document.querySelector(".split-left").inert = open;
}

expand?.addEventListener("click", () => setExpanded(!inspector.classList.contains("is-expanded")));
document.addEventListener("keydown", event => {
    if (event.key === "Escape" && inspector?.classList.contains("is-expanded")) setExpanded(false);
});

// 证书操作不带凭据，独立测试只提交当前 API 对应的账号。
function setupBody(url, service) {
    const body = new URLSearchParams();
    const fields = ["active_id", "active_version", "environment_id", "version", "server"];
    if (service) fields.push(service + "_username", service + "_password");
    if (service === "dexapi") {
        fields.push("dexapi_account");
        const checks = document.getElementById("list-checks");
        if (checks) {
            checks.querySelector("b").textContent = "已保存环境的最近检查结果";
            checks.querySelector("b").className = "";
            for (const row of checks.querySelectorAll("[data-previous]")) {
                row.querySelector("strong").textContent = row.dataset.previous;
                delete row.dataset.previous;
            }
        }
        const option = form.elements.check_lists;
        if (option.checked && !option.disabled) body.set("check_lists", "yes");
        option.checked = false;
    }
    for (const name of fields) body.set(name, form.elements.namedItem(name).value);
    if (url.endsWith("/trust")) body.set("fingerprint", trust.dataset.fingerprint);
    if (url.endsWith("/trust") || url.endsWith("/clear")) body.set("confirm", "yes");
    return body;
}

function clearFingerprint() {
    if (!cert) return;
    document.getElementById("inspected-cert").textContent = "";
    if (trust) {
        trust.hidden = true;
        delete trust.dataset.fingerprint;
    }
}

function showFingerprint(data) {
    const canTrust = trust && data.server === cert.dataset.server;
    const hint = canTrust ? "" : "\n如需固定，请先保存对应环境。";
    document.getElementById("inspected-cert").textContent =
        data.server + " · SHA-256\n" + data.fingerprint + hint;
    if (canTrust) {
        trust.dataset.fingerprint = data.fingerprint;
        trust.hidden = false;
    }
}

function showResult(message, success) {
    const style = success ? "log-success" : "log-error";
    if (result) {
        result.className = "form-result " + style;
        result.textContent = message;
    } else {
        panel.append(textNode("div", style, message));
    }
}

function adminLink(label) {
    const link = textNode("a", "", label);
    link.href = "/admin/mac-list/requests";
    return link;
}

function confirmAction(row, button) {
    const {list, mac, currentAction} = row.dataset;
    const target = [approvals.dataset.environmentName, list, mac].join(" · ");
    const action = button.dataset.action.split("/").pop();
    if (action === "status") return true;
    const messages = {
        approve: "批准将通过 DEX 向 Forescout 列表添加此 MAC。确认仅用于专用演示列表？",
        revoke: "撤销将通过 DEX 从 Forescout 列表删除此 MAC，可能影响准入。确认可由 Demo 删除？",
        reject: "确认拒绝申请？仅更新本地记录，不调用 Forescout API。"
    };
    if (action === "confirm") {
        const present = button.dataset.decision === "present";
        const managed = present && currentAction === "approve" ? "且确认可由 Demo 管理和撤销" : "";
        messages.confirm = "已核对" + (currentAction === "approve" ? "批准" : "撤销") + "结果，列表中"
            + (present ? "存在" : "不存在") + "此 MAC" + managed + "？\n仅更新本地记录。不确定请取消。";
    }
    return window.confirm(target + "\n" + messages[action]);
}

function updateRow(row, data) {
    if (!data?.row_html || !row.isConnected ||
        String(data.request?.environment_id) !== approvals.dataset.environmentId) return;
    // 仅解析本站按相同模板转义的表格行，API 回执始终按纯文本展示。
    const doc = new DOMParser().parseFromString("<table>" + data.row_html + "</table>", "text/html");
    const next = doc.querySelector("tr");
    if (next?.dataset.rid !== row.dataset.rid) return;
    const oldGroup = row.closest("section");
    const group = Array.from(approvals.querySelectorAll("section")).find(
        section => section.dataset.group === next.dataset.status) || approvals.querySelector('[data-group="history"]');
    row.remove();
    oldGroup.hidden = !oldGroup.querySelector("tbody tr");
    const body = group.querySelector("tbody");
    const before = Array.from(body.rows).find(({dataset}) =>
        dataset.created < next.dataset.created ||
        (dataset.created === next.dataset.created && Number(dataset.rid) < Number(next.dataset.rid)));
    body.insertBefore(next, before || null);
    group.hidden = false;
    return next.querySelector('span[class^="status-"]').textContent;
}

function offerStatusCheck(row, statusUrl) {
    const check = textNode("button", "btn btn-gray", "查询进度");
    check.dataset.action = statusUrl;
    row.querySelector(".row-actions").replaceChildren(check);
}

async function sendRequest(url, options, timeoutMs = 30000) {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), timeoutMs);
    try {
        const response = await fetch(url, {...options, signal: controller.signal});
        return {response, data: await response.json()};
    } finally {
        clearTimeout(timeout);
    }
}

function listBody(fields) {
    return new URLSearchParams({active_id: form.elements.active_id.value,
        active_version: form.elements.active_version.value, ...fields});
}

function addCleanup(item, controls) {
    const box = document.getElementById("pending-cleanups");
    const row = document.createElement("div");
    const target = [box.dataset.environment, item.list_name, item.mac].join(" · ");
    const button = textNode("button", "btn btn-gray", "已核对清理");
    button.type = "button";
    button.dataset.action = "/api/setup/confirm-cleanup";
    button.dataset.logId = item.id;
    button.disabled = true;
    controls.push(button);
    row.append(textNode("code", "", target), " ", button);
    box.append(row);
    box.hidden = false;
    form.elements.server.readOnly = true;
    const env = document.getElementById("active-environment");
    env.cells[1].textContent = "当前 · 待清理";
    env.querySelector('[data-action="/setup/delete"]')?.remove();
}

async function checkLists({check_id, lists}, controls) {
    const checks = document.getElementById("list-checks");
    const labels = JSON.parse(checks.dataset.labels);
    const progress = checks.querySelector("b");
    let available = 0;
    for (const row of checks.querySelectorAll("[data-status]")) {
        const label = row.querySelector("strong");
        row.dataset.previous = label.textContent;
        label.textContent = "本轮未检查";
    }
    for (const [index, name] of lists.entries()) {
        if (stale) return;
        const row = document.getElementById("check-" + name);
        row.querySelector("strong").textContent = "检查中";
        progress.textContent = "DEX 认证通过 · 选测 " + (index + 1) + "/" + lists.length + " · " + name;
        const body = listBody({check_id, list_name: name});
        try {
            const {response, data} = await sendRequest("/api/setup/check-list", {method: "POST", body}, 50000);
            if (stale) return;
            addCalls(panel, data.api_calls || []);
            if (!response.ok || data.data?.list_name !== name) {
                panel.append(textNode("div", "log-error", data.message || "未收到匹配的列表结果。"));
                throw new Error();
            }
            const {status, cleanup, stopped} = data.data;
            delete row.dataset.previous;
            row.dataset.status = status;
            row.querySelector("strong").textContent = labels[status] || "需核对";
            if (status === "available") available++;
            if (cleanup) addCleanup(cleanup, controls);
            panel.append(textNode("div", data.success ? "log-success" : "log-error", name + " · " + data.message));
            if (stopped) {
                progress.className = "log-error";
                progress.textContent = "DEX 认证通过 · 选测已停止。请核对临时 MAC。";
                return;
            }
        } catch {
            if (stale) return;
            delete row.dataset.previous;
            row.dataset.status = "review";
            row.querySelector("strong").textContent = "需核对";
            progress.textContent = "DEX 认证通过 · 选测已停止。请返回系统初始化核对清理记录，勿重复发送。";
            progress.className = "log-error";
            const link = textNode("a", "log-error", "返回系统初始化核对 " + name);
            link.href = "/setup";
            panel.append(link);
            return;
        }
    }
    progress.textContent = "DEX 认证通过 · 选测完成 · " + available + "/" + lists.length + " 个列表可用";
}

async function runAction(url, button) {
    if (stale || button?.disabled) return;
    if (button?.dataset.confirm && !window.confirm(button.dataset.confirm)) return;
    const row = button?.closest("tr[data-rid]");
    if (row && !confirmAction(row, button)) return;
    const source = button ? button.form : form;
    const service = button?.dataset.service;
    const certificate = url.startsWith("/api/setup/certificate/");
    const cleanup = url === "/api/setup/confirm-cleanup";
    if (cleanup && !window.confirm(button.previousElementSibling.textContent +
        "\n已核对原列表并确认临时 MAC 不存在？仅更新本地记录，刷新页面将丢弃未保存的修改。")) return;
    const inspect = certificate && url.endsWith("/inspect");
    if (inspect) clearFingerprint();
    const body = cleanup ? listBody({log_id: button.dataset.logId, confirm: "yes"})
        : service || certificate ? setupBody(url, service)
        : source ? new URLSearchParams(new FormData(source)) : undefined;
    if (form?.id === "setup-form" && !button) body.delete("check_lists");
    if (url === "/setup/delete") body.set("confirm", "yes");
    const options = {method: "POST", body};
    const statusUrl = row && "/api/scenario/mac-list/" + row.dataset.rid + "/status";
    if (row) {
        options.headers = environmentHeaders();
        if (url === statusUrl) options.method = "GET";
        if (button.dataset.decision) {
            const action = row.dataset.currentAction;
            const decision = button.dataset.decision;
            const confirmation_id = button.closest("details").dataset.confirmationId;
            options.body = new URLSearchParams({action, decision, confirmation_id});
            if (action === "approve" && decision === "present") options.body.set("managed", "yes");
        }
    }
    const controls = Array.from(document.querySelectorAll(
        "button:enabled:not(#expand-panel), form input:enabled, form select:enabled"));
    controls.forEach(item => { item.disabled = true; });
    if (result) result.textContent = "";
    panel.replaceChildren(textNode("div", "log-placeholder", "正在处理…"));
    panel.scrollTop = 0;
    try {
        let reply, checking = url === statusUrl;
        try {
            reply = await sendRequest(url, options);
        } catch (error) {
            if (stale || !row || checking) throw error;
            // 原动作可能仍在执行。只读本地状态，绝不重发 POST。
            checking = true;
            panel.textContent = "未收到操作回执，正在查询本地状态…";
            reply = await sendRequest(statusUrl, {method: "GET", headers: options.headers});
        }
        if (stale) return;
        const {response, data} = reply;
        const state = row && updateRow(row, data?.data);
        if (checking && !state) offerStatusCheck(row, statusUrl);
        const success = response.ok && data?.success === true;
        const calls = Array.isArray(data?.api_calls) ? data.api_calls : [];
        panel.replaceChildren();
        addCalls(panel, calls);
        if (calls.length) focusPanel();
        if (checking) {
            panel.textContent = "仅查询本地状态，未重新发送操作。若仍在处理中，请稍后查询进度。";
        } else if (form?.id === "request-form") {
            panel.textContent = "此操作仅处理本地申请，不调用 Forescout API。";
        } else if (row) {
            const subject = "申请 #" + row.dataset.rid + " · " + row.dataset.list;
            panel.prepend(textNode("div", "log-time", subject + (state ? " · " + state : "")));
            if (!calls.some(call => call.message === data.message)) {
                panel.append(textNode("div", success ? "log-time" : "log-error", data.message));
            }
            if (calls.length && success) {
                panel.append(textNode("div", "log-message", "DEX 已确认列表操作。请在 Forescout 核对成员及策略命中情况，实际准入取决于现场策略。"));
            } else if (calls.length && url.endsWith("/revoke") && state === "已批准") {
                panel.append(textNode("div", "log-message", "撤销未获确认，本地保留已批准。请核对原列表成员和删除权限。"));
            }
        } else if (!calls.length) {
            panel.textContent = data.message || "未返回调用记录。";
        }
        if (service && calls.length) {
            const saved = data.data?.persisted === true;
            if (saved) {
                document.getElementById(service + "-summary").textContent =
                    "已配置 · " + data.data.summary + " " + data.data.tested_at;
            } else {
                panel.prepend(textNode("div", "log-time", "仅展示本次结果，未更新已保存配置的测试摘要。"));
            }
        }
        if (service === "dexapi" && data.data?.check_notice) {
            panel.append(textNode("div", "log-time", data.data.check_notice));
        }
        if (!success) {
            const reason = data?.message || "操作失败。";
            showResult(response.ok ? reason : "HTTP " + response.status + " " + reason, false);
        } else if (inspect) {
            showFingerprint(data.data);
            showResult(data.message, true);
        } else if (cleanup || certificate || new URL(url, location.href).pathname.startsWith("/setup/")) {
            stale = true;
            changes?.postMessage("changed");
            try {
                sessionStorage.setItem("fsc-setup-result", data.message || "配置已更新。");
            } catch {
                // 跳过跨页面提示，仍刷新当前环境。
            }
            location.replace("/setup");
        } else if (checking) {
            result.className = "form-result log-time";
            result.textContent = "申请 #" + row.dataset.rid + " · " + (state || "暂时无法核对状态");
        } else if (row) {
            showResult(data.message, true);
        } else if (form.id === "request-form") {
            showResult("申请已提交，编号 " + data.data.rid + "，待审批。尚未调用 Forescout API。", true);
            result.append(" ", adminLink("管理审批"));
        } else {
            showResult(data.message || "连接测试成功。", true);
            if (service === "dexapi" && body.get("check_lists") === "yes"
                && data.data.persisted && data.data.check_id) await checkLists(data.data, controls);
        }
    } catch (error) {
        if (stale) return;
        panel.replaceChildren();
        const reason = error.name === "AbortError" ? "请求超时。" : "无法获取有效响应。";
        showResult(reason + "请先核对结果，避免重复提交。", false);
        if (row) offerStatusCheck(row, statusUrl);
    } finally {
        if (!stale) {
            controls.forEach(item => { item.disabled = false; });
            if (panel.querySelector(".log-entry")) latest = Array.from(panel.childNodes);
        }
    }
}

if (form) {
    form.addEventListener("submit", event => {
        event.preventDefault();
        if (!form.querySelector('button[type="submit"]').disabled) runAction(form.action);
    });
    form.addEventListener("reset", () => {
        result.textContent = "";
        panel.replaceChildren();
        latest = [];
    });
    form.addEventListener("input", event => {
        result.textContent = "";
        const name = event.target.name;
        if (name === "server" || name.startsWith("dexapi_")) form.elements.check_lists.checked = false;
        // 地址或账号变化时，连尚未保存的输入密码也不带到新目标。
        if (name === "server" || name === "webapi_username") form.elements.webapi_password.value = "";
        if (name === "server" || name === "dexapi_username" || name === "dexapi_account") {
            form.elements.dexapi_password.value = "";
        }
        if (name === "server") {
            clearFingerprint();
            panel.replaceChildren();
            latest = [];
            const changed = event.target.value !== event.target.defaultValue;
            const saved = document.getElementById("saved-cert");
            if (saved) saved.hidden = changed;
            cert.querySelector("summary").textContent = changed && saved
                ? "HTTPS 证书 · 原指纹仅适用于原服务器"
                : "HTTPS 证书 · " + (saved ? "已固定证书" : "默认系统验证");
        }
    });
}

document.addEventListener("click", event => {
    const button = event.target.closest("button");
    if (button?.dataset.action) runAction(button.dataset.action, button);
    else if (button?.matches("[data-preview], [data-history]")) inspectCall(button);
});

// 读取候选后仍允许手填。只在用户选定后同步到原有 Property Tag 输入框。
function offerProperties(input, properties) {
    const group = input.closest(".form-group");
    group.querySelector("select")?.remove();
    input.hidden = false;
    input.required = input.name === "risk";
    if (!properties.length) return;
    const select = document.createElement("select");
    select.required = input.required;
    select.setAttribute("aria-label", group.querySelector("label").textContent);
    select.add(new Option(input.required ? "请选择风险属性" : "不映射", ""));
    for (const {tag, label} of properties) select.add(new Option(label + " · " + tag, tag));
    select.add(new Option("手动填写 Property Tag", "*"));
    select.value = input.value;
    if (select.selectedIndex < 0) select.value = "*";
    input.hidden = select.value !== "*";
    input.required = select.required && !input.hidden;
    select.addEventListener("input", () => {
        input.hidden = select.value !== "*";
        input.required = select.required && !input.hidden;
        if (input.hidden) input.value = select.value;
        else input.focus();
    });
    input.before(select);
}

function setupSecurityEvent(card) {
    const target = document.getElementById("event-form");
    const fields = target.elements;
    const config = document.getElementById("event-mapping");
    const tags = Array.from(config.querySelectorAll("input"));
    const confirm = document.getElementById("event-confirm");
    const locationHint = document.getElementById("event-location");
    const button = action => card.querySelector('[data-event="' + action + '"]');
    const web = card.dataset.web === "1", dex = card.dataset.dex === "1";
    const idle = panel.firstElementChild;
    let expected = "", pending = null, busy = false;

    function refresh() {
        const mac = fields.kind.value === "mac";
        const dirty = tags.some(input => input.value !== input.defaultValue);
        const ready = !dirty && config.elements.risk.value && fields.address.value.trim();
        fields.address.placeholder = mac ? "例如 02:00:00:00:00:01" : "IPv4 地址，例如 192.0.2.100";
        button("locate").hidden = !mac;
        button("locate").disabled = !web || !fields.address.value.trim();
        for (const key of ["source", "threat"]) {
            const input = fields[key];
            input.disabled = !config.elements[key].defaultValue;
            input.labels[0].querySelector("small").hidden = !input.disabled;
        }
        button("preview-update").disabled = button("preview-clear").disabled = !dex || !ready || (mac && !expected);
        button("query").disabled = !web || !ready;
        document.getElementById("event-actions").hidden = Boolean(pending);
        confirm.hidden = !pending;
        document.getElementById("event-hint").textContent = pending ? "" :
            dirty ? "请先保存修改后的属性配置。" :
            !config.elements.risk.value ? "请先在下方配置风险等级属性。" :
            mac && !expected ? "请先定位终端，再上报或清除风险。" :
            dex ? "上报与清除会先预览 XML，确认后才发送。" : "";
    }

    function reset(changeTarget) {
        pending = null;
        if (changeTarget) {
            expected = "";
            locationHint.textContent = "";
        }
        result.textContent = "";
        panel.replaceChildren(idle);
        refresh();
    }

    async function run(action) {
        if (busy || stale) return;
        if (action === "cancel") return reset(false);
        const preview = action.startsWith("preview-");
        const writing = action === "confirm";
        const mac = fields.kind.value === "mac";
        let body = new URLSearchParams();
        if (writing) {
            if (!pending) return;
            ({action, body} = pending);
            body.set("confirm", "yes");
        } else if (action === "mapping") {
            body = new URLSearchParams(new FormData(config));
        } else if (action !== "fields") {
            if (!fields.address.reportValidity()) return;
            body.set("kind", fields.kind.value);
            body.set("address", fields.address.value.trim());
            if (mac && action !== "locate") body.set("expected_ip", expected);
            if (action === "preview-update") {
                for (const key of ["level", "threat", "source"]) {
                    if (!fields[key].disabled) body.set(key, fields[key].value.trim());
                }
            }
        }
        if (mac && (action === "locate" || action === "query")) {
            expected = "";
            locationHint.textContent = "";
        }
        pending = null;
        busy = true;
        confirm.hidden = true;
        const enabled = card.querySelectorAll("input:enabled, select:enabled, button:enabled");
        enabled.forEach(item => { item.disabled = true; });
        result.textContent = "";
        panel.replaceChildren(textNode("div", "log-placeholder", preview ? "正在生成预览…" : "正在处理…"));
        const timeout = action === "clear" ? (mac ? 90000 : 65000) : mac && action === "update" ? 50000 : 30000;
        try {
            const {response, data} = await sendRequest("/api/scenario/security-event/" + action,
                {method: "POST", headers: environmentHeaders(), body}, timeout);
            if (stale) return;
            panel.replaceChildren();
            addCalls(panel, data.api_calls || []);
            if (!panel.childElementCount) panel.append(idle);
            panel.scrollTop = 0;
            if (!response.ok || !data.success) {
                if (mac && writing) {
                    expected = "";
                    locationHint.textContent = "";
                }
                showResult(data.message || "操作失败，请核对目标及配置。", false);
                return;
            }
            const info = data.data;
            if (preview) {
                const clear = action === "preview-clear";
                const scope = tags.filter(t => t.value && (clear || t.name === "risk" || body.get(t.name)));
                pending = {action: clear ? "clear" : "update", body};
                confirm.querySelector("strong").textContent = card.dataset.environment + " · " +
                    body.get("address") + (mac ? " → " + expected : "");
                confirm.querySelector("p").textContent = (clear ? "逐项清除" : "更新") + " " +
                    scope.map(t => t.value).join("、") + "。将真实调用 DEX，可能触发策略。";
                button("confirm").textContent = clear ? "确认清除" : "确认上报";
                button("confirm").className = clear ? "btn btn-danger" : "btn btn-primary";
            } else if (action === "mapping") {
                document.body.dataset.environmentVersion = info.version;
                for (const input of tags) input.defaultValue = input.value = info.mapping[input.name] || "";
                document.getElementById("event-config").open = false;
                changes?.postMessage("changed");
                showResult(data.message, true);
            } else if (action === "fields") {
                tags.forEach(input => offerProperties(input, info.properties));
                showResult(data.message, true);
            } else {
                if (mac && (action === "locate" || action === "query")) {
                    expected = info.ip;
                    locationHint.textContent = "已定位至 " + expected + "，写入前将再次核对。";
                }
                const risk = action === "query" && info.values?.[config.elements.risk.value];
                showResult(data.message + (risk ? " 当前风险等级为 " + risk + "。" : ""), true);
                focusPanel();
            }
        } catch {
            if (stale) return;
            panel.replaceChildren(idle);
            showResult(writing ? "未收到有效回执，请先核对终端属性，勿重复发送。" : "请求未完成，请核对配置。", false);
        } finally {
            busy = false;
            if (!stale) {
                enabled.forEach(item => { item.disabled = false; });
                refresh();
                if (pending) button("confirm").focus();
            }
        }
    }

    card.addEventListener("click", event => {
        const action = event.target.closest("[data-event]")?.dataset.event;
        if (action) run(action);
    });
    card.addEventListener("input", event => {
        if (stale || busy) return;
        const input = event.target;
        if (input.name === "kind") fields.address.value = "";
        reset(input.name === "kind" || input.name === "address" || input.form === config);
    });
    target.addEventListener("submit", event => event.preventDefault());
    config.addEventListener("submit", event => { event.preventDefault(); run("mapping"); });
    refresh();
}

const securityEvent = document.getElementById("security-event");
if (securityEvent) setupSecurityEvent(securityEvent);
