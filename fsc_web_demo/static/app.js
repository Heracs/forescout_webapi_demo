"use strict";

const panel = document.getElementById("log-panel");
const result = document.querySelector(".form-result");
const form = document.querySelector("#setup-form, #request-form");
const registrations = document.getElementById("registrations");
const inspector = document.getElementById("inspector");
const expand = document.getElementById("expand-panel");
let stale = false;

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
    document.getElementById("host-result")?.replaceChildren();
    panel.replaceChildren();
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
    const detail = call.path.startsWith("/api/hosts/") && !call.path.includes("?");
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
        copy.textContent = detail ? (response ? "复制查询摘要" : "复制脱敏路径") :
            response && call.fields ? "复制字段计数" : "复制脱敏正文";
        if (!response) {
            const headers = Object.entries(call.request_headers || {})
                .map(([name, text]) => name + ": " + text);
            if (headers.length) body.append(textNode("pre", "log-headers", headers.join("\n")));
        } else if (call.fields?.length) {
            body.append(fieldSearch(call.fields));
        }
        const label = response ? (detail ? "响应 · 脱敏 JSON，复制仅保留查询摘要" :
            call.api === "DEX" ? "响应 · 脱敏 STATUS 摘录，复制仅保留状态码" :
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
            // 大型终端回执保留全文，避免为每个 JSON 标记创建 DOM 节点。
            if (detail && shown.length > 128 * 1024) {
                code.classList.add("log-plain");
                code.textContent = shown;
            } else {
                for (const line of shown.split("\n")) code.append(highlight(line, xml));
            }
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

function renderCall(call, index, open) {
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
    row.open = open;
    return row;
}

function addCalls(target, calls, collapsed = false) {
    calls.forEach((call, index) => {
        try {
            const open = !collapsed && (index === calls.length - 1 || call.outcome !== "success");
            target.append(renderCall(call, index, open));
        } catch {
            target.append(textNode("div", "log-error", call.message + " 详情无法展示，请核对记录，勿重发。"));
        }
    });
}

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

async function previewSetup(button) {
    if (stale || button.disabled) return;
    const loading = textNode("div", "log-time", "正在生成预览…");
    panel.replaceChildren(loading);
    result.textContent = "";
    focusPanel();
    try {
        const url = "/api/preview/" + button.dataset.preview;
        const {response, data} = await sendRequest(url, {method: "GET", headers: environmentHeaders()});
        if (stale || !loading.isConnected) return;
        if (!response.ok || !data.success) {
            loading.className = "log-error";
            loading.textContent = data.message || "无法生成预览。";
            return;
        }
        loading.remove();
        addCalls(panel, data.api_calls);
    } catch {
        loading.textContent = "无法生成预览，请刷新后重试。";
    }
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

// 独立测试只提交所选 API 的账号。
function setupBody(service) {
    const body = new URLSearchParams();
    const fields = ["active_id", "active_version", "environment_id", "version", "server",
        service + "_username", service + "_password"];
    if (service === "dexapi") fields.push("dexapi_account");
    for (const name of fields) body.set(name, form.elements.namedItem(name).value);
    return body;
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

function adminLink() {
    const link = textNode("a", "", "查看登记管理");
    link.href = "/admin/mac-list/requests";
    return link;
}

function confirmAction(row, button) {
    if (button.dataset.action.endsWith("/status")) return true;
    const {list, mac, currentAction} = row.dataset;
    const target = [registrations.dataset.environmentName, list, mac].join(" · ");
    const decision = button.dataset.decision;
    if (!decision) {
        return window.confirm(target + "\n确认从该 Forescout 列表删除此 MAC？此操作可能影响设备准入。");
    }
    const present = decision === "present";
    const managed = present && currentAction === "approve" ? "且可由 Demo 管理和删除" : "";
    return window.confirm(target + "\n确认列表中" + (present ? "存在" : "不存在") +
        "此 MAC" + managed + "？仅更新本地记录。不确定请取消。");
}

function updateRow(row, data) {
    if (!row.isConnected || String(data?.request?.id) !== row.dataset.rid ||
        String(data.request.environment_id) !== document.body.dataset.environmentId) return;
    if (data.status === "revoked" || data.status === "api_failed") {
        row.remove();
        registrations.querySelector(".empty-requests").hidden = !!registrations.querySelector("tr");
        return data.status === "revoked" ? "已删除" : "登记失败";
    }
    // 只替换当前登记行，回执始终按纯文本展示。
    const doc = new DOMParser().parseFromString("<table>" + data.row_html + "</table>", "text/html");
    const next = doc.querySelector("tr");
    if (next?.dataset.rid !== row.dataset.rid) return;
    row.replaceWith(next);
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
    box.open = true;
    form.elements.server.readOnly = true;
    const env = document.getElementById("active-environment");
    env.cells[1].textContent = "当前 · 待清理";
    env.querySelector('[data-action="/setup/delete"]')?.remove();
}

function showListChecks(checks, controls) {
    const scenes = {"Demo-Employee": "员工设备登记", "Demo-Supplier": "供应商设备登记",
        "Demo-IoT": "IoT 设备登记", "Demo-Exception": "例外准入登记"};
    const issues = checks.filter(check => check.status !== "available");
    const summary = "DEX 认证通过，" + (checks.length - issues.length) + "/" + checks.length + " 个演示列表可用。";
    const box = textNode("div", issues.length ? "warning-box" : "log-success", summary);
    for (const {list_name, message, cleanup} of issues) {
        box.append(textNode("p", "", list_name + " · " + message + "可能影响「" + scenes[list_name] + "」。"));
        if (cleanup) {
            box.append(textNode("code", "", "临时 MAC " + cleanup.mac));
            if (cleanup.id) addCleanup(cleanup, controls);
        }
    }
    panel.prepend(box);
}

async function runAction(url, button) {
    if (stale || button?.disabled) return;
    if (button?.dataset.confirm && !window.confirm(button.dataset.confirm)) return;
    const row = button?.closest("tr[data-rid]");
    if (row && !confirmAction(row, button)) return;
    const source = button ? button.form : form;
    const service = button?.dataset.service;
    const cleanup = url === "/api/setup/confirm-cleanup";
    if (cleanup && !window.confirm(button.previousElementSibling.textContent +
        "\n已核对原列表并确认临时 MAC 不存在？仅更新本地记录，刷新页面将丢弃未保存的修改。")) return;
    const body = cleanup ? listBody({log_id: button.dataset.logId, confirm: "yes"})
        : service ? setupBody(service)
        : source ? new URLSearchParams(new FormData(source)) : undefined;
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
    const testingDex = service === "dexapi";
    const registering = form?.id === "request-form";
    panel.replaceChildren(textNode("div", "log-placeholder",
        testingDex ? "正在验证 DEX 并检查四个演示列表，请勿重复提交。" : "正在处理…"));
    panel.scrollTop = 0;
    try {
        let reply, checking = url === statusUrl;
        try {
            // DEX 认证 10 秒，四个列表各有添加和删除两次请求，每次最多 20 秒。
            reply = await sendRequest(url, options, testingDex ? 190000 : undefined);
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
        addCalls(panel, calls, testingDex && success);
        if (checking) {
            panel.textContent = "仅查询本地状态，未重新发送操作。若仍在处理中，请稍后查询进度。";
        } else if ((registering || row) && calls.length) {
            const target = data.data.request;
            const subject = target.mac_normalized + " · " + target.list_name;
            panel.prepend(textNode("div", "log-time", subject + (state ? " · " + state : "")));
        } else if (!calls.length) {
            panel.textContent = data.message || "未返回调用记录。";
        }
        if (service && data.data?.persisted) {
            document.getElementById(service + "-summary").textContent =
                "已配置 · " + data.data.summary + " " + data.data.tested_at;
        }
        if (!success) {
            const reason = data?.message || "操作失败。";
            showResult(response.ok ? reason : "HTTP " + response.status + " " + reason, false);
            if (registering && (response.status === 409 || ["unknown", "processing"].includes(data.data?.status))) {
                result.append(" ", adminLink());
            }
        } else if (cleanup || new URL(url, location.href).pathname.startsWith("/setup/")) {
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
            result.textContent = row.dataset.mac + " · " + (state || "暂时无法核对状态");
        } else if (row) {
            showResult(data.message, true);
        } else if (registering) {
            const target = data.data.request;
            showResult(target.mac_normalized + " 已登记到 " + target.list_name + "。", true);
            result.append(" ", adminLink());
        } else if (testingDex && data.data.checks) {
            showListChecks(data.data.checks, controls);
        } else {
            showResult(data.message || "连接测试成功。", true);
        }
        if (calls.length) focusPanel();
    } catch (error) {
        if (stale) return;
        panel.replaceChildren();
        const reason = error.name === "AbortError" ? "请求超时。" : "无法获取有效响应。";
        showResult(reason + (testingDex ? "请先在 Forescout 核对临时 MAC，勿重复测试。" :
            "请先核对结果，避免重复提交。"), false);
        if (registering) result.append(" ", adminLink());
        if (row) offerStatusCheck(row, statusUrl);
    } finally {
        if (!stale) {
            controls.forEach(item => { item.disabled = false; });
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
    });
    form.addEventListener("input", event => {
        result.textContent = "";
        const name = event.target.name;
        // 地址或账号变化时，连尚未保存的输入密码也不带到新目标。
        if (name === "server" || name === "webapi_username") form.elements.webapi_password.value = "";
        if (name === "server" || name === "dexapi_username" || name === "dexapi_account") {
            form.elements.dexapi_password.value = "";
        }
        if (name === "server") panel.replaceChildren();
    });
}

document.addEventListener("click", event => {
    const button = event.target.closest("button");
    if (button?.dataset.action) runAction(button.dataset.action, button);
    else if (button?.dataset.preview) previewSetup(button);
});

// 已匹配的 Tag 直接选中，也可切换为手填。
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
    const ipHint = fields.address.placeholder;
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
        fields.address.placeholder = mac ? "例如 02:00:00:00:00:01" : ipHint;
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
            dirty ? "请在下方确认属性映射。" :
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
        } else if (action === "fields") {
            if (tags.every(input => !input.defaultValue && !input.value)) body.set("auto", "yes");
        } else {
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
        const loading = action === "fields" ? "正在读取 Forescout 属性…" : preview ? "正在生成预览…" : "正在处理…";
        panel.replaceChildren(textNode("div", "log-placeholder", loading));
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
            } else if (action === "mapping" || action === "fields") {
                for (const input of tags) {
                    if (info.mapping) input.defaultValue = input.value = info.mapping[input.name] || "";
                    else if (!config.elements.risk.defaultValue && !input.value) input.value = info.suggested?.[input.name] || "";
                    if (info.properties) offerProperties(input, info.properties);
                }
                if (info.mapping) {
                    document.body.dataset.environmentVersion = info.version;
                    document.getElementById("event-config").open = false;
                    changes?.postMessage("changed");
                }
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
    if (web && !config.elements.risk.defaultValue) run("fields");
}

const securityEvent = document.getElementById("security-event");
if (securityEvent) setupSecurityEvent(securityEvent);

// 终端查询只读本次脱敏 JSON。单值字段和多值字段的每条记录各自带有采集时间。
function hostValue(item) {
    if (Array.isArray(item)) return item.map(hostValue);
    return item && typeof item === "object" && "value" in item ? item.value : item;
}

function hostDetails(label, count, render) {
    const details = textNode("details", "host-details", "");
    const title = textNode("summary", "", label);
    title.append(textNode("span", "", count + " 项"));
    details.append(title);
    details.addEventListener("toggle", () => {
        if (details.open && details.childElementCount === 1) render(details);
    });
    return details;
}

function hostFields(box, entries) {
    const search = textNode("div", "field-search", "");
    const input = textNode("input", "", "");
    input.type = "search";
    input.placeholder = "搜索属性名称或属性值";
    input.setAttribute("aria-label", input.placeholder);
    const count = textNode("span", "", "");
    const list = textNode("dl", "host-fields", "");
    const rows = entries.map(([name, value]) => {
        const row = textNode("div", "", "");
        const cell = textNode("dd", "", "");
        const complex = value && typeof value === "object";
        const text = complex ? JSON.stringify(value, null, 2) : String(value ?? "");
        if (complex || text.length > 160) {
            const detail = textNode("details", "", "");
            const title = Array.isArray(value) ? value.length + " 条记录" : "查看详情";
            detail.append(textNode("summary", "", title), textNode("pre", "", text));
            cell.append(detail);
        } else cell.textContent = text || "—";
        row.append(textNode("dt", "", name), cell);
        list.append(row);
        return {row, key: (name + " " + text).toLowerCase()};
    });
    const filter = () => {
        const term = input.value.trim().toLowerCase();
        let hits = 0;
        for (const {row, key} of rows) {
            row.hidden = !key.includes(term);
            if (!row.hidden) hits++;
        }
        count.textContent = hits ? hits + " / " + entries.length + " 项" : "未找到匹配属性";
    };
    input.addEventListener("input", filter);
    filter();
    search.append(input, count);
    box.append(search, list);
}

function renderHost(box, host, tags) {
    const entries = Object.entries(host.fields || {}).map(([key, field]) => [key, hostValue(field)]);
    const f = Object.fromEntries(entries);
    const scalar = value => typeof value === "string" ? value.trim() :
        typeof value === "number" || typeof value === "boolean" ? String(value) : "";
    const state = (value, yes, no) => {
        const flag = scalar(value).toLowerCase();
        return flag === "true" ? yes : flag === "false" ? no : "";
    };
    const leaf = value => scalar(value).split("/").filter(Boolean).pop();
    const os = f.os_details_classification || {};
    const rawMac = scalar(host.mac);
    const mac = /^[0-9a-f]{12}$/i.test(rawMac) ? rawMac.match(/../g).join(":").toUpperCase() : rawMac;
    const name = scalar(f.nbthost) || scalar(f.krb_hostname) || scalar(f.hostname);
    const heading = textNode("div", "host-heading", "");
    heading.append(textNode("h2", "", name || "终端概要"));
    const online = state(f.online, "在线", "离线");
    if (online) heading.append(textNode("span", online === "在线" ? "status-approved" : "", online));
    box.append(heading);
    const platform = [scalar(os.flavor) || leaf(f.os_classification), scalar(os.arch),
        leaf(f.vendor_classification) || scalar(f.manufacturer_classification)].filter(Boolean);
    if (platform.length) box.append(textNode("p", "host-platform", platform.join(" · ")));
    const addresses = textNode("div", "host-addresses", "");
    for (const addr of [scalar(host.ip), mac]) if (addr) addresses.append(textNode("code", "", addr));
    box.append(addresses);

    function group(title, pairs) {
        const list = textNode("dl", "host-group", "");
        for (const [label, value] of pairs) {
            if (!scalar(value)) continue;
            const cell = textNode("dd", "", scalar(value));
            if (label === "风险等级") cell.replaceChildren(textNode("strong",
                cell.textContent === "HIGH" ? "log-status-err" : "log-preview", cell.textContent));
            list.append(textNode("dt", "", label), cell);
        }
        if (list.childElementCount) box.append(textNode("h3", "", title), list);
    }
    const risk = key => tags[key] && f["fsapi_" + tags[key]];
    group("安全风险", [["风险等级", risk("risk")], ["威胁类型", risk("threat")], ["事件来源", risk("source")]]);
    group("终端信息", [["设备分类", leaf(f.prim_classification)], ["设备型号", f.dpl_model_classification],
        ["登录用户", f.user], ["所属域", f.nbtdomain], ["登录状态", state(f.is_logged_in, "已登录", "未登录")],
        ["合规状态", f.compliance_state], ["网卡厂商", f.vendor], ["系统版本", os.version], ["构建版本", os.build]]);
    const adapters = Array.isArray(f.composite_network_adapters) ? f.composite_network_adapters : [];
    const names = adapters.map(item => scalar(item?.adapter_device_name)).filter(Boolean);
    group("网络接入信息", [["网络适配器", names.join("、")], ["接入交换机", f.sw_ip], ["交换机名称", f.sw_hostname],
        ["接入端口", scalar(f.sw_port_desc) || f.sw_port], ["VLAN", scalar(f.sw_port_vlan) || f.vlan],
        ["VLAN 名称", f.sw_port_vlan_name],
        ["无线 SSID", f.wifi_ssid], ["无线 AP", f.wifi_ap_name]]);

    for (const [key, label] of [["comp_application", "已安装应用程序"], ["process_no_ext", "正在运行的进程"],
        ["service", "正在运行的服务"], ["service_installed", "已安装的服务"], ["openports", "开放端口"],
        ["in-group", "所属终端组"]]) {
        const values = f[key];
        if (!Array.isArray(values) || !values.length) continue;
        box.append(hostDetails(label, values.length, section => {
            const lines = values.map(item => item?.app_name ? [item.app_name, item.app_version].filter(Boolean).join(" · ")
                : scalar(item) || JSON.stringify(item));
            section.append(textNode("pre", "", lines.join("\n")));
        }));
    }
    if (entries.length) box.append(hostDetails("全部终端属性", entries.length, section => hostFields(section, entries)));
}

function setupHostQuery(query) {
    const address = query.elements.address;
    const submit = query.querySelector("button");
    const box = document.getElementById("host-result");
    const idle = panel.firstElementChild;
    function reset() {
        if (stale) return;
        submit.disabled = false;
        result.textContent = "";
        box.replaceChildren();
        panel.replaceChildren(idle);
    }
    address.addEventListener("input", reset);
    query.addEventListener("submit", async event => {
        event.preventDefault();
        if (stale || submit.disabled) return;
        reset();
        const loading = textNode("div", "log-time", "正在查询终端…");
        panel.replaceChildren(loading);
        submit.disabled = true;
        try {
            const body = new URLSearchParams({address: address.value.trim()});
            const {response, data} = await sendRequest(query.action,
                {method: "POST", headers: environmentHeaders(), body});
            if (stale || !loading.isConnected) return;
            submit.disabled = false;
            const calls = data.api_calls || [];
            if (response.ok && data.success) {
                const {host} = JSON.parse(calls[calls.length - 1].response);
                renderHost(box, host, data.data.tags);
            } else showResult(data.message || "终端查询失败。", false);
            panel.replaceChildren();
            addCalls(panel, calls);
            if (!calls.length) panel.append(idle);
            panel.scrollTop = 0;
        } catch (error) {
            if (stale || !loading.isConnected) return;
            reset();
            showResult(error.name === "AbortError" ? "查询超时，请检查服务器连接。" : "未收到有效的终端查询结果。", false);
        }
    });
}

const hostQuery = document.getElementById("host-query-form");
if (hostQuery) setupHostQuery(hostQuery);
