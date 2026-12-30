"use strict";

const messages = JSON.parse(document.getElementById("i18n").textContent);
function t(key, values = {}) {
    return messages[key].replace(/\{(\w+)\}/g, (_, name) => values[name]);
}

const language = document.getElementById("language-select");
// 切换语言只刷新当前页面，不重复发起安全事件页的属性匹配。
const languageChanged = history.state?.languageChanged;
if (languageChanged) history.replaceState({...history.state, languageChanged: false}, "");
language.addEventListener("change", () => {
    if (language.disabled) return;
    document.cookie = "fsc_lang=" + language.value + "; Path=/; Max-Age=31536000; SameSite=Lax";
    history.replaceState({...history.state, languageChanged: true}, "");
    location.reload();
});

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
    document.getElementById("network-segments")?.remove();
    document.getElementById("policy-form")?.remove();
    panel.replaceChildren();
    const notice = textNode("a", "badge badge-warn", t("js.env.changed"));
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
    input.placeholder = t("js.fields.placeholder");
    input.setAttribute("aria-label", t("js.fields.search"));
    const count = textNode("span", "", "");
    const list = textNode("ul", "field-list", "");
    const filter = () => {
        const needle = input.value.trim().toLowerCase();
        const matches = names.filter(name => name.toLowerCase().includes(needle));
        count.textContent = t("js.fields.count", {matched: matches.length, total: names.length})
            + (matches.length > 100 ? " · " + t("js.fields.first100") : "");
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
        button.textContent = t("js.copy.done");
    } catch {
        if (!target.isConnected || stale) return;
        const area = textNode("textarea", "copy-fallback", value);
        area.readOnly = true;
        area.setAttribute("aria-label", t("js.copy.manualLabel"));
        button.textContent = t("js.copy.manual");
        target.querySelector(".copy-fallback")?.remove();
        target.prepend(area);
        area.select();
    }
}

function renderBody(call) {
    const box = textNode("div", "log-body", "");
    const tabs = textNode("div", "log-tabs", "");
    const body = textNode("div", "", "");
    const segments = call.path.startsWith("/adminapi/segments");
    const detail = segments || call.path === "/api/policies" || call.path.startsWith("/api/hosts?") ||
        (call.path.startsWith("/api/hosts/") && !call.path.includes("?"));
    let response = call.outcome !== "preview" && Boolean(call.response) &&
        (call.api !== "DEX" || call.outcome !== "success");
    let raw = false;
    const sides = switchGroup([t("js.tabs.request"), t("js.tabs.response")], index => { response = !!index; draw(); });
    const modes = switchGroup([t("js.tabs.pretty"), t("js.tabs.raw")], index => { raw = !!index; draw(); });
    const copy = tool(t("js.copy.body"), () => {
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
        copy.textContent = detail ? (response ? t("js.copy.summary") : t("js.copy.path")) :
            response && call.fields ? t("js.copy.count") : t("js.copy.body");
        if (!response) {
            const headers = Object.entries(call.request_headers || {})
                .map(([name, text]) => name + ": " + text);
            // 实际的授权头只在服务端发出，这里展示调用格式。
            if (segments) headers.push("Authorization: Bearer ********");
            if (headers.length) body.append(textNode("pre", "log-headers", headers.join("\n")));
        } else if (call.fields?.length) {
            body.append(fieldSearch(call.fields));
        }
        const label = response ? (segments ? t("js.segments.response") : detail ? t("js.log.host") :
            call.api === "DEX" ? t("js.log.dex") :
            call.fields ? t("js.log.fields") : t("js.log.response"))
            : t("js.log.request");
        body.append(textNode("div", "log-meta", label));
        if (!value) {
            body.append(textNode("div", "log-message", response ? t("js.log.emptyResponse") : t("js.log.emptyRequest")));
        } else {
            let shown = value;
            if (!raw) {
                try {
                    shown = response && call.pretty_response ? call.pretty_response : pretty(value);
                } catch {
                    raw = true;
                    body.append(textNode("div", "log-time", t("js.log.formatFailed")));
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
    const outcomes = {success: t("js.log.success"), failed: t("js.log.failed"), not_executed: t("js.log.skipped"), unknown: t("js.log.unknown"), preview: t("js.log.preview")};
    const style = preview ? "log-preview" : call.outcome === "success" ? "log-status-ok" : "log-status-err";
    row.dataset.outcome = call.outcome;
    top.append(textNode("strong", "log-title", [index + 1, call.api, call.step].join(" · ")),
        textNode("span", style, outcomes[call.outcome] || t("js.log.verify")),
        textNode("div", "log-url", call.method + " " + call.path));
    if (!preview) {
        const info = [];
        if (call.http_status != null) info.push("HTTP " + call.http_status);
        else info.push(call.sent ? t("js.log.noResponse") : t("js.log.notSent"));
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
            target.append(textNode("div", "log-error", call.message + " " + t("js.log.detailFailed")));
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
    const loading = textNode("div", "log-time", t("js.log.loadingPreview"));
    panel.replaceChildren(loading);
    result.textContent = "";
    focusPanel();
    try {
        const url = "/api/preview/" + button.dataset.preview;
        const {response, data} = await sendRequest(url, {method: "GET", headers: environmentHeaders()});
        if (stale || !loading.isConnected) return;
        if (!response.ok || !data.success) {
            loading.className = "log-error";
            loading.textContent = data.message || t("js.log.noPreview");
            return;
        }
        loading.remove();
        addCalls(panel, data.api_calls);
    } catch {
        loading.textContent = t("js.log.refreshPreview");
    }
}

function setExpanded(open) {
    inspector.classList.toggle("is-expanded", open);
    expand.setAttribute("aria-expanded", String(open));
    expand.textContent = open ? t("js.log.restore") : t("js.log.expand");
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
    const link = textNode("a", "", t("js.mac.manage"));
    link.href = "/admin/mac-list/requests";
    return link;
}

function confirmAction(row, button) {
    if (button.dataset.action.endsWith("/status")) return true;
    const {list, mac, currentAction} = row.dataset;
    const target = [registrations.dataset.environmentName, list, mac].join(" · ");
    const decision = button.dataset.decision;
    const question = !decision ? t("js.mac.remove") : decision !== "present" ? t("js.mac.absent") :
        currentAction === "approve" ? t("js.mac.managed") : t("js.mac.present");
    return window.confirm(target + "\n" + question);
}

function updateRow(row, data) {
    if (!row.isConnected || String(data?.request?.id) !== row.dataset.rid ||
        String(data.request.environment_id) !== document.body.dataset.environmentId) return;
    if (data.status === "revoked" || data.status === "api_failed") {
        row.remove();
        registrations.querySelector(".empty-requests").hidden = !!registrations.querySelector("tr");
        return data.status === "revoked" ? t("js.mac.removed") : t("js.mac.failed");
    }
    // 只替换当前登记行，回执始终按纯文本展示。
    const doc = new DOMParser().parseFromString("<table>" + data.row_html + "</table>", "text/html");
    const next = doc.querySelector("tr");
    if (next?.dataset.rid !== row.dataset.rid) return;
    row.replaceWith(next);
    return next.querySelector('span[class^="status-"]').textContent;
}

function offerStatusCheck(row, statusUrl) {
    const check = textNode("button", "btn btn-gray", t("js.mac.check"));
    check.dataset.action = statusUrl;
    row.querySelector(".row-actions").replaceChildren(check);
}

let pendingRequests = 0;
async function sendRequest(url, options, timeoutMs = 30000) {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), timeoutMs);
    const headers = {...options.headers, "X-Demo-Language": document.documentElement.lang};
    pendingRequests++;
    language.disabled = true;
    try {
        const response = await fetch(url, {...options, headers, signal: controller.signal});
        return {response, data: await response.json()};
    } finally {
        clearTimeout(timeout);
        language.disabled = --pendingRequests > 0;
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
    const button = textNode("button", "btn btn-gray", t("js.setup.cleanup"));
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
    env.cells[1].textContent = t("js.setup.cleanupPending");
    env.querySelector('[data-action="/setup/delete"]')?.remove();
}

function showListChecks(checks, controls) {
    const scenes = {"Demo-Employee": t("js.setup.employee"), "Demo-Supplier": t("js.setup.supplier"),
        "Demo-IoT": t("js.setup.iot"), "Demo-Exception": t("js.setup.exception")};
    const issues = checks.filter(check => check.status !== "available");
    const summary = t("js.setup.summary", {available: checks.length - issues.length, total: checks.length});
    const box = textNode("div", issues.length ? "warning-box" : "log-success", summary);
    for (const {list_name, message, cleanup} of issues) {
        box.append(textNode("p", "", list_name + " · " + message + " " + t("js.setup.impact", {scene: scenes[list_name]})));
        if (cleanup) {
            box.append(textNode("code", "", t("js.setup.temporary", {mac: cleanup.mac})));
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
        "\n" + t("js.setup.confirmCleanup"))) return;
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
        testingDex ? t("js.setup.testing") : t("js.common.processing")));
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
            panel.textContent = t("js.mac.checking");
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
            panel.textContent = t("js.mac.statusOnly");
        } else if ((registering || row) && calls.length) {
            const target = data.data.request;
            const subject = target.mac_normalized + " · " + target.list_name;
            panel.prepend(textNode("div", "log-time", subject + (state ? " · " + state : "")));
        } else if (!calls.length) {
            panel.textContent = data.message || t("js.log.noCalls");
        }
        if (service && data.data?.persisted) {
            document.getElementById(service + "-summary").textContent =
                t("js.setup.configured", {summary: data.data.summary, time: data.data.tested_at});
        }
        if (!success) {
            const reason = data?.message || t("js.common.failed");
            showResult(response.ok ? reason : "HTTP " + response.status + " " + reason, false);
            if (registering && (response.status === 409 || ["unknown", "processing"].includes(data.data?.status))) {
                result.append(" ", adminLink());
            }
        } else if (cleanup || new URL(url, location.href).pathname.startsWith("/setup/")) {
            stale = true;
            changes?.postMessage("changed");
            try {
                sessionStorage.setItem("fsc-setup-result", data.message || t("js.setup.updated"));
            } catch {
                // 跳过跨页面提示，仍刷新当前环境。
            }
            location.replace("/setup");
        } else if (checking) {
            result.className = "form-result log-time";
            result.textContent = row.dataset.mac + " · " + (state || t("js.mac.unavailable"));
        } else if (row) {
            showResult(data.message, true);
        } else if (registering) {
            const target = data.data.request;
            showResult(t("js.mac.registered", {mac: target.mac_normalized, list: target.list_name}), true);
            result.append(" ", adminLink());
        } else if (testingDex && data.data.checks) {
            showListChecks(data.data.checks, controls);
        } else {
            showResult(data.message || t("js.setup.connected"), true);
        }
        if (calls.length) focusPanel();
    } catch (error) {
        if (stale) return;
        panel.replaceChildren();
        const reason = error.name === "AbortError" ? t("js.common.timeout") : t("js.common.invalid");
        showResult(reason + " " + (testingDex ? t("js.setup.checkCleanup") :
            t("js.common.checkResult")), false);
        if (registering) result.append(" ", adminLink());
        if (row) offerStatusCheck(row, statusUrl);
    } finally {
        if (!stale) {
            controls.forEach(item => { item.disabled = false; });
        }
    }
}

if (form) {
    const guide = panel.firstElementChild;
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
        if (form.id === "setup-form" && name !== "name") {
            panel.replaceChildren(guide);
            for (const service of ["webapi", "dexapi", "adminapi"]) {
                if (name === "server" || name.startsWith(service + "_")) {
                    // 切换服务器或账号时不带入之前输入的密码。
                    if (name !== service + "_password") form.elements[service + "_password"].value = "";
                    document.getElementById(service + "-summary").textContent = "";
                }
            }
        }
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
    select.add(new Option(input.required ? t("js.event.selectRisk") : t("js.event.unmapped"), ""));
    for (const {tag, label} of properties) select.add(new Option(label + " · " + tag, tag));
    select.add(new Option(t("js.event.manual"), "*"));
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
        fields.address.placeholder = mac ? t("js.event.mac") : ipHint;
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
            dirty ? t("js.event.confirmMapping") :
            !config.elements.risk.value ? t("js.event.mapRisk") :
            mac && !expected ? t("js.event.locate") :
            dex ? t("js.event.preview") : "";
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
        const loading = action === "fields" ? t("js.event.loading") : preview ? t("js.log.loadingPreview") : t("js.common.processing");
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
                showResult(data.message || t("js.event.failed"), false);
                return;
            }
            const info = data.data;
            if (preview) {
                const clear = action === "preview-clear";
                const scope = tags.filter(t => t.value && (clear || t.name === "risk" || body.get(t.name)));
                pending = {action: clear ? "clear" : "update", body};
                confirm.querySelector("strong").textContent = card.dataset.environment + " · " +
                    body.get("address") + (mac ? " → " + expected : "");
                const names = scope.map(input => input.value).join(t("js.separator"));
                confirm.querySelector("p").textContent = clear ? t("js.event.clearScope", {names}) :
                    t("js.event.updateScope", {names});
                button("confirm").textContent = clear ? t("js.event.clear") : t("js.event.report");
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
                    locationHint.textContent = t("js.event.located", {ip: expected});
                }
                const risk = action === "query" && info.values?.[config.elements.risk.value];
                showResult(data.message + (risk ? " " + t("js.event.risk", {risk}) : ""), true);
                focusPanel();
            }
        } catch {
            if (stale) return;
            panel.replaceChildren(idle);
            showResult(writing ? t("js.event.noResponse") : t("js.event.incomplete"), false);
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
    if (!languageChanged && web && !config.elements.risk.defaultValue) run("fields");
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
    title.append(textNode("span", "", count === 1 ? t("js.host.item") : t("js.host.items", {count})));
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
    input.placeholder = t("js.host.search");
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
            const title = Array.isArray(value) ? (value.length === 1 ?
                t("js.host.record") : t("js.host.records", {count: value.length})) : t("js.host.details");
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
        count.textContent = hits ? t("js.host.count", {matched: hits, total: entries.length}) : t("js.host.noMatch");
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
    heading.append(textNode("h2", "", name || t("js.host.summary")));
    const online = state(f.online, t("js.host.online"), t("js.host.offline"));
    if (online) heading.append(textNode("span", scalar(f.online).toLowerCase() === "true" ? "status-approved" : "", online));
    box.append(heading);
    const platform = [scalar(os.flavor) || leaf(f.os_classification), scalar(os.arch),
        leaf(f.vendor_classification) || scalar(f.manufacturer_classification)].filter(Boolean);
    if (platform.length) box.append(textNode("p", "host-platform", platform.join(" · ")));
    const addresses = textNode("div", "host-addresses", "");
    for (const addr of [scalar(host.ip), mac]) if (addr) addresses.append(textNode("code", "", addr));
    box.append(addresses);

    function group(title, pairs) {
        const list = textNode("dl", "host-group", "");
        for (const [label, value, isRisk] of pairs) {
            if (!scalar(value)) continue;
            const cell = textNode("dd", "", scalar(value));
            if (isRisk) cell.replaceChildren(textNode("strong",
                cell.textContent === "HIGH" ? "log-status-err" : "log-preview", cell.textContent));
            list.append(textNode("dt", "", label), cell);
        }
        if (list.childElementCount) box.append(textNode("h3", "", title), list);
    }
    const risk = key => tags[key] && f["fsapi_" + tags[key]];
    group(t("js.host.risk"), [[t("js.host.level"), risk("risk"), true], [t("js.host.threat"), risk("threat")], [t("js.host.source"), risk("source")]]);
    group(t("js.host.info"), [[t("js.host.function"), leaf(f.prim_classification)], [t("js.host.model"), f.dpl_model_classification],
        [t("js.host.user"), f.user], [t("js.host.domain"), f.nbtdomain], [t("js.host.login"), state(f.is_logged_in, t("js.host.loggedIn"), t("js.host.loggedOut"))],
        [t("js.host.compliance"), f.compliance_state], [t("js.host.vendor"), f.vendor], [t("js.host.version"), os.version], [t("js.host.build"), os.build]]);
    const adapters = Array.isArray(f.composite_network_adapters) ? f.composite_network_adapters : [];
    const names = adapters.map(item => scalar(item?.adapter_device_name)).filter(Boolean);
    group(t("js.host.network"), [[t("js.host.adapters"), names.join(t("js.separator"))], [t("js.host.switch"), f.sw_ip], [t("js.host.switchName"), f.sw_hostname],
        [t("js.host.port"), scalar(f.sw_port_desc) || f.sw_port], ["VLAN", scalar(f.sw_port_vlan) || f.vlan],
        [t("js.host.vlanName"), f.sw_port_vlan_name],
        [t("js.host.ssid"), f.wifi_ssid], [t("js.host.ap"), f.wifi_ap_name]]);

    for (const [key, label] of [["comp_application", t("js.host.apps")], ["process_no_ext", t("js.host.processes")],
        ["service", t("js.host.services")], ["service_installed", t("js.host.installed")], ["openports", t("js.host.ports")],
        ["in-group", t("js.host.groups")]]) {
        const values = f[key];
        if (!Array.isArray(values) || !values.length) continue;
        box.append(hostDetails(label, values.length, section => {
            const lines = values.map(item => item?.app_name ? [item.app_name, item.app_version].filter(Boolean).join(" · ")
                : scalar(item) || JSON.stringify(item));
            section.append(textNode("pre", "", lines.join("\n")));
        }));
    }
    if (entries.length) box.append(hostDetails(t("js.host.all"), entries.length, section => hostFields(section, entries)));
}

function hostList(hosts, inspect) {
    if (!hosts.length) return textNode("p", "form-result log-time", t("js.host.none"));
    const table = textNode("table", "host-list", "");
    table.createCaption().textContent = t("js.host.returned", {count: hosts.length});
    const header = table.createTHead().insertRow();
    for (const label of ["IP", "MAC", t("js.host.open")]) header.append(textNode("th", "", label));
    const rows = table.createTBody();
    for (const {ip, mac, address} of hosts) {
        const row = rows.insertRow();
        row.insertCell().textContent = ip || "—";
        row.insertCell().textContent = mac || "—";
        const action = row.insertCell();
        if (address) action.append(tool(t("js.host.open"), event => {
            const target = {address};
            if (ip && mac) target.expected_mac = mac;
            inspect(target, event.currentTarget);
        }));
        else action.textContent = "—";
    }
    return table;
}

function setupHostQuery(query) {
    const classify = document.getElementById("classification-form");
    const byPolicy = document.getElementById("policy-form");
    const {filter, policy, rule} = byPolicy.elements;
    const refresh = byPolicy.querySelector("[data-catalog]");
    let policies = null;
    const tabs = document.querySelectorAll("#query-tabs button");
    const box = document.getElementById("host-result");
    const idle = panel.firstElementChild;
    let current = query;

    function reset() {
        if (stale) return;
        current.querySelector('[type="submit"]').disabled = current === byPolicy && !policy.value;
        result.textContent = "";
        box.replaceChildren();
        panel.replaceChildren(idle);
    }

    function activate(id) {
        if (stale) return;
        for (const tab of tabs) {
            const section = document.getElementById(tab.getAttribute("aria-controls"));
            const active = section.id === id;
            tab.classList.toggle("active", active);
            tab.setAttribute("aria-pressed", String(active));
            section.hidden = !active;
            if (active) current = section;
        }
        history.replaceState({...history.state, hostMode: id}, "");
        reset();
        if (current === byPolicy && !policies) loadPolicies();
    }
    for (const tab of tabs) {
        const id = tab.getAttribute("aria-controls");
        tab.addEventListener("click", () => { if (id !== current.id) activate(id); });
        if (history.state?.hostMode === id) activate(id);
    }

    function displayCalls(calls) {
        panel.replaceChildren();
        addCalls(panel, calls);
        if (!calls.length) panel.append(idle);
        panel.scrollTop = 0;
    }

    async function run(url, body, display, message = t("js.host.loading")) {
        if (stale) return;
        reset();
        const loading = textNode("div", "log-time", message);
        panel.replaceChildren(loading);
        const submit = current.querySelector('[type="submit"]');
        submit.disabled = true;
        try {
            const {response, data} = await sendRequest(url, {method: "POST", headers: environmentHeaders(), body});
            // Any edit or tab change detaches this request's loading indicator.
            if (stale || !loading.isConnected) return;
            submit.disabled = current === byPolicy && !policy.value;
            const calls = data.api_calls || [];
            if (response.ok && data.success) display(data.data, calls);
            else showResult(data.message || t("js.host.failed"), false);
            displayCalls(calls);
        } catch (error) {
            if (stale || !loading.isConnected) return;
            reset();
            showResult(error.name === "AbortError" ? t("js.host.timeout") : t("js.host.invalid"), false);
        }
        return true;
    }

    function detail(target) {
        return run(query.action, new URLSearchParams(target), (data, calls) => {
            const {host} = JSON.parse(calls[calls.length - 1].response);
            renderHost(box, host, data.tags);
        });
    }

    function matches(data, calls) {
        const list = hostList(data.hosts, async (target, button) => {
            if (!await detail(target)) return;
            const back = tool(t("js.host.back"), () => {
                reset();
                box.append(list);
                displayCalls(calls);
                button.focus();
            }, "host-back");
            box.prepend(back);
            back.focus();
        });
        box.append(list);
    }

    function setRules() {
        const selected = policies?.find(item => item.id === policy.value);
        rule.replaceChildren(new Option(t("js.policy.all"), ""));
        rule.disabled = !selected?.rules.length;
        if (selected) {
            for (const item of selected.rules) rule.add(new Option(item.name, item.id));
        }
    }

    function filterPolicies() {
        const term = filter.value.trim().toLowerCase();
        const choices = policies.filter(item => item.name.toLowerCase().includes(term));
        policy.disabled = !choices.length;
        policy.replaceChildren(new Option(choices.length ? t("js.policy.choose") : t("js.policy.none"), ""));
        for (const item of choices) policy.add(new Option(item.name, item.id));
        setRules();
    }

    async function loadPolicies() {
        policies = null;
        refresh.disabled = filter.disabled = policy.disabled = true;
        filter.value = "";
        policy.replaceChildren();
        setRules();
        const done = await run(refresh.dataset.catalog, new URLSearchParams(), data => {
            policies = data.policies;
            filter.disabled = !policies.length;
            filterPolicies();
        }, t("js.policy.loading"));
        if (done) refresh.disabled = false;
    }

    refresh.addEventListener("click", loadPolicies);
    filter.addEventListener("input", () => { filterPolicies(); reset(); });
    policy.addEventListener("change", () => { setRules(); reset(); });
    rule.addEventListener("change", reset);
    byPolicy.addEventListener("submit", event => {
        event.preventDefault();
        if (!policy.value) return;
        // Keep signed policy and rule IDs as strings, even beyond Number.MAX_SAFE_INTEGER.
        run(byPolicy.action, new URLSearchParams({matchRuleId: rule.value || policy.value}), matches);
    });

    query.addEventListener("input", reset);
    query.addEventListener("submit", event => {
        event.preventDefault();
        detail({address: query.elements.address.value.trim()});
    });
    classify.addEventListener("input", reset);
    classify.addEventListener("submit", event => {
        event.preventDefault();
        const body = new URLSearchParams();
        for (const input of classify.querySelectorAll("input")) {
            if (input.value.trim()) body.set(input.name, input.value.trim());
        }
        if (!body.toString()) {
            reset();
            return showResult(t("js.host.required"), false);
        }
        run(classify.action, body, matches);
    });
}

const hostQuery = document.getElementById("host-query-form");
if (hostQuery) setupHostQuery(hostQuery);

// 各节点展开后只显示直接配置的范围，子节点独立展开。
function segmentBranch(node, remove, added) {
    const branch = document.createElement("details");
    const target = remove && node.name === "Demo-IPAM";
    if (target) branch.open = true;
    const label = textNode("summary", "", node.name);
    label.append(textNode("span", "", t("js.segments.ranges", {count: node.ranges.length})));
    branch.append(label);
    if (node.description) branch.append(textNode("p", "field-hint", node.description));
    if (node.ranges.length) {
        const list = document.createElement("ul");
        for (const range of node.ranges) {
            const row = document.createElement("li");
            if (target) {
                const item = textNode("label", "", range);
                const box = document.createElement("input");
                box.type = "checkbox";
                box.value = range;
                box.disabled = /[\r\n]/.test(range);
                item.prepend(box);
                row.append(item);
                if (added.has(range)) row.className = "segment-added";
            } else {
                row.textContent = range;
            }
            list.append(row);
        }
        if (target) {
            const selected = () => Array.from(list.querySelectorAll("input:checked"), box => box.value);
            const button = tool("", () => remove(selected().join("\n")), "btn btn-danger");
            function updateSelection() {
                const count = selected().length;
                button.disabled = !count;
                button.textContent = t("js.segments.delete", {count});
            }
            list.addEventListener("change", updateSelection);
            updateSelection();
            branch.append(button);
        }
        branch.append(list);
    } else if (!node.nodes.length) {
        branch.append(textNode("p", "field-hint", t("js.segments.empty")));
    }
    for (const child of node.nodes) {
        const subtree = segmentBranch(child, remove, added);
        if (subtree.open) branch.open = true;
        branch.append(subtree);
    }
    return branch;
}

function setupSegments(refresh) {
    const tree = document.getElementById("segment-tree");
    const controls = document.getElementById("segment-controls");
    const missing = document.getElementById("segment-missing");
    const removeNode = document.getElementById("segment-remove");
    const add = document.getElementById("segment-add");
    const submit = add.querySelector("button[type=submit]");
    const confirm = document.getElementById("segment-confirm");
    const apply = document.getElementById("segment-apply");
    const cancel = document.getElementById("segment-cancel");
    let pending;

    function preview(operation, value) {
        if (!pending) run("/preview", value === undefined ? {operation} : {operation, value});
    }

    async function run(path = "", fields) {
        if (stale || refresh.disabled) return;
        const writing = path === "/confirm";
        refresh.disabled = true;
        pending = null;
        confirm.hidden = true;
        // 刷新或确认后，只显示重新读取的网络树。
        if (!path || writing) {
            tree.replaceChildren();
            controls.hidden = true;
        }
        controls.inert = tree.inert = true;
        result.textContent = "";
        const loading = writing ? t("js.common.processing") : path ? t("js.log.loadingPreview") : t("js.segments.loading");
        panel.replaceChildren(textNode("div", "log-time", loading));
        try {
            const body = fields && new URLSearchParams(fields);
            const {response, data} = await sendRequest("/api/scenario/network-segments" + path,
                {method: "POST", headers: environmentHeaders(), body}, writing ? 80000 : path ? 50000 : 30000);
            if (stale) return;
            panel.replaceChildren();
            addCalls(panel, data.api_calls || []);
            // 双栏演示时让最后一步的 PUT 预览或回读正文和左侧操作同屏。
            if (path && panel.lastElementChild && window.matchMedia("(min-width: 851px)").matches) {
                panel.lastElementChild.scrollIntoView({block: "nearest"});
            }
            if (!response.ok || !data.success) {
                showResult(data.message || t("js.common.failed"), false);
                return;
            }
            const {node, editable, edit_message, can_create, can_remove, value, values, revision} = data.data;
            const operation = fields?.operation;
            const adding = operation === "add" || operation === "create";
            if (path === "/preview") {
                if (!revision || value !== (fields.value ?? "") || !Array.isArray(values)) throw new Error();
                const action = {add: "Add", delete: "Delete", create: "Create", remove: "Remove"}[operation];
                confirm.querySelector("strong").textContent = t("js.segments.preview" + action, {count: values.length});
                confirm.querySelector("pre").textContent = values.join("\n");
                apply.textContent = t("js.segments.confirm" + action);
                apply.className = adding ? "btn btn-success" : "btn btn-danger";
                pending = {...fields, revision};
                confirm.hidden = false;
                controls.hidden = true;
                // 避免按回车误确认写入。
                cancel.focus();
                return;
            }
            const remove = editable ? range => preview("delete", range) : null;
            const root = segmentBranch(node, remove, new Set(adding ? values : []));
            root.open = true;
            tree.replaceChildren(root);
            add.reset();
            submit.value = can_create ? "create" : "add";
            submit.textContent = submit.dataset[submit.value];
            missing.hidden = !can_create;
            removeNode.hidden = can_remove !== true;
            controls.hidden = !editable && !can_create;
            if (controls.hidden && edit_message) tree.prepend(textNode("div", "warning-box", edit_message));
            showResult(data.message, true);
            if (writing && values?.length) result.append(textNode("pre", "segment-ranges", values.join("\n")));
        } catch (error) {
            if (stale) return;
            panel.replaceChildren();
            const reason = error.name === "AbortError" ? t("js.common.timeout") : t("js.common.invalid");
            showResult(reason + " " + t("js.segments.check"), false);
        } finally {
            if (!stale) {
                controls.inert = false;
                tree.inert = !!pending;
                refresh.disabled = false;
                if (result.textContent) (tree.querySelector(".segment-added") || result).scrollIntoView({block: "nearest"});
            }
        }
    }
    refresh.addEventListener("click", () => run());
    removeNode.addEventListener("click", () => preview("remove"));
    add.addEventListener("submit", event => {
        event.preventDefault();
        const input = add.querySelector("textarea");
        input.value = input.value.split("\n").map(line => line.trim()).filter(Boolean).join("\n");
        if (input.reportValidity()) preview(submit.value, input.value);
    });
    apply.addEventListener("click", () => { if (pending) run("/confirm", pending); });
    cancel.addEventListener("click", () => {
        pending = null;
        confirm.hidden = true;
        controls.hidden = tree.inert = false;
        showResult(t("js.segments.cancelled"), true);
    });
    run();
}

const refreshSegments = document.getElementById("refresh-segments");
if (refreshSegments) setupSegments(refreshSegments);
