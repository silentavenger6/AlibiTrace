"use strict";
/* AlibiTrace UI: upload a collection, then browse the agent's conversations, actions and timeline.
   Evidence text is untrusted (it can hold prompt injection or web content), so nothing from a
   record is ever parsed as HTML: every node is built with createElement/textContent. */

// ---------------------------------------------------------------- DOM helpers
function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  if (attrs) {
    for (const [k, v] of Object.entries(attrs)) {
      if (v == null || v === false) continue;
      if (k === "class") el.className = v;
      else if (k === "text") el.textContent = v;
      else if (k.startsWith("on") && typeof v === "function") el.addEventListener(k.slice(2), v);
      else if (v === true) el.setAttribute(k, "");
      else el.setAttribute(k, v);
    }
  }
  return add(el, kids);
}
function add(el, kids) {
  for (const k of kids.flat(Infinity)) {
    if (k == null || k === false) continue;
    el.append(k instanceof Node ? k : String(k));
  }
  return el;
}
const $ = (sel, root = document) => root.querySelector(sel);
const fmtN = n => (n ?? 0).toLocaleString("en-US");
function fmtBytes(n) {
  if (n == null) return "";
  const u = ["B", "KB", "MB", "GB", "TB"];
  let i = 0;
  while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
  return `${n.toFixed(i ? 1 : 0)} ${u[i]}`;
}
function clip(s, n) {
  s = String(s ?? "");
  return s.length > n ? s.slice(0, n - 1) + "…" : s;
}
function oneLine(s) { return String(s ?? "").replace(/\s+/g, " ").trim(); }
function parseJSON(s) {
  if (typeof s !== "string") return s;
  try { return JSON.parse(s); } catch { return undefined; }
}
function toast(msg) {
  const t = $("#toast");
  t.textContent = msg;
  t.hidden = false;
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => { t.hidden = true; }, 3200);
}
async function copy(text) {
  try { await navigator.clipboard.writeText(text); toast("Copied"); } catch { toast("Copy failed"); }
}

// ---------------------------------------------------------------- server
async function api(path, opts = {}) {
  const res = await fetch(path, { ...opts, headers: { "X-AlibiTrace": "1", ...(opts.headers || {}) } });
  if (!res.ok) {
    let msg = res.statusText;
    try { msg = (await res.json()).error || msg; } catch { /* not JSON */ }
    throw new Error(msg);
  }
  return res;
}
const getJSON = async path => (await api(path)).json();

function uploadFile(file, opts, onProgress) {
  return new Promise((resolve, reject) => {
    const q = new URLSearchParams({ name: opts.name || "", tz: opts.tz || "", show_secrets: opts.showSecrets ? "1" : "0" });
    const xhr = new XMLHttpRequest();
    xhr.open("POST", "/api/cases?" + q);
    xhr.setRequestHeader("X-AlibiTrace", "1");
    xhr.setRequestHeader("X-Filename", encodeURIComponent(file.name));
    xhr.setRequestHeader("Content-Type", "application/octet-stream");
    xhr.upload.onprogress = e => { if (e.lengthComputable) onProgress(e.loaded / e.total); };
    xhr.onload = () => {
      let body = {};
      try { body = JSON.parse(xhr.responseText); } catch { /* ignore */ }
      if (xhr.status >= 200 && xhr.status < 300) resolve(body);
      else reject(new Error(body.error || `upload failed (${xhr.status})`));
    };
    xhr.onerror = () => reject(new Error("the upload failed; is the AlibiTrace server still running?"));
    xhr.send(file);
  });
}

// ---------------------------------------------------------------- state
const state = {
  info: null,
  cases: [],
  cur: null,            // {id, case, summary, records, idx}
  utc: false,
  poll: null,
  conv: { logs: false, thinking: false, outputs: false, q: "" },
  act: { q: "", agent: "", tool: "", attr: "", sid: "", prov: "", ext: false, limit: 300 },
  tl: { q: "", sid: "", prov: "", types: null, routine: false, limit: 400 },
  pendingScroll: null,
  drawerStack: [],
};

const PROV = {
  intact: ["Intact", ""],
  recovered_wal: ["Deleted · recovered from WAL", "rec"],
  recovered_stale_page: ["Deleted · stale page", "rec"],
  recovered_freelist: ["Deleted · freelist", "rec"],
  recovered_freeblock: ["Deleted · freeblock", "rec"],
  recovered_fts: ["Deleted · search index", "rec"],
  log_only: ["Log only", "log"],
  carved_swap: ["Carved · swap", "carved"],
  carved_unallocated: ["Carved · unallocated", "carved"],
};
const ATTR = {
  user_requested: ["User requested", "ok"],
  autonomous: ["Autonomous", "warn"],
  scheduled: ["Scheduled", "teal"],
  unattributed: ["Unattributed", "muted"],
};
const TYPE_LABEL = {
  session: "Session", message: "Message", tool_call: "Tool call", tool_result: "Tool result",
  file_operation: "File operation", prompt_history: "Prompt history", memory: "Memory", config: "Config",
  config_snapshot: "Config snapshot", install: "Install", execution: "Execution", log_event: "Log line",
  deletion_indicator: "Deletion indicator", maintenance: "Maintenance",
};
const help = (kind, key) => state.info?.help?.[kind]?.[key] || "";

function provBadge(r, always = false) {
  const p = PROV[r.provenance] || [r.provenance, ""];
  if (r.provenance === "intact" && !always) return null;
  return h("span", { class: `badge ${p[1]}`, title: help("provenance", r.provenance) }, p[0]);
}
function attrBadge(r) {
  if (!r.attribution) return null;
  const a = ATTR[r.attribution] || [r.attribution, ""];
  return h("span", { class: `badge ${a[1]}`, title: help("attribution", r.attribution) }, h("span", { class: "dot" }), a[0]);
}
function extBadge(r) {
  return r.trigger_is_external_content
    ? h("span", { class: "badge danger", title: "Chosen right after the agent read web, browser or file content: where prompt injection enters" }, "After external content")
    : null;
}

// ---------------------------------------------------------------- time
let TZ = { label: "UTC", offset: 0 };
function setTz(desc) {
  const d = (desc || "").trim();
  const m = /^([+-])(\d{2}):?(\d{2})$/.exec(d);
  if (!d || /^UTC/i.test(d)) TZ = { label: "UTC", offset: 0 };
  else if (m) TZ = { label: "UTC" + m[0], offset: (m[1] === "-" ? -1 : 1) * (Number(m[2]) * 60 + Number(m[3])) };
  else {
    try {
      const fmt = new Intl.DateTimeFormat("en-CA", { timeZone: d, year: "numeric", month: "2-digit", day: "2-digit",
        hour: "2-digit", minute: "2-digit", second: "2-digit", hourCycle: "h23" });
      TZ = { label: d, fmt };
    } catch { TZ = { label: "UTC", offset: 0 }; }
  }
}
function tsMs(iso) {
  if (!iso) return null;
  const m = /^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(\.\d+)?(Z|[+-]\d{2}:\d{2})?$/.exec(iso);
  const t = m ? Date.parse(m[1] + (m[2] ? m[2].slice(0, 4) : "") + (m[3] || "Z")) : Date.parse(iso);
  return Number.isNaN(t) ? null : t;
}
function tsParts(ms, utc = state.utc) {
  if (utc || (!TZ.fmt && !TZ.offset)) {
    const s = new Date(ms).toISOString();
    return { date: s.slice(0, 10), time: s.slice(11, 19) };
  }
  if (TZ.fmt) {
    const p = Object.fromEntries(TZ.fmt.formatToParts(new Date(ms)).map(x => [x.type, x.value]));
    return { date: `${p.year}-${p.month}-${p.day}`, time: `${p.hour}:${p.minute}:${p.second}` };
  }
  const s = new Date(ms + TZ.offset * 60000).toISOString();
  return { date: s.slice(0, 10), time: s.slice(11, 19) };
}
function fmtTs(iso, withDate = true, utc = state.utc) {
  const ms = tsMs(iso);
  if (ms == null) return "no time";
  const p = tsParts(ms, utc);
  return withDate ? `${p.date} ${p.time}` : p.time;
}
const tzLabel = () => (state.utc ? "UTC" : TZ.label);
function fmtDuration(sec) {
  if (sec == null) return "";
  if (sec < 1) return `${Math.round(sec * 1000)} ms`;
  if (sec < 90) return `${sec.toFixed(1)} s`;
  const m = Math.floor(sec / 60);
  return m < 90 ? `${m} min ${Math.round(sec % 60)} s` : `${Math.floor(m / 60)} h ${m % 60} min`;
}

// ---------------------------------------------------------------- markdown (DOM only, never innerHTML)
const INLINE_RE = /(`+)([^`]|[^`][\s\S]*?[^`])\1(?!`)|\*\*([^*\n]+?)\*\*|__([^_\n]+?)__|(?<![\w*])\*([^*\s][^*\n]*?)\*(?![\w*])|\[([^\]\n]+)\]\(([^)\s]+)\)/g;
function inline(text) {
  const frag = document.createDocumentFragment();
  let last = 0;
  for (const m of text.matchAll(INLINE_RE)) {
    if (m.index > last) frag.append(text.slice(last, m.index));
    if (m[1]) frag.append(h("code", null, m[2]));
    else if (m[3] || m[4]) frag.append(h("strong", null, inline(m[3] || m[4])));
    else if (m[5]) frag.append(h("em", null, inline(m[5])));
    else if (m[6]) frag.append(h("span", { class: "md-link", title: m[7] }, m[6]), h("span", { class: "md-url" }, ` (${m[7]})`));
    last = m.index + m[0].length;
  }
  if (last < text.length) frag.append(text.slice(last));
  return frag;
}
function markdown(src) {
  const root = h("div", { class: "md" });
  const lines = String(src).replace(/\r\n?/g, "\n").split("\n");
  const fence = l => /^\s{0,3}(```|~~~)/.exec(l);
  const heading = l => /^\s{0,3}(#{1,6})\s+(.*?)\s*#*\s*$/.exec(l);
  const listItem = l => /^(\s*)([-*+]|\d{1,3}[.)])\s+(.*)$/.exec(l);
  const quote = l => /^\s{0,3}>\s?/.test(l);
  const rule = l => /^\s{0,3}([-*_])(\s*\1){2,}\s*$/.test(l);
  const tableSep = l => /^\s*\|?\s*:?-{2,}:?\s*(\|\s*:?-{2,}:?\s*)*\|?\s*$/.test(l);
  const cells = l => l.trim().replace(/^\|/, "").replace(/\|$/, "").split("|").map(c => c.trim());
  const startsBlock = (l, next) => fence(l) || heading(l) || listItem(l) || quote(l) || rule(l) || (l.includes("|") && next != null && tableSep(next));
  let i = 0;
  while (i < lines.length) {
    const line = lines[i];
    if (!line.trim()) { i++; continue; }
    const f = fence(line);
    if (f) {
      const lang = line.trim().slice(3).trim();
      const buf = [];
      i++;
      while (i < lines.length && !lines[i].trim().startsWith(f[1])) buf.push(lines[i++]);
      i++;
      root.append(h("pre", { class: "code", title: lang || null }, h("code", null, buf.join("\n"))));
      continue;
    }
    const hd = heading(line);
    if (hd) { root.append(h(`h${Math.min(6, hd[1].length + 3)}`, null, inline(hd[2]))); i++; continue; }
    if (rule(line)) { root.append(h("hr")); i++; continue; }
    if (line.includes("|") && i + 1 < lines.length && tableSep(lines[i + 1])) {
      const head = cells(line);
      i += 2;
      const body = [];
      while (i < lines.length && lines[i].trim() && lines[i].includes("|")) body.push(cells(lines[i++]));
      root.append(h("div", { class: "table-wrap" }, h("table", null,
        h("thead", null, h("tr", null, head.map(c => h("th", null, inline(c))))),
        h("tbody", null, body.map(r => h("tr", null, head.map((_, k) => h("td", null, inline(r[k] ?? "")))))))));
      continue;
    }
    if (listItem(line)) {
      const list = h(/\d/.test(listItem(line)[2]) ? "ol" : "ul");
      while (i < lines.length) {
        const li = listItem(lines[i]);
        if (li) list.append(h("li", { class: li[1].length >= 2 ? "nested" : null }, inline(li[3])));
        else if (lines[i].trim() && /^\s{2,}/.test(lines[i]) && list.lastChild) list.lastChild.append(h("br"), inline(lines[i].trim()));
        else break;
        i++;
      }
      root.append(list);
      continue;
    }
    if (quote(line)) {
      const buf = [];
      while (i < lines.length && quote(lines[i])) buf.push(lines[i++].replace(/^\s{0,3}>\s?/, ""));
      root.append(h("blockquote", null, markdown(buf.join("\n"))));
      continue;
    }
    const para = h("p");
    let first = true;
    while (i < lines.length && lines[i].trim() && !(first ? false : startsBlock(lines[i], lines[i + 1]))) {
      if (!first) para.append(h("br"));
      para.append(inline(lines[i]));
      first = false;
      i++;
    }
    root.append(para);
  }
  return root;
}

// ---------------------------------------------------------------- rendering primitives
function longText(text, cls = "out", limit = 6000) {
  text = String(text ?? "");
  const pre = h("pre", { class: cls });
  if (text.length <= limit) { pre.textContent = text; return pre; }
  pre.textContent = text.slice(0, limit);
  const btn = h("button", { class: "btn tiny more", type: "button" }, `Show all ${fmtN(text.length)} characters`);
  btn.addEventListener("click", () => { pre.textContent = text; btn.remove(); });
  return h("div", null, pre, btn);
}
function fold(summary, body, { open = false, cls = "" } = {}) {
  return h("details", { class: `fold ${cls}`, open }, h("summary", null, summary), h("div", { class: "fold-body" }, body));
}
function inspectBtn(r) {
  return h("button", { class: "btn tiny ghost", type: "button", title: "Show every field and where this came from", onclick: () => openDrawer(r) }, "Inspect");
}
function recordLink(id, label) {
  const r = state.cur?.idx.byId.get(id);
  if (!r) return h("span", { class: "faint" }, label || id);
  return h("button", { class: "linkish", type: "button", onclick: () => openDrawer(r, true) }, label || summarize(r, 90));
}

// What to call a session. A stored title wins; otherwise the label is derived from the
// evidence and says so (basis), so a first prompt is never mistaken for a saved title.
function sessionName(s) {
  if (s?.rec?.content) return { text: s.rec.content, basis: null };
  const prompt = s?.items.find(i => i.artifact_type === "message" && i.role === "user" && !i.extra?.synthetic && i.content);
  if (prompt) return { text: `“${clip(oneLine(prompt.content), 120)}”`, basis: "first prompt" };
  const native = s?.rec?.extra?.native_session_key;
  if (native) return { text: native, basis: "session key" };
  return { text: s?.rec ? "(no title or prompt)" : "(session record not recovered)", basis: null };
}
function sessionTitle(s) {
  return sessionName(s).text;
}
function sessionTitleEl(s, tag = "strong") {
  const { text, basis } = sessionName(s);
  if (!basis) return h(tag, null, text);
  return h(tag, { class: "derived-title", title: `No title was stored for this session; showing its ${basis}` },
    h("em", null, text), " ", h("span", { class: "badge outline tiny-badge" }, basis));
}
const APP_NAMES = { hermes: "Hermes", openclaw: "OpenClaw", ollama: "Ollama", lmstudio: "LM Studio" };
function appName(app) {
  return APP_NAMES[app] || (app ? app.charAt(0).toUpperCase() + app.slice(1) : "");
}
// "OpenClaw · coordinator": the application, then its agent or profile where one is recorded.
function agentLabel(r, s) {
  if (!r) return "";
  const sub = r.extra?.agent_id || s?.rec?.extra?.agent_id || s?.rec?.extra?.profile_name;
  return [appName(r.app), sub].filter(Boolean).join(" · ");
}
function sessionAgent(s) {
  return agentLabel(s?.rec || s?.items[0], s);
}
// A badge only when there is something to say; an empty pill reads as a rendering fault.
function badge(cls, text) {
  return text ? h("span", { class: `badge ${cls}` }, text) : h("span", { class: "faint" }, "–");
}
function channelLabel(ch) {
  if (!ch) return "";
  if (ch === "cli") return "CLI";
  if (ch.startsWith("telegram")) return "Telegram";
  if (ch.startsWith("fork:")) return "Agent-initiated";
  const c = ch.split(":")[0];
  return c.charAt(0).toUpperCase() + c.slice(1);
}

function argPrimary(tool, raw) {
  const a = parseJSON(raw);
  if (!a || typeof a !== "object" || Array.isArray(a)) return { text: raw ? String(raw) : "", key: null, a: null };
  for (const k of ["command", "code", "query", "url", "path", "file_path", "pattern", "name", "action", "prompt", "content", "text", "goal", "task"]) {
    if (typeof a[k] === "string" && a[k].trim()) return { text: a[k], key: k, a };
  }
  return { text: JSON.stringify(a), key: null, a };
}
function codeHeadline(code) {
  const lines = code.split("\n").map(l => l.trim()).filter(Boolean);
  const comment = lines.find(l => l.startsWith("#") && !l.startsWith("#!"));
  if (comment) return comment.replace(/^#+\s*/, "# ");
  return lines.find(l => !/^(import|from)\s/.test(l)) || lines[0] || "";
}
function actionSummary(r) {
  const p = argPrimary(r.tool_name, r.tool_args);
  if (p.key === "command") return "$ " + oneLine(p.text);
  if (p.key === "code") return oneLine(codeHeadline(p.text));
  if (p.key) return `${p.key}: ${oneLine(p.text)}`;
  return oneLine(p.text);
}
function summarize(r, n = 200) {
  const c = oneLine(r.content);
  switch (r.artifact_type) {
    case "session": return clip(`Session started: ${c || "(untitled)"}`, n);
    case "message": {
      const role = r.role ? r.role.charAt(0).toUpperCase() + r.role.slice(1) : "Message";
      if (!c && r.extra?.reasoning) return clip(`${role} thinking: ${oneLine(r.extra.reasoning)}`, n);
      return clip(`${role}: ${c}`, n);
    }
    case "tool_call": return clip(`${r.tool_name}: ${actionSummary(r)}`, n);
    case "tool_result": return clip(`${r.tool_name} returned ${r.tool_status || "a result"} (${fmtN((r.tool_result || "").length)} chars)`, n);
    case "file_operation": return clip(`${r.extra?.operation || "file"} ${c}`, n);
    case "prompt_history": return clip(`Typed at the prompt: ${c}`, n);
    default: return clip(c || TYPE_LABEL[r.artifact_type] || r.artifact_type, n);
  }
}

// ---------------------------------------------------------------- indexing
const key = (sid, id) => `${sid}\u0000${id}`;
const ORDER = { message: 1, tool_call: 2, file_operation: 3, tool_result: 4 };
function cmpRecords(a, b) {
  const ta = tsMs(a.timestamp_utc), tb = tsMs(b.timestamp_utc);
  if (ta == null || tb == null) {
    if (ta !== tb) return ta == null ? 1 : -1;
  } else if (ta !== tb) return ta - tb;
  const sa = a.sequence ?? Number.MAX_SAFE_INTEGER, sb = b.sequence ?? Number.MAX_SAFE_INTEGER;
  if (sa !== sb) return sa - sb;
  const ra = a.role === "user" ? 0 : ORDER[a.artifact_type] ?? 5, rb = b.role === "user" ? 0 : ORDER[b.artifact_type] ?? 5;
  if (ra !== rb) return ra - rb;
  return (a.extra?.call_index ?? 0) - (b.extra?.call_index ?? 0);
}
function buildIndex(records) {
  const idx = {
    byId: new Map(), sessions: new Map(), results: new Map(), assistantByRow: new Map(),
    fileOps: new Map(), callByKey: new Map(), prompts: new Map(), actions: [], typeCounts: {},
  };
  for (const r of records) {
    idx.byId.set(r.record_id, r);
    idx.typeCounts[r.artifact_type] = (idx.typeCounts[r.artifact_type] || 0) + 1;
    if (r.artifact_type === "config" && r.extra?.setting === "system_prompt" && r.extra?.hash) idx.prompts.set(r.extra.hash, r);
    if (r.artifact_type === "tool_call") {
      idx.actions.push(r);
      if (r.tool_call_id) idx.callByKey.set(key(r.session_id, r.tool_call_id), r);
    }
    if (r.artifact_type === "tool_result" && r.tool_call_id && !idx.results.has(key(r.session_id, r.tool_call_id))) {
      idx.results.set(key(r.session_id, r.tool_call_id), r);
    }
    if (r.artifact_type === "file_operation" && r.tool_call_id) {
      const k = key(r.session_id, r.tool_call_id);
      if (!idx.fileOps.has(k)) idx.fileOps.set(k, []);
      idx.fileOps.get(k).push(r);
    }
    if (r.artifact_type === "message" && r.role === "assistant" && r.sqlite_rowid != null) {
      idx.assistantByRow.set(key(r.session_id, r.sqlite_rowid), r);
    }
    if (!r.session_id) continue;
    let s = idx.sessions.get(r.session_id);
    if (!s) {
      s = { sid: r.session_id, rec: null, items: [], msgs: 0, prompts: 0, calls: 0, autonomous: 0, notIntact: 0, first: null, last: null };
      idx.sessions.set(r.session_id, s);
    }
    if (r.artifact_type === "session") {
      if (!s.rec || (s.rec.provenance !== "intact" && r.provenance === "intact")) s.rec = r;
      continue;
    }
    s.items.push(r);
    if (r.artifact_type === "message" && (r.role === "user" || r.role === "assistant")) s.msgs++;
    if (r.artifact_type === "message" && r.role === "user" && !r.extra?.synthetic) s.prompts++;
    if (r.artifact_type === "tool_call") { s.calls++; if (r.attribution === "autonomous") s.autonomous++; }
    if (r.provenance !== "intact") s.notIntact++;
    const t = tsMs(r.timestamp_utc);
    if (t != null) { s.first = s.first == null ? t : Math.min(s.first, t); s.last = s.last == null ? t : Math.max(s.last, t); }
  }
  for (const s of idx.sessions.values()) {
    s.items.sort(cmpRecords);
    s.start = tsMs(s.rec?.timestamp_utc) ?? s.first;
  }
  idx.sessionList = [...idx.sessions.values()]
    .filter(s => s.rec || s.items.some(r => ["message", "tool_call", "tool_result"].includes(r.artifact_type)))
    .sort((a, b) => (a.start ?? Infinity) - (b.start ?? Infinity));
  idx.sessionList.forEach((s, n) => { s.n = n + 1; });
  idx.actions.sort(cmpRecords);
  idx.actions.forEach((r, n) => { r._n = n + 1; });
  idx.timeline = [...records].sort(cmpRecords);
  return idx;
}

// ---------------------------------------------------------------- routing
function route() {
  const parts = location.hash.replace(/^#\/?/, "").split("/").filter(Boolean).map(decodeURIComponent);
  if (parts[0] === "case" && parts[1]) return { view: "case", id: parts[1], tab: parts[2] || "overview", sub: parts[3] || null };
  return { view: "home" };
}
const caseHash = (id, tab, sub) => `#/case/${encodeURIComponent(id)}/${tab}${sub ? "/" + encodeURIComponent(sub) : ""}`;
function stopPolling() { clearTimeout(state.poll); state.poll = null; }

async function render() {
  stopPolling();
  closeDrawer();
  const r = route();
  const app = $("#app");
  try {
    if (r.view === "home") await renderHome(app);
    else await renderCase(app, r);
  } catch (err) {
    app.replaceChildren(h("div", { class: "page" }, h("div", { class: "card status-card" },
      h("h2", null, "Something went wrong"), h("p", { class: "muted" }, String(err.message || err)),
      h("a", { class: "btn", href: "#/" }, "All cases"))));
  }
}

// ---------------------------------------------------------------- home: upload + cases
function statusBadge(c) {
  switch (c.status) {
    case "ready": return h("span", { class: "badge ok" }, "Ready");
    case "parsing": return h("span", { class: "badge accent" }, h("span", { class: "spinner" }), "Parsing");
    case "queued": return h("span", { class: "badge accent" }, "Queued");
    case "failed": return h("span", { class: "badge danger" }, "Failed");
    case "interrupted": return h("span", { class: "badge warn" }, "Interrupted");
    default: return h("span", { class: "badge" }, c.status);
  }
}

async function renderHome(app) {
  state.cur = null;
  $("#topbar-case").textContent = "";
  document.title = "AlibiTrace";
  state.cases = await getJSON("/api/cases");
  const page = h("div", { class: "page" });
  page.append(
    h("div", { class: "home-intro" },
      h("div", null,
        h("h1", null, "Cases"),
        h("p", null, "Upload a UAC collection from the machine that ran the agent. AlibiTrace parses it here, recovers deleted conversation data, and shows every prompt, thought, action and output in order.")),
    ),
    uploadPanel(),
    h("div", { class: "section" }, casesTable()),
  );
  if (state.info) page.append(h("p", { class: "faint", style: null }, `Cases are stored in ${state.info.cases_dir}`));
  app.replaceChildren(page);
  if (state.cases.some(c => c.status === "queued" || c.status === "parsing")) {
    state.poll = setTimeout(() => { if (route().view === "home") refreshCases(); }, 2000);
  }
}
async function refreshCases() {
  const wrap = $("#cases-table");
  if (!wrap) return;
  state.cases = await getJSON("/api/cases");
  wrap.replaceWith(casesTable());
  if (state.cases.some(c => c.status === "queued" || c.status === "parsing")) {
    state.poll = setTimeout(() => { if (route().view === "home") refreshCases(); }, 2000);
  }
}
function casesTable() {
  const card = h("div", { class: "card", id: "cases-table" });
  if (!state.cases.length) {
    card.append(h("div", { class: "empty" }, "No cases yet. Upload a collection above to start."));
    return card;
  }
  const rows = state.cases.map(c => {
    const res = c.result || {};
    const open = () => { location.hash = caseHash(c.id, "overview"); };
    return h("tr", { class: "click", onclick: open },
      h("td", null, h("div", { style: null }, h("strong", null, c.name)), h("div", { class: "faint mono" }, c.file)),
      h("td", null, statusBadge(c), c.status === "parsing" && c.progress ? h("div", { class: "faint", title: c.progress }, clip(c.progress, 70)) : null,
        c.status === "failed" ? h("div", { class: "faint" }, clip(c.error, 90)) : null),
      h("td", null, res.host || h("span", { class: "faint" }, "–")),
      h("td", { class: "nowrap" }, res.sessions != null ? fmtN(res.sessions) : "–"),
      h("td", { class: "nowrap" }, res.tool_calls != null ? fmtN(res.tool_calls) : "–"),
      h("td", { class: "nowrap" }, res.records != null ? fmtN(res.records) : "–"),
      h("td", { class: "nowrap muted" }, fmtBytes(c.size)),
      h("td", { class: "nowrap muted" }, new Date(c.created_utc).toLocaleString()),
      h("td", { class: "nowrap" }, h("button", {
        class: "btn tiny danger", type: "button", disabled: c.status === "parsing" || c.status === "queued",
        onclick: e => { e.stopPropagation(); deleteCase(c); },
      }, "Delete")));
  });
  card.append(h("div", { class: "table-wrap" }, h("table", { class: "table" },
    h("thead", null, h("tr", null, ["Case", "Status", "Host", "Sessions", "Actions", "Records", "Size", "Uploaded", ""].map(t => h("th", null, t)))),
    h("tbody", null, rows))));
  return card;
}
async function deleteCase(c) {
  if (!confirm(`Delete case "${c.name}"?\n\nThis removes the uploaded evidence and the parser output from ${state.info?.cases_dir || "the cases folder"}. It cannot be undone.`)) return;
  try {
    await api(`/api/cases/${encodeURIComponent(c.id)}`, { method: "DELETE" });
    toast("Case deleted");
    if (route().view === "home") render(); else location.hash = "#/";
  } catch (err) { toast(err.message); }
}

function uploadPanel() {
  const input = h("input", { type: "file", accept: ".gz,.tgz,.tar,.zip", hidden: true });
  const zone = h("div", { class: "dropzone" },
    h("div", { class: "upload-icon", "aria-hidden": "true" }, "↑"),
    h("div", { class: "big" }, "Drop a collection here"),
    h("div", { class: "hint" }, "A UAC archive (uac-<host>-linux-<time>.tar.gz) or a zip of a collection. Keep the file name UAC gave it: AlibiTrace reads the host and collection time from it."),
    h("button", { class: "btn primary", type: "button", onclick: () => input.click() }, "Upload collection"),
    input);
  const form = h("div", { hidden: true });
  const panel = h("div", { class: "card card-pad" }, zone, form);

  const choose = file => {
    if (!file) return;
    const ok = /\.(tar\.gz|tgz|tar|zip)$/i.test(file.name);
    if (!ok) { toast("Choose a .tar.gz, .tgz, .tar or .zip collection"); return; }
    const name = h("input", { class: "input", type: "text", value: file.name.replace(/\.(tar\.gz|tgz|tar|zip)$/i, ""), "aria-label": "Case name" });
    const tz = h("input", { class: "input", type: "text", placeholder: "from the collection", "aria-label": "Time zone override" });
    const secrets = h("input", { type: "checkbox" });
    const bar = h("div");
    const go = h("button", { class: "btn primary", type: "button" }, "Upload and parse");
    const cancel = h("button", { class: "btn ghost", type: "button", onclick: () => { form.hidden = true; zone.hidden = false; input.value = ""; } }, "Cancel");
    form.replaceChildren(
      h("div", { class: "upload-file" }, h("strong", { class: "mono" }, file.name), h("span", { class: "muted" }, fmtBytes(file.size))),
      h("div", { class: "upload-form" },
        h("label", { class: "field" }, h("span", null, "Case name"), name),
        h("label", { class: "field" }, h("span", null, "Time zone (optional, e.g. Asia/Singapore or +08:00)"), tz),
        h("div", { class: "row" }, cancel, go)),
      h("div", { class: "row more" }, h("label", { class: "check" }, secrets, "Keep credentials (do not redact bot tokens and API keys)")),
      h("div", { class: "progress", hidden: true }, bar),
      h("div", { class: "muted", id: "upload-status" }));
    zone.hidden = true;
    form.hidden = false;
    go.addEventListener("click", async () => {
      go.disabled = cancel.disabled = true;
      const prog = form.querySelector(".progress");
      prog.hidden = false;
      const status = $("#upload-status", form);
      status.textContent = "Uploading…";
      try {
        const c = await uploadFile(file, { name: name.value, tz: tz.value, showSecrets: secrets.checked }, f => {
          bar.style.width = `${Math.round(f * 100)}%`;
          status.textContent = `Uploading… ${Math.round(f * 100)}%`;
        });
        status.textContent = "Uploaded. Parsing…";
        location.hash = caseHash(c.id, "overview");
      } catch (err) {
        status.textContent = "";
        toast(err.message);
        go.disabled = cancel.disabled = false;
        prog.hidden = true;
      }
    });
  };
  input.addEventListener("change", () => choose(input.files[0]));
  zone.addEventListener("dragover", e => { e.preventDefault(); zone.classList.add("over"); });
  zone.addEventListener("dragleave", () => zone.classList.remove("over"));
  zone.addEventListener("drop", e => { e.preventDefault(); zone.classList.remove("over"); choose(e.dataTransfer.files[0]); });
  return panel;
}

// ---------------------------------------------------------------- case shell
async function loadCase(id) {
  if (state.cur?.id !== id) {
    state.act = { q: "", agent: "", tool: "", attr: "", sid: "", prov: "", ext: false, limit: 300 };
    state.tl = { q: "", sid: "", prov: "", types: null, routine: false, limit: 400 };
    state.conv.q = "";
  }
  const data = await getJSON(`/api/cases/${encodeURIComponent(id)}`);
  const cur = state.cur && state.cur.id === id ? state.cur : { id };
  cur.case = data.case;
  cur.summary = data.summary;
  if (data.case.status === "ready" && !cur.records) {
    const text = await (await api(`/api/cases/${encodeURIComponent(id)}/records`)).text();
    cur.records = text.split("\n").filter(Boolean).map(l => JSON.parse(l));
    cur.idx = buildIndex(cur.records);
    state.tl.types = null;
  }
  if (data.case.status !== "ready") { cur.records = null; cur.idx = null; }
  state.cur = cur;
  setTz(cur.summary?.timezone?.used);
  return cur;
}

async function renderCase(app, r) {
  const cur = state.cur?.id === r.id && state.cur.records ? state.cur : await loadCase(r.id);
  const c = cur.case;
  document.title = `${c.name} · AlibiTrace`;
  $("#topbar-case").textContent = c.name;
  const page = h("div", { class: "page" });
  page.append(h("a", { class: "back", href: "#/" }, "← All cases"));

  if (c.status !== "ready") {
    page.append(caseStatus(cur));
    app.replaceChildren(page);
    if (c.status === "queued" || c.status === "parsing") {
      state.poll = setTimeout(async () => {
        const rr = route();
        if (rr.view === "case" && rr.id === r.id) { await loadCase(r.id); render(); }
      }, 1500);
    }
    return;
  }

  const sm = cur.summary || {};
  const idx = cur.idx;
  const head = h("div", { class: "case-head" },
    h("div", null,
      h("h1", null, c.name),
      h("div", { class: "meta" },
        h("span", null, `Host ${sm.input?.host || "unknown"}`),
        h("span", { class: "mono" }, c.file),
        h("span", null, `${fmtN(sm.records)} records`),
        h("span", null, `Parsed ${new Date(c.parse_finished_utc || c.created_utc).toLocaleString()}`))),
    h("div", { class: "row" },
      h("span", { class: "muted", style: null }, "Times in"),
      h("div", { class: "seg", role: "group", "aria-label": "Time zone" },
        h("button", { type: "button", "aria-pressed": String(!state.utc), onclick: () => { state.utc = false; render(); } }, `Local (${TZ.label})`),
        h("button", { type: "button", "aria-pressed": String(state.utc), onclick: () => { state.utc = true; render(); } }, "UTC"))));
  const tabs = [
    ["overview", "Overview", null],
    ["conversations", "Conversations", idx.sessionList.length],
    ["actions", "Actions", idx.actions.length],
    ["timeline", "Timeline", cur.records.length],
  ];
  const tabBar = h("nav", { class: "tabs", role: "tablist" }, tabs.map(([t, label, n]) =>
    h("a", { class: "tab", role: "tab", href: caseHash(r.id, t), "aria-selected": String(r.tab === t) }, label, n != null ? h("span", { class: "count" }, fmtN(n)) : null)));
  // #/case/<id>/record/<record id>: a link to one record, opened where it happened
  let linked = null;
  if (r.tab === "record") {
    linked = idx.byId.get(r.sub);
    if (linked && idx.sessions.has(linked.session_id) && idx.sessionList.includes(idx.sessions.get(linked.session_id))) {
      state.pendingScroll = linked.record_id;
      r = { ...r, tab: "conversations", sub: linked.session_id };
    } else {
      r = { ...r, tab: "timeline" };
      if (!linked) toast("That record is not in this case");
    }
    tabBar.querySelectorAll(".tab").forEach(t => t.setAttribute("aria-selected", String(t.getAttribute("href") === caseHash(cur.id, r.tab))));
  }
  page.append(head, tabBar);
  const body = h("div");
  page.append(body);
  app.replaceChildren(page);
  if (linked) requestAnimationFrame(() => openDrawer(linked));
  if (r.tab === "conversations") { page.classList.add("wide"); renderConversations(body, r.sub); }
  else if (r.tab === "actions") renderActions(body);
  else if (r.tab === "timeline") renderTimeline(body);
  else renderOverview(body);
}

function caseStatus(cur) {
  const c = cur.case;
  const card = h("div", { class: "card status-card" });
  card.append(h("h1", null, c.name), h("p", { class: "muted mono" }, `${c.file} · ${fmtBytes(c.size)}`));
  if (c.status === "queued" || c.status === "parsing") {
    card.append(h("div", { class: "row" }, h("span", { class: "spinner" }), h("strong", null, c.status === "queued" ? "Waiting to parse…" : "Parsing the collection…")),
      h("p", { class: "muted" }, "Extracting the archive, reading databases and logs, recovering deleted rows, carving swap and attributing actions. Large collections can take a few minutes."),
      c.progress ? h("div", { class: "progress-line" }, c.progress) : null);
  } else {
    card.append(h("p", null, statusBadge(c)),
      h("p", { class: "muted" }, c.status === "failed" ? "The parser could not finish this collection:" : "Parsing was interrupted."),
      c.error ? h("div", { class: "error-box" }, c.error) : null,
      reparseForm(cur));
  }
  return card;
}
function reparseForm(cur) {
  const tz = h("input", { class: "input", type: "text", value: cur.case.options?.tz || "", placeholder: "from the collection", "aria-label": "Time zone override" });
  const secrets = h("input", { type: "checkbox", checked: cur.case.options?.show_secrets || null });
  const go = h("button", { class: "btn", type: "button" }, "Parse again");
  go.addEventListener("click", async () => {
    go.disabled = true;
    try {
      await api(`/api/cases/${encodeURIComponent(cur.id)}/reparse`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ tz: tz.value, show_secrets: secrets.checked }) });
      state.cur = null;
      render();
    } catch (err) { toast(err.message); go.disabled = false; }
  });
  return h("div", { class: "stack section" },
    h("div", { class: "row" },
      h("label", { class: "field" }, h("span", null, "Time zone override"), tz),
      h("label", { class: "check" }, secrets, "Keep credentials"),
      go,
      h("button", { class: "btn danger", type: "button", onclick: () => deleteCase(cur.case) }, "Delete case")));
}

// ---------------------------------------------------------------- overview
function renderOverview(body) {
  const cur = state.cur, sm = cur.summary || {}, idx = cur.idx, c = cur.case;
  const counts = sm.counts || {};
  const msgs = cur.records.filter(r => r.artifact_type === "message");
  const prompts = msgs.filter(r => r.role === "user" && !r.extra?.synthetic).length;
  const replies = msgs.filter(r => r.role === "assistant" && r.content).length;
  const thoughts = msgs.filter(r => r.extra?.reasoning).length;
  const auto = idx.actions.filter(r => r.attribution === "autonomous").length;
  const notIntact = cur.records.filter(r => r.provenance !== "intact").length;
  const deleted = cur.records.filter(r => r.provenance.startsWith("recovered") || r.provenance.startsWith("carved")).length;
  const warnings = sm.warnings || [];
  const tile = (num, label, sub, cls = "") => h("div", { class: `card tile ${cls}` }, h("div", { class: "num" }, fmtN(num)), h("div", { class: "label" }, label), sub ? h("div", { class: "sub" }, sub) : null);

  body.append(h("div", { class: "tiles" },
    tile(idx.sessionList.length, "Sessions", "conversations with the agent"),
    tile(prompts, "Prompts", "typed by a person"),
    tile(replies, "Replies", `${fmtN(thoughts)} with recorded thinking`),
    tile(idx.actions.length, "Actions", "tool calls the agent made"),
    tile(auto, "Autonomous actions", "chosen by the agent itself", auto ? "warn" : ""),
    tile(deleted, "Deleted, recovered", `${fmtN(notIntact)} records not intact`, deleted ? "alert" : ""),
    tile(warnings.length, "Warnings", "from the parser", warnings.length ? "warn" : "")));

  // attribution
  const byAttr = {};
  for (const r of idx.actions) byAttr[r.attribution || "unattributed"] = (byAttr[r.attribution || "unattributed"] || 0) + 1;
  const total = idx.actions.length || 1;
  const attrCard = h("div", { class: "card card-pad" },
    h("div", { class: "section-title" }, h("h2", null, "Why the agent acted"), h("span", { class: "muted" }, "attribution of every tool call")),
    h("div", { class: "bar", role: "img", "aria-label": Object.entries(byAttr).map(([k, v]) => `${(ATTR[k] || [k])[0]} ${v}`).join(", ") },
      Object.keys(ATTR).filter(k => byAttr[k]).map(k => h("span", { class: ATTR[k][1], style: null, title: `${ATTR[k][0]}: ${byAttr[k]}`, "data-w": byAttr[k] / total }))),
    h("div", { class: "legend" }, Object.keys(ATTR).filter(k => byAttr[k]).map(k =>
      h("span", { title: help("attribution", k) }, h("i", { class: ATTR[k][1] }), `${ATTR[k][0]} `, h("strong", null, fmtN(byAttr[k]))))),
    idx.actions.some(r => r.trigger_is_external_content)
      ? h("p", { class: "help" }, h("span", { class: "badge danger" }, `${fmtN(idx.actions.filter(r => r.trigger_is_external_content).length)} after external content`), " actions chosen right after the agent read web, browser or file content, which is where prompt injection enters.")
      : null);
  attrCard.querySelectorAll(".bar > span").forEach(s => { s.style.width = `${Number(s.dataset.w) * 100}%`; });

  // tools used
  const byTool = {};
  for (const r of idx.actions) byTool[r.tool_name || "?"] = (byTool[r.tool_name || "?"] || 0) + 1;
  const tools = Object.entries(byTool).sort((a, b) => b[1] - a[1]);
  const max = tools[0]?.[1] || 1;
  const toolCard = h("div", { class: "card card-pad" },
    h("div", { class: "section-title" }, h("h2", null, "Tools used")),
    tools.length ? h("div", { class: "hbar" }, tools.slice(0, 12).flatMap(([t, n]) => {
      const fill = h("span");
      fill.style.width = `${(n / max) * 100}%`;
      return [h("button", { class: "linkish mono", type: "button", onclick: () => { state.act = { ...state.act, tool: t }; location.hash = caseHash(cur.id, "actions"); } }, t), h("div", { class: "track" }, fill), h("span", { class: "n" }, fmtN(n))];
    })) : h("p", { class: "muted" }, "No tool calls found."));
  body.append(h("div", { class: "grid-2 section" }, attrCard, toolCard));

  // sessions
  const sessRows = idx.sessionList.map(s => h("tr", { class: "click", onclick: () => { location.hash = caseHash(cur.id, "conversations", s.sid); } },
    h("td", { class: "faint" }, s.n),
    h("td", null, sessionTitleEl(s), h("div", { class: "faint mono" }, s.sid)),
    h("td", { class: "nowrap" }, badge("accent", sessionAgent(s))),
    h("td", null, badge("outline", channelLabel(s.rec?.channel || s.items[0]?.channel))),
    h("td", { class: "nowrap muted" }, s.start != null ? fmtTs(new Date(s.start).toISOString()) : "–"),
    h("td", { class: "nowrap" }, fmtN(s.prompts)),
    h("td", { class: "nowrap" }, fmtN(s.msgs)),
    h("td", { class: "nowrap" }, fmtN(s.calls), s.autonomous ? h("span", { class: "faint" }, ` (${fmtN(s.autonomous)} autonomous)`) : null),
    h("td", null, s.notIntact ? h("span", { class: "badge rec" }, `${fmtN(s.notIntact)} not intact`) : h("span", { class: "faint" }, "–"))));
  body.append(h("div", { class: "section" },
    h("div", { class: "section-title" }, h("h2", null, "Sessions"), h("span", { class: "muted" }, `times in ${tzLabel()}`)),
    h("div", { class: "card" }, sessRows.length ? h("div", { class: "table-wrap" }, h("table", { class: "table" },
      h("thead", null, h("tr", null, ["#", "Session", "Agent", "Channel", "Started", "Prompts", "Messages", "Actions", "Recovery"].map(t => h("th", null, t)))),
      h("tbody", null, sessRows))) : h("div", { class: "empty" }, "No agent sessions were found in this collection."))));

  // evidence + recovery
  const hermes = sm.hermes || [];
  const evidence = h("div", { class: "card card-pad" },
    h("div", { class: "section-title" }, h("h2", null, "Evidence")),
    h("dl", { class: "kv" },
      h("dt", null, "Uploaded file"), h("dd", { class: "mono" }, c.file),
      h("dt", null, "Size"), h("dd", null, fmtBytes(c.size)),
      h("dt", null, "SHA-256"), h("dd", { class: "mono" }, c.sha256, " ", h("button", { class: "btn tiny ghost", type: "button", onclick: () => copy(c.sha256) }, "Copy")),
      h("dt", null, "Host"), h("dd", null, `${sm.input?.host || "unknown"} (${sm.input?.os || "?"}, ${sm.input?.kind || "?"} input)`),
      h("dt", null, "Time zone"), h("dd", null, `${sm.timezone?.used || "UTC"}`, h("span", { class: "faint" }, sm.timezone?.method ? ` · ${sm.timezone.method}` : "")),
      h("dt", null, "Credentials"), h("dd", null, sm.secrets_redacted ? `redacted (${Object.entries(sm.redactions || {}).map(([k, v]) => `${v} ${k}`).join(", ") || "none found"})` : h("span", { class: "badge danger" }, "shown in full")),
      h("dt", null, "Parser"), h("dd", null, `AlibiTrace ${sm.version || ""}, schema ${sm.schema_version || ""}, ${sm.started_utc || ""}`)),
    h("div", { class: "row section" }, ["records.csv", "records.jsonl", "summary.json", "README.md", "parser.log"].map(f =>
      h("a", { class: "btn small", href: `/api/cases/${encodeURIComponent(cur.id)}/files/${f}`, download: f }, f))),
    reparseForm(cur));
  const integ = sm.integrity || {};
  const recovery = h("div", { class: "card card-pad" },
    h("div", { class: "section-title" }, h("h2", null, "Recovery and integrity")),
    hermes.map(hm => {
      const wal = hm.wal || {};
      const rec = hm.recovery?.recovered || {};
      return h("dl", { class: "kv" },
        h("dt", null, "Agent home"), h("dd", { class: "mono" }, hm.home),
        h("dt", null, "Live rows"), h("dd", null, `${fmtN(hm.sessions)} sessions, ${fmtN(hm.messages_live)} messages`),
        h("dt", null, "Write-ahead log"), h("dd", null, wal.present ? `${fmtN(wal.frames)} frames, ${fmtN(wal.stale_frames)} stale` : "none"),
        h("dt", null, "Recovered rows"), h("dd", null, Object.keys(rec).length
          ? Object.entries(rec).map(([table, v]) => `${table}: ${Object.entries(v).map(([k, n]) => `${fmtN(n)} ${k.replace(":", " in ")}`).join(", ")}`).join("; ")
          : "nothing deleted was found"));
    }),
    (sm.carving || []).map(cv => h("div", { class: "section" }, h("dl", { class: "kv" },
      h("dt", null, "Carved"), h("dd", { class: "mono" }, cv.file),
      h("dt", null, "Result"), h("dd", null, `${fmtBytes(cv.bytes)} scanned, ${fmtN(cv.new_records)} new records`)))),
    integ.checked != null ? h("div", { class: "section" }, h("dl", { class: "kv" },
      h("dt", null, "Hash check"), h("dd", null, `${fmtN(integ.matched)} of ${fmtN(integ.checked)} files match the hashes UAC took`,
        (integ.mismatched || []).length ? h("div", { class: "help" }, "Changed between UAC hashing and copying them (the agent was still running): ",
          integ.mismatched.map(m => m.path).join(", ")) : null))) : null,
    warnings.length ? h("div", { class: "section" }, h("h3", null, "Warnings"), h("ul", { class: "warnings" }, warnings.map(w => h("li", null, w)))) : null);
  body.append(h("div", { class: "grid-2 section" }, evidence, recovery));

  // glossary
  const gl = (title, kind, labels) => h("div", { class: "card card-pad" }, h("h2", null, title),
    h("div", { class: "glossary section" }, Object.keys(state.info?.help?.[kind] || {}).flatMap(k => [
      labels ? h("span", null, h("span", { class: `badge ${(labels[k] || [])[1] || ""}` }, (labels[k] || [k])[0])) : h("span", { class: "mono" }, k),
      h("span", { class: "muted" }, help(kind, k))])));
  body.append(h("div", { class: "grid-2 section" }, gl("Provenance: how a record was obtained", "provenance", PROV), gl("Attribution: why an action happened", "attribution", ATTR)));
}

// ---------------------------------------------------------------- conversations
function renderConversations(body, sid) {
  const idx = state.cur.idx;
  if (!idx.sessionList.length) {
    body.append(h("div", { class: "card empty" }, "No agent sessions were found in this collection."));
    return;
  }
  const sess = idx.sessions.get(sid) || idx.sessionList[0];
  const list = h("nav", { class: "card session-list", "aria-label": "Sessions" }, idx.sessionList.map(s =>
    h("button", {
      class: "session-item", type: "button", "aria-current": String(s === sess),
      onclick: () => { location.hash = caseHash(state.cur.id, "conversations", s.sid); },
    },
      h("div", { class: "t" }, sessionTitleEl(s, "span")),
      h("div", { class: "s" },
        h("span", null, s.start != null ? fmtTs(new Date(s.start).toISOString()) : "no time"),
        badge("accent", sessionAgent(s)),
        badge("outline", channelLabel(s.rec?.channel || s.items[0]?.channel)),
        h("span", null, `${fmtN(s.msgs)} msgs · ${fmtN(s.calls)} actions`),
        s.notIntact ? h("span", { class: "badge rec" }, "recovered") : null))));
  const main = h("div");
  body.append(h("div", { class: "conv" }, list, main));
  renderTranscript(main, sess);
}

function renderTranscript(main, s) {
  const o = state.conv;
  const target = state.pendingScroll && state.cur.idx.byId.get(state.pendingScroll);
  if (target && !["message", "tool_call", "tool_result", "file_operation"].includes(target.artifact_type)) o.logs = true;
  if (target) o.q = "";
  const toolbar = h("div", { class: "card conv-tools" });
  const search = h("input", { class: "input", type: "search", placeholder: "Find in this session", value: o.q, "aria-label": "Find in this session" });
  const opt = (k, label) => {
    const cb = h("input", { type: "checkbox", checked: o[k] || null });
    cb.addEventListener("change", () => { o[k] = cb.checked; draw(); });
    return h("label", { class: "check" }, cb, label);
  };
  toolbar.append(search, opt("thinking", "Expand thinking"), opt("outputs", "Expand outputs"), opt("logs", "Show log and system events"),
    h("span", { class: "spacer" }), h("span", { class: "faint" }, `Times in ${tzLabel()}`));
  const content = h("div");
  main.append(sessionCard(s), toolbar, content);
  let timer;
  search.addEventListener("input", () => { clearTimeout(timer); timer = setTimeout(() => { o.q = search.value; draw(); }, 200); });

  function draw() {
    const target = state.pendingScroll;
    content.replaceChildren(transcript(s));
    if (target) {
      state.pendingScroll = null;
      requestAnimationFrame(() => {
        const el = document.getElementById("rec-" + target);
        if (!el) return;
        el.closest("details")?.setAttribute("open", "");
        const item = el.classList.contains("item") ? el : el.closest(".item") || el;
        item.scrollIntoView({ block: "center" });
        item.classList.add("flash");
      });
    }
  }
  draw();
}

function sessionCard(s) {
  const r = s.rec;
  const x = r?.extra || {};
  const idx = state.cur.idx;
  const card = h("div", { class: "card session-card" });
  card.append(h("div", { class: "row" },
    sessionTitleEl(s, "h2"),
    r ? provBadge(r) : h("span", { class: "badge rec" }, "No session row: rebuilt from messages and logs"),
    h("span", { class: "spacer" }), r ? inspectBtn(r) : null));
  const kv = [];
  const pair = (k, v) => { if (v != null && v !== "") kv.push(h("dt", null, k), h("dd", null, v)); };
  pair("Agent", sessionAgent(s));
  pair("Session ID", h("span", { class: "mono" }, s.sid));
  pair("Channel", [channelLabel(r?.channel || s.items[0]?.channel), x.display_name ? ` · ${x.display_name}` : "", x.user_id ? ` (user ${x.user_id})` : ""].join(""));
  pair("Started", r?.timestamp_utc ? fmtTs(r.timestamp_utc) : s.first != null ? fmtTs(new Date(s.first).toISOString()) : null);
  pair("Ended", x.ended_utc ? `${fmtTs(x.ended_utc)}${x.end_reason ? ` (${x.end_reason})` : ""}` : x.end_reason || null);
  pair("Model", r?.model || s.items.find(i => i.model)?.model);
  pair("Model server", x.billing_base_url ? h("span", { class: "mono" }, x.billing_base_url) : null);
  const firstPrompt = s.items.find(i => i.artifact_type === "message" && i.role === "user" && i.content);
  pair("First prompt", firstPrompt ? h("button", { class: "linkish", type: "button", onclick: () => showInConversation(firstPrompt) }, clip(oneLine(firstPrompt.content), 200)) : null);
  pair("Activity", `${fmtN(s.prompts)} prompts, ${fmtN(s.msgs)} messages, ${fmtN(s.calls)} actions${x.api_call_count != null ? `, ${fmtN(x.api_call_count)} model calls` : ""}`);
  if (x.input_tokens != null) pair("Tokens", `${fmtN(x.input_tokens)} in, ${fmtN(x.output_tokens)} out`);
  pair("Working directory", x.cwd ? h("span", { class: "mono" }, x.cwd) : null);
  pair("Profile", x.profile_name);
  card.append(h("dl", { class: "kv" }, kv));
  const sp = x.system_prompt_hash ? idx.prompts.get(x.system_prompt_hash) : null;
  if (sp) {
    card.append(h("div", { class: "sysprompt" }, fold(
      [h("span", null, "System prompt"), h("span", { class: "faint" }, `${fmtN(sp.content?.length)} chars · the standing instructions the agent ran under in this session`)],
      [longText(sp.content, "out", 20000), h("div", { class: "row more" }, inspectBtn(sp))])));
  } else if (x.system_prompt_hash) {
    card.append(h("p", { class: "help" }, `System prompt ${x.system_prompt_hash.slice(0, 12)}… is referenced but was not found in the collection.`));
  }
  return card;
}

function matches(r, q) {
  if (!q) return true;
  q = q.toLowerCase();
  return [r.content, r.tool_name, r.tool_args, r.tool_result, r.extra?.reasoning]
    .some(v => v && String(v).toLowerCase().includes(q));
}

function transcript(s) {
  const o = state.conv, idx = state.cur.idx;
  const frag = h("div");
  const paired = new Set();
  for (const r of s.items) {
    if (r.artifact_type === "tool_call" && r.tool_call_id) {
      const res = idx.results.get(key(r.session_id, r.tool_call_id));
      if (res) paired.add(res.record_id);
    }
  }
  let turn = null, n = 0, shown = 0;
  const startTurn = (r, label) => {
    n++;
    turn = h("section", { class: "turn" });
    const agent = r && (r.extra?.synthetic || (r.channel || "").startsWith("fork:"));
    turn.append(h("div", { class: "turn-head" },
      h("span", null, label || (agent ? `Turn ${n} · started by the agent` : `Turn ${n}`)),
      r?.timestamp_utc ? h("span", null, fmtTs(r.timestamp_utc)) : null));
    frag.append(turn);
  };
  for (const r of s.items) {
    const t = r.artifact_type;
    if (t === "message" && r.role === "user") startTurn(r);
    if (paired.has(r.record_id) || t === "file_operation") continue;
    const conversational = t === "message" || t === "tool_call" || t === "tool_result";
    if (!conversational && !o.logs) continue;
    if (t === "message" && !r.content && !r.extra?.reasoning && !o.logs) continue;
    if (o.q && !matches(r, o.q) && !(t === "tool_call" && matches(idx.results.get(key(r.session_id, r.tool_call_id)) || {}, o.q))) continue;
    if (!turn) startTurn(null, "Before the first prompt");
    turn.append(t === "message" ? messageItem(r) : t === "tool_call" ? callItem(r) : t === "tool_result" ? orphanResult(r) : eventItem(r));
    shown++;
  }
  frag.querySelectorAll(".turn").forEach(sec => { if (sec.children.length === 1) sec.remove(); });
  if (!shown) frag.append(h("div", { class: "card empty" }, o.q ? `Nothing in this session matches “${o.q}”.` : "No messages were recovered for this session."));
  return frag;
}

function thinkingBlock(text) {
  const first = oneLine(text).slice(0, 220);
  return h("details", { class: "fold thinking", open: state.conv.thinking },
    h("summary", null, h("span", null, "Thinking"), h("span", { class: "think-preview" }, first), h("span", { class: "faint" }, `${fmtN(text.length)} chars`)),
    h("div", { class: "fold-body" }, text));
}

function messageItem(r) {
  const role = r.role || "unknown";
  const who = { user: "User", assistant: "Assistant", system: "System", session_meta: "Session marker" }[role] || role;
  const el = h("article", { class: `item msg role-${role}${r.provenance !== "intact" ? " not-intact" : ""}`, id: "rec-" + r.record_id });
  el.append(h("div", { class: "item-head" },
    h("span", { class: "who" }, who),
    h("span", { class: "time" }, fmtTs(r.timestamp_utc, false)),
    r.extra?.synthetic ? h("span", { class: "badge warn", title: r.extra.synthetic }, "Injected by Hermes, not typed") : null,
    (r.channel || "").startsWith("fork:") ? h("span", { class: "badge outline" }, r.channel.slice(5)) : null,
    provBadge(r),
    r.content_truncated ? h("span", { class: "badge", title: r.notes || "Only part of the text survives" }, "Truncated") : null,
    h("span", { class: "actions" }, inspectBtn(r))));
  if (r.extra?.reasoning) el.append(thinkingBlock(r.extra.reasoning));
  if (r.content) {
    if (role === "assistant") {
      const rendered = markdown(r.content);
      const raw = h("div", { class: "text", hidden: true }, r.content);
      const toggle = h("button", { class: "btn tiny ghost", type: "button" }, "Raw text");
      toggle.addEventListener("click", () => {
        raw.hidden = !raw.hidden; rendered.hidden = !raw.hidden;
        toggle.textContent = raw.hidden ? "Raw text" : "Formatted";
      });
      el.querySelector(".actions").prepend(toggle);
      el.append(rendered, raw);
    } else {
      el.append(h("div", { class: "text" }, r.content));
    }
  } else if (!r.extra?.reasoning) {
    el.append(h("div", { class: "faint" }, "(no text)"));
  }
  if (r.provenance === "recovered_fts") el.append(ftsHelp(r));
  return el;
}

function ftsHelp(r) {
  const f = r.extra?.fts || {};
  const bits = ["Rebuilt from the search index after deletion", f.case, f.complete === false ? `partial (${f.coverage})` : null,
    f.session_basis ? `session: ${f.session_basis}` : null, f.role_basis ? `role: ${f.role_basis}` : null];
  return h("div", { class: "help" }, bits.filter(Boolean).join(" · ") + ".");
}

function argsView(r) {
  const p = argPrimary(r.tool_name, r.tool_args);
  const out = [];
  if (!p.a) {
    if (p.text) out.push(longText(p.text, "code"));
    return out;
  }
  if (p.key) {
    out.push(h("div", { class: "arg-label" }, p.key));
    out.push(longText(p.text, p.key === "command" ? "code cmd" : "code", 8000));
  }
  const rest = Object.entries(p.a).filter(([k]) => k !== p.key);
  if (rest.length) {
    out.push(h("dl", { class: "arg-list" }, rest.flatMap(([k, v]) => [
      h("dt", null, k), h("dd", null, clip(typeof v === "string" ? v : JSON.stringify(v), 600))])));
  }
  return out;
}

function resultView(text) {
  const j = parseJSON(text);
  if (j && typeof j === "object" && !Array.isArray(j)) {
    const k = ["output", "stdout", "content", "result", "text", "error"].find(x => typeof j[x] === "string" && j[x]);
    if (k) {
      const meta = Object.entries(j).filter(([x, v]) => x !== k && v != null && typeof v !== "object");
      return [
        meta.length ? h("dl", { class: "arg-list" }, meta.flatMap(([x, v]) => [h("dt", null, x), h("dd", null, clip(String(v), 300))])) : null,
        longText(j[k]),
      ];
    }
    return [longText(JSON.stringify(j, null, 2))];
  }
  return [longText(text)];
}

function callItem(r) {
  const idx = state.cur.idx;
  const res = r.tool_call_id ? idx.results.get(key(r.session_id, r.tool_call_id)) : null;
  const ops = r.tool_call_id ? idx.fileOps.get(key(r.session_id, r.tool_call_id)) || [] : [];
  const status = res?.tool_status || r.tool_status;
  const el = h("article", { class: `item call${r.provenance !== "intact" ? " not-intact" : ""}`, id: "rec-" + r.record_id });
  el.append(h("div", { class: "item-head" },
    h("span", { class: "who" }, "Action"),
    h("span", { class: "badge tool" }, r.tool_name || "unknown tool"),
    h("span", { class: "time" }, fmtTs(r.timestamp_utc, false)),
    attrBadge(r), extBadge(r), provBadge(r),
    r.extra?.duration_s != null ? h("span", { class: "faint" }, fmtDuration(r.extra.duration_s)) : null,
    h("span", { class: "faint" }, `#${r._n}`),
    h("span", { class: "actions" }, inspectBtn(r))));
  el.append(...argsView(r));
  if (ops.length) {
    el.append(h("ul", { class: "files" }, ops.map(f => h("li", null, `${f.extra?.operation || "access"} ${f.content}`,
      f.extra?.file_times?.mtime ? h("span", { class: "faint" }, ` · file modified ${fmtTs(f.extra.file_times.mtime)}`) : null))));
  }
  if (r.attribution === "autonomous" && r.proximate_trigger_id) {
    const trig = idx.byId.get(r.proximate_trigger_id);
    el.append(h("div", { class: "why" }, "Chosen after reading:", recordLink(r.proximate_trigger_id, trig ? summarize(trig, 100) : null)));
  }
  if (res) {
    el.append(fold([
      h("span", null, "Output"),
      status ? h("span", { class: `badge ${status === "error" || status === "failed" ? "danger" : "ok"}` }, status) : null,
      h("span", { class: "faint" }, `${fmtN((res.tool_result || "").length)} chars · ${fmtTs(res.timestamp_utc, false)}`),
      provBadge(res),
    ], [h("div", { id: "rec-" + res.record_id }), ...resultView(res.tool_result), h("div", { class: "row more" }, inspectBtn(res))], { open: state.conv.outputs, cls: "result" }));
  } else {
    el.append(h("div", { class: "help" }, r.provenance === "log_only"
      ? "Known only from the agent log: the arguments and output were not stored."
      : r.provenance === "recovered_fts"
        ? "Rebuilt from the search index: arguments are the indexed words only and the call id is lost, so any rebuilt output appears separately below."
        : "No stored output for this call."));
  }
  return el;
}

function orphanResult(r) {
  const el = h("article", { class: "item orphan-result", id: "rec-" + r.record_id });
  el.append(h("div", { class: "item-head" },
    h("span", { class: "who" }, "Tool output"), h("span", { class: "badge tool" }, r.tool_name || "?"),
    h("span", { class: "time" }, fmtTs(r.timestamp_utc, false)), provBadge(r),
    h("span", { class: "faint" }, "the call that produced it was not found"),
    h("span", { class: "actions" }, inspectBtn(r))));
  el.append(...resultView(r.tool_result));
  return el;
}

function eventItem(r) {
  return h("div", { class: "item event", id: "rec-" + r.record_id },
    h("div", { class: "item-head" },
      h("span", { class: "time" }, fmtTs(r.timestamp_utc, false)),
      h("span", { class: `type-label type-${r.artifact_type}` }, TYPE_LABEL[r.artifact_type] || r.artifact_type),
      provBadge(r),
      h("span", { class: "txt" }, clip(oneLine(r.content), 300)),
      h("span", { class: "actions" }, inspectBtn(r))));
}

// ---------------------------------------------------------------- actions
function renderActions(body) {
  const cur = state.cur, idx = cur.idx, f = state.act;
  const tools = {};
  const agents = {};
  for (const r of idx.actions) {
    tools[r.tool_name || "?"] = (tools[r.tool_name || "?"] || 0) + 1;
    const a = agentLabel(r, idx.sessions.get(r.session_id));
    agents[a] = (agents[a] || 0) + 1;
  }
  const sel = (k, label, opts) => {
    const s = h("select", { class: "input", "aria-label": label }, opts.map(([v, t]) => h("option", { value: v, selected: f[k] === v || null }, t)));
    s.addEventListener("change", () => { f[k] = s.value; f.limit = 300; draw(); });
    return h("label", { class: "field" }, h("span", null, label), s);
  };
  const q = h("input", { class: "input", type: "search", placeholder: "Command, code, path, output…", value: f.q, "aria-label": "Search actions" });
  let timer;
  q.addEventListener("input", () => { clearTimeout(timer); timer = setTimeout(() => { f.q = q.value; f.limit = 300; draw(); }, 200); });
  const ext = h("input", { type: "checkbox", checked: f.ext || null });
  ext.addEventListener("change", () => { f.ext = ext.checked; draw(); });
  const csv = h("button", { class: "btn small", type: "button" }, "Export CSV");
  body.append(h("div", { class: "card filters" },
    h("label", { class: "field grow" }, h("span", null, "Search"), q),
    sel("agent", "Agent", [["", "All agents"], ...Object.entries(agents).sort((a, b) => b[1] - a[1]).map(([a, n]) => [a, `${a || "?"} (${n})`])]),
    sel("tool", "Tool", [["", "All tools"], ...Object.entries(tools).sort((a, b) => b[1] - a[1]).map(([t, n]) => [t, `${t} (${n})`])]),
    sel("attr", "Why", [["", "Any reason"], ...Object.keys(ATTR).map(k => [k, ATTR[k][0]])]),
    sel("sid", "Session", [["", "All sessions"], ...idx.sessionList.map(s => [s.sid, `${s.n}. ${clip(sessionTitle(s), 40)}`])]),
    sel("prov", "Source", [["", "Any source"], ["intact", "Intact"], ["recovered", "Deleted, recovered"], ["log_only", "Log only"], ["carved", "Carved"]]),
    h("label", { class: "check" }, ext, "Only after external content"),
    h("span", { class: "spacer" }), csv));
  const count = h("p", { class: "result-count" });
  const tableCard = h("div", { class: "card" });
  body.append(count, tableCard);

  function filtered() {
    const ql = f.q.toLowerCase();
    return idx.actions.filter(r =>
      (!f.agent || agentLabel(r, idx.sessions.get(r.session_id)) === f.agent) &&
      (!f.tool || (r.tool_name || "?") === f.tool) &&
      (!f.attr || (r.attribution || "unattributed") === f.attr) &&
      (!f.sid || r.session_id === f.sid) &&
      (!f.prov || r.provenance.startsWith(f.prov)) &&
      (!f.ext || r.trigger_is_external_content) &&
      (!ql || [r.tool_name, r.tool_args, idx.results.get(key(r.session_id, r.tool_call_id))?.tool_result]
        .some(v => v && String(v).toLowerCase().includes(ql))));
  }
  function draw() {
    const rows = filtered();
    count.textContent = `${fmtN(rows.length)} of ${fmtN(idx.actions.length)} actions · times in ${tzLabel()} · click a row for full details`;
    if (!rows.length) { tableCard.replaceChildren(h("div", { class: "empty" }, "No actions match these filters.")); return; }
    const body = rows.slice(0, f.limit).map(r => {
      const res = r.tool_call_id ? idx.results.get(key(r.session_id, r.tool_call_id)) : null;
      const s = idx.sessions.get(r.session_id);
      const status = res?.tool_status || r.tool_status;
      return h("tr", { class: "click", onclick: () => openDrawer(r) },
        h("td", { class: "num" }, r._n),
        h("td", { class: "time" }, fmtTs(r.timestamp_utc)),
        h("td", { class: "nowrap" }, badge("accent", agentLabel(r, s))),
        h("td", null, h("span", { class: "badge tool" }, r.tool_name || "?")),
        h("td", { class: "what" }, clip(actionSummary(r), 240),
          r.originating_instruction_text ? h("div", { class: "sub" }, "For: ", h("q", null, clip(oneLine(r.originating_instruction_text), 120))) : null),
        h("td", null, h("div", { class: "row" }, attrBadge(r), extBadge(r))),
        h("td", null, status ? h("span", { class: `badge ${status === "error" || status === "failed" ? "danger" : "ok"}` }, status) : h("span", { class: "faint" }, "–"),
          res ? h("div", { class: "faint" }, `${fmtN((res.tool_result || "").length)} chars`) : null),
        h("td", { class: "nowrap" }, h("button", {
          class: "linkish", type: "button", title: `${sessionTitle(s)}: show this action in the conversation`,
          onclick: e => { e.stopPropagation(); showInConversation(r); },
        }, `S${s?.n ?? "?"} · ${clip(sessionTitle(s), 18)}`)),
        h("td", null, provBadge(r, true)));
    });
    const more = rows.length > f.limit
      ? h("div", { class: "empty" }, h("button", { class: "btn", type: "button", onclick: () => { f.limit += 500; draw(); } }, `Show ${fmtN(Math.min(500, rows.length - f.limit))} more`))
      : null;
    tableCard.replaceChildren(h("div", { class: "table-wrap" }, h("table", { class: "table actions-table" },
      h("thead", null, h("tr", null, ["#", `Time (${tzLabel()})`, "Agent", "Tool", "What it did", "Why", "Result", "Session", "Source"].map(t => h("th", null, t)))),
      h("tbody", null, body))), more);
  }
  csv.addEventListener("click", () => exportActions(filtered()));
  draw();
}

function exportActions(rows) {
  const idx = state.cur.idx;
  const cols = ["n", "timestamp_utc", "local_time", "session_id", "session_title", "app", "agent", "tool_name", "tool_args", "attribution", "attribution_basis",
    "trigger_is_external_content", "originating_instruction_text", "tool_status", "tool_result", "provenance", "source_original_path", "sqlite_rowid", "record_id"];
  const esc = v => {
    const s = v == null ? "" : String(v);
    return /[",\n\r]/.test(s) || /^[=+\-@]/.test(s) ? `"${(/^[=+\-@]/.test(s) ? "'" : "") + s.replace(/"/g, '""')}"` : s;
  };
  const lines = [cols.join(",")];
  for (const r of rows) {
    const res = r.tool_call_id ? idx.results.get(key(r.session_id, r.tool_call_id)) : null;
    const s = idx.sessions.get(r.session_id);
    const v = {
      ...r, n: r._n, local_time: fmtTs(r.timestamp_utc), session_title: s?.rec?.content || "", agent: agentLabel(r, s),
      tool_status: res?.tool_status || r.tool_status, tool_result: res?.tool_result,
    };
    lines.push(cols.map(c => esc(v[c])).join(","));
  }
  const blob = new Blob(["﻿" + lines.join("\r\n")], { type: "text/csv" });
  const a = h("a", { href: URL.createObjectURL(blob), download: `${state.cur.id}-actions.csv` });
  document.body.append(a);
  a.click();
  setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
}

function showInConversation(r) {
  state.pendingScroll = r.record_id;
  closeDrawer();
  const h2 = caseHash(state.cur.id, "conversations", r.session_id);
  if (location.hash === h2) render(); else location.hash = h2;
}

// ---------------------------------------------------------------- timeline
function renderTimeline(body) {
  const cur = state.cur, idx = cur.idx, f = state.tl;
  const types = Object.keys(idx.typeCounts).sort((a, b) => idx.typeCounts[b] - idx.typeCounts[a]);
  if (!f.types) f.types = new Set(types);
  const routineCount = cur.records.filter(r => r.artifact_type === "log_event" && r.extra?.log_kind === "other").length;
  const chips = h("div", { class: "chips", role: "group", "aria-label": "Record types" }, types.map(t => {
    const b = h("button", { class: "chip", type: "button", "aria-pressed": String(f.types.has(t)), title: help("artifact_type", t) },
      TYPE_LABEL[t] || t, h("span", { class: "n" }, fmtN(idx.typeCounts[t])));
    b.addEventListener("click", () => {
      if (f.types.has(t)) f.types.delete(t); else f.types.add(t);
      b.setAttribute("aria-pressed", String(f.types.has(t)));
      f.limit = 400; draw();
    });
    return b;
  }), h("button", { class: "chip", type: "button", onclick: () => { f.types = new Set(types); render(); } }, "All"),
  h("button", { class: "chip", type: "button", onclick: () => { f.types = new Set(["session", "message", "tool_call", "tool_result", "file_operation", "deletion_indicator"]); render(); } }, "Agent activity only"));
  const q = h("input", { class: "input", type: "search", placeholder: "Search all records", value: f.q, "aria-label": "Search records" });
  let timer;
  q.addEventListener("input", () => { clearTimeout(timer); timer = setTimeout(() => { f.q = q.value; f.limit = 400; draw(); }, 200); });
  const sid = h("select", { class: "input", "aria-label": "Session" }, [["", "All sessions"], ["-", "Outside any session"], ...idx.sessionList.map(s => [s.sid, `${s.n}. ${clip(sessionTitle(s), 40)}`])]
    .map(([v, t]) => h("option", { value: v, selected: f.sid === v || null }, t)));
  sid.addEventListener("change", () => { f.sid = sid.value; f.limit = 400; draw(); });
  const prov = h("select", { class: "input", "aria-label": "Source" }, [["", "Any source"], ["intact", "Intact"], ["recovered", "Deleted, recovered"], ["log_only", "Log only"], ["carved", "Carved"]]
    .map(([v, t]) => h("option", { value: v, selected: f.prov === v || null }, t)));
  prov.addEventListener("change", () => { f.prov = prov.value; f.limit = 400; draw(); });
  const routine = h("input", { type: "checkbox", checked: f.routine || null });
  routine.addEventListener("change", () => { f.routine = routine.checked; draw(); });
  body.append(h("div", { class: "card filters" },
    h("label", { class: "field grow" }, h("span", null, "Search"), q),
    h("label", { class: "field" }, h("span", null, "Session"), sid),
    h("label", { class: "field" }, h("span", null, "Source"), prov),
    h("label", { class: "check" }, routine, `Include routine log lines (${fmtN(routineCount)})`)), chips);
  const count = h("p", { class: "result-count" });
  const list = h("div", { class: "card tl" });
  body.append(count, list);

  function draw() {
    const ql = f.q.toLowerCase();
    const rows = idx.timeline.filter(r =>
      f.types.has(r.artifact_type) &&
      (f.routine || !(r.artifact_type === "log_event" && r.extra?.log_kind === "other")) &&
      (!f.sid || (f.sid === "-" ? !r.session_id : r.session_id === f.sid)) &&
      (!f.prov || r.provenance.startsWith(f.prov)) &&
      (!ql || [r.content, r.tool_name, r.tool_args, r.tool_result, r.extra?.reasoning, r.source_original_path]
        .some(v => v && String(v).toLowerCase().includes(ql))));
    count.textContent = `${fmtN(rows.length)} of ${fmtN(cur.records.length)} records · times in ${tzLabel()} · click a row for full details`;
    if (!rows.length) { list.replaceChildren(h("div", { class: "empty" }, "No records match these filters.")); return; }
    const out = [];
    let day = null;
    for (const r of rows.slice(0, f.limit)) {
      const ms = tsMs(r.timestamp_utc);
      const d = ms == null ? "No timestamp" : tsParts(ms).date;
      if (d !== day) { day = d; out.push(h("div", { class: "day" }, d)); }
      const s = r.session_id ? idx.sessions.get(r.session_id) : null;
      out.push(h("button", { class: "tl-row", type: "button", onclick: () => openDrawer(r) },
        h("span", { class: "time" }, ms == null ? "–" : tsParts(ms).time),
        h("span", { class: `type-label type-${r.artifact_type}` }, TYPE_LABEL[r.artifact_type] || r.artifact_type),
        h("span", { class: "sum" }, s ? h("span", { class: "sess" }, `S${s.n ?? "?"}`) : null, summarize(r, 400)),
        h("span", { class: "tags" }, attrBadge(r), provBadge(r))));
    }
    if (rows.length > f.limit) {
      out.push(h("div", { class: "empty" }, h("button", { class: "btn", type: "button", onclick: () => { f.limit += 1000; draw(); } },
        `Show ${fmtN(Math.min(1000, rows.length - f.limit))} more`)));
    }
    list.replaceChildren(...out);
  }
  draw();
}

// ---------------------------------------------------------------- record drawer
function closeDrawer() {
  $("#drawer").hidden = true;
  $("#drawer-backdrop").hidden = true;
  state.drawerStack = [];
  state.drawerShown = null;
}
/* push: keep the record on screen in the Back history (following a link inside the drawer).
   back: we are returning through that history, so leave it alone. */
function openDrawer(r, push = false, back = false) {
  if (!back) {
    if (push && state.drawerShown && !$("#drawer").hidden) state.drawerStack.push(state.drawerShown);
    else state.drawerStack = [];
  }
  state.drawerShown = r;
  const idx = state.cur.idx;
  const d = $("#drawer");
  const sec = (title, ...kids) => h("section", { class: "drawer-section" }, h("h3", null, title), ...kids);
  const kv = pairs => h("dl", { class: "kv" }, pairs.filter(([, v]) => v != null && v !== "" && v !== false).flatMap(([k, v]) => [h("dt", null, k), h("dd", null, v)]));
  const title = TYPE_LABEL[r.artifact_type] + (r.tool_name ? ` · ${r.tool_name}` : r.role ? ` · ${r.role}` : "");
  const s = r.session_id ? idx.sessions.get(r.session_id) : null;

  const parts = [];
  parts.push(sec("When and where", kv([
    [`Time (${TZ.label})`, r.timestamp_utc ? fmtTs(r.timestamp_utc, true, false) : "no timestamp"],
    ["Time (UTC)", r.timestamp_utc],
    ["Time comes from", r.timestamp_origin],
    ["Session", s ? h("span", null, `${s.n}. ${sessionTitle(s)} `, h("span", { class: "faint mono" }, r.session_id)) : r.session_id],
    ["Agent", agentLabel(r, s)], ["Channel", r.channel], ["Model", r.model], ["Run", r.run_id], ["Sequence", r.sequence], ["Host", r.host],
  ])));
  if (s && ["message", "tool_call", "tool_result", "file_operation", "log_event"].includes(r.artifact_type)) {
    parts[0].append(h("div", { class: "row more" }, h("button", { class: "btn small", type: "button", onclick: () => showInConversation(r) }, "Show in conversation")));
  }

  if (r.artifact_type === "tool_call" || r.attribution) {
    const trig = r.proximate_trigger_id ? idx.byId.get(r.proximate_trigger_id) : null;
    parts.push(sec("Why it happened", kv([
      ["Attribution", r.attribution ? h("span", null, attrBadge(r), h("div", { class: "help" }, help("attribution", r.attribution))) : "not attributed"],
      ["Linked by", r.attribution_basis ? h("span", null, r.attribution_basis, h("div", { class: "help" }, help("attribution_basis", r.attribution_basis))) : null],
      ["Instruction", r.originating_instruction_id ? recordLink(r.originating_instruction_id, r.originating_instruction_text || null) : r.originating_instruction_text],
      ["Triggered by", trig ? recordLink(trig.record_id) : r.proximate_trigger_id],
      ["External content", r.trigger_is_external_content ? extBadge(r) : null],
    ])));
  }

  if (r.artifact_type === "tool_call") {
    const msg = r.extra?.message_rowid != null ? idx.assistantByRow.get(key(r.session_id, r.extra.message_rowid)) : null;
    if (msg?.extra?.reasoning) parts.push(sec("Thinking before this action", h("div", { class: "text" }, msg.extra.reasoning)));
    const args = parseJSON(r.tool_args);
    parts.push(sec("Arguments", longText(args && typeof args === "object" ? JSON.stringify(args, null, 2) : r.tool_args ?? "(none stored)", "code", 50000)));
    const res = r.tool_call_id ? idx.results.get(key(r.session_id, r.tool_call_id)) : null;
    if (res) parts.push(sec(`Output · ${res.tool_status || "result"}`, longText(res.tool_result, "out", 50000), h("div", { class: "row more" }, recordLink(res.record_id, "Open the output record"))));
    const ops = r.tool_call_id ? idx.fileOps.get(key(r.session_id, r.tool_call_id)) : null;
    if (ops?.length) parts.push(sec("Files", h("ul", { class: "files" }, ops.map(o => h("li", null, recordLink(o.record_id, `${o.extra?.operation} ${o.content}`))))));
  } else if (r.artifact_type === "tool_result") {
    const call = r.tool_call_id ? idx.callByKey.get(key(r.session_id, r.tool_call_id)) : null;
    if (call) parts.push(sec("Produced by", recordLink(call.record_id)));
    parts.push(sec("Output", longText(r.tool_result, "out", 50000)));
  } else {
    if (r.extra?.reasoning) parts.push(sec("Thinking", h("div", { class: "text" }, r.extra.reasoning)));
    if (r.content) parts.push(sec("Content", longText(r.content, "out", 50000)));
  }
  if (r.corroborated_by?.length) {
    parts.push(sec("Corroborated by", h("ul", { class: "files" }, r.corroborated_by.map(id => h("li", null, recordLink(id))))));
  }
  parts.push(sec("Source", kv([
    ["Provenance", h("span", null, provBadge(r, true), h("div", { class: "help" }, help("provenance", r.provenance)))],
    ["Original path", r.source_original_path ? h("span", { class: "mono" }, r.source_original_path) : null],
    ["In the collection", r.source_file ? h("span", { class: "mono" }, r.source_file) : null],
    ["SQLite", r.sqlite_table ? `${r.sqlite_table}${r.sqlite_rowid != null ? ` row ${r.sqlite_rowid}` : ""}${r.sqlite_page != null ? `, page ${r.sqlite_page}` : ""}` : null],
    ["WAL frame", r.wal_frame != null ? `${r.wal_frame}${r.wal_salt_generation ? ` (generation ${r.wal_salt_generation})` : ""}` : null],
    ["Byte offset", r.source_offset],
    ["File SHA-256", r.source_sha256 ? h("span", { class: "mono" }, r.source_sha256) : null],
    ["Notes", r.notes],
    ["Record ID", h("span", { class: "mono" }, r.record_id)],
  ])));
  const extra = { ...(r.extra || {}) };
  delete extra.reasoning;
  if (Object.keys(extra).length) parts.push(sec("Application details", longText(JSON.stringify(extra, null, 2), "code", 20000)));
  parts.push(sec("Raw record", fold("Show the record exactly as the parser wrote it",
    [longText(JSON.stringify(r, null, 2), "code", 200000), h("div", { class: "row more" }, h("button", { class: "btn small", type: "button", onclick: () => copy(JSON.stringify(r, null, 2)) }, "Copy JSON"))])));
  const link = `${location.origin}/${caseHash(state.cur.id, "record", r.record_id)}`;
  parts[0].append(h("div", { class: "row more" }, h("button", { class: "btn small", type: "button", title: link, onclick: () => copy(link) }, "Copy link to this record")));

  const backBtn = state.drawerStack.length
    ? h("button", { class: "btn small", type: "button", onclick: () => openDrawer(state.drawerStack.pop(), false, true) }, "← Back")
    : null;
  d.replaceChildren(
    h("div", { class: "drawer-head" }, backBtn, h("h2", { title }, title), provBadge(r), h("button", { class: "btn small", type: "button", onclick: closeDrawer, "aria-label": "Close details" }, "Close")),
    h("div", { class: "drawer-body" }, parts));
  d.hidden = false;
  $("#drawer-backdrop").hidden = false;
  d.scrollTop = 0;
  d.focus();
}

// ---------------------------------------------------------------- theme and start-up
function applyTheme(mode) {
  if (mode === "light" || mode === "dark") document.documentElement.dataset.theme = mode;
  else delete document.documentElement.dataset.theme;
  $("#theme-toggle").textContent = `Theme: ${mode}`;
}
function initTheme() {
  let mode = "auto";
  try { mode = localStorage.getItem("alibitrace-theme") || "auto"; } catch { /* storage unavailable */ }
  applyTheme(mode);
  $("#theme-toggle").addEventListener("click", () => {
    mode = mode === "auto" ? "light" : mode === "light" ? "dark" : "auto";
    try { localStorage.setItem("alibitrace-theme", mode); } catch { /* ignore */ }
    applyTheme(mode);
  });
}

document.addEventListener("keydown", e => {
  if (e.key === "Escape" && !$("#drawer").hidden) closeDrawer();
});
document.addEventListener("DOMContentLoaded", async () => {
  initTheme();
  $("#drawer-backdrop").addEventListener("click", closeDrawer);
  window.addEventListener("hashchange", render);
  try { state.info = await getJSON("/api/info"); } catch { state.info = null; }
  render();
});
