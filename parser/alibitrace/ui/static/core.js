"use strict";
/* AlibiTrace UI / Shared helpers: DOM builder, server calls, state, time. Loaded as a classic script; shares globals with the other files (see index.html for order). */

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
// a model's thinking: Hermes/LM Studio store it as reasoning, Ollama as thinking
const thinkingOf = r => r?.extra?.reasoning || r?.extra?.thinking || r?.extra?.reasoning_content || "";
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

// ---------------------------------------------------------------- missing evidence (summary.gaps)
const GAP_LABEL = {
  prompts: ["prompt", "prompts"], agent_turns: ["agent-initiated turn", "agent-initiated turns"],
  actions: ["action", "actions"], tool_outputs: ["tool output", "tool outputs"], messages: ["message", "messages"],
  session_row: ["session row", "session rows"], message_ids: ["message row", "message rows"],
};
const gapLabel = (what, n) => (GAP_LABEL[what] || [what, what])[n === 1 ? 0 : 1];
function gapsFor(sid) { return (state.cur?.summary?.gaps?.items || []).filter(g => g.session_id === sid); }

// ---------------------------------------------------------------- model identity (summary.models)
// "registry.ollama.ai/library/qwen3:14b" and "qwen3:14b" are one model; no tag means ":latest"
function normModel(name) {
  if (!name || /sha256[-:][0-9a-f]{64}/i.test(name)) return null;
  let n = String(name).trim().replace(/\\/g, "/");
  n = n.replace(/^(registry\.ollama\.ai\/library\/|ollama\.com\/library\/|registry\.ollama\.ai\/|ollama\.com\/)/i, "");
  if (!n.split("/").pop().includes(":")) n += ":latest";
  return n.toLowerCase();
}
function modelInfo(name) {
  const key = normModel(name);
  return key ? (state.cur?.summary?.models || []).find(m => m.name === key) || null : null;
}
// "EvilAlibi:latest → Qwen3 14B (Q4_K_M), custom model built on qwen3:14b"
function modelEl(name) {
  if (!name) return null;
  const m = modelInfo(name);
  if (!m?.identified_as) return h("span", { class: "mono" }, name);
  return h("span", { title: (m.evidence || []).join(" · ") }, h("span", { class: "mono" }, name), " → ",
    h("strong", null, m.identified_as),
    m.custom && m.base_model ? h("span", { class: "muted" }, `, custom model built on ${m.base_model}`) : null,
    m.basis === "time" ? h("span", { class: "badge outline tiny-badge" }, "inferred") : null);
}
