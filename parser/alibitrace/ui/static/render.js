"use strict";
/* AlibiTrace UI / Rendering: markdown, shared primitives, indexing of records. Loaded as a classic script; shares globals with the other files (see index.html for order). */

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
const APP_NAMES = {
  hermes: "Hermes", openclaw: "OpenClaw", ollama: "Ollama", lmstudio: "LM Studio",
  claude_code: "Claude Code", claude_desktop: "Claude Desktop", codex: "Codex CLI", gemini_cli: "Gemini CLI",
  qwen_code: "Qwen Code", open_webui: "Open WebUI", anythingllm: "AnythingLLM", gpt4all: "GPT4All",
  openhands: "OpenHands", roo_code: "Roo Code", open_interpreter: "Open Interpreter", librechat: "LibreChat",
  sillytavern: "SillyTavern", text_generation_webui: "Text Generation WebUI", autogpt: "AutoGPT",
  agent_zero: "Agent Zero", localai: "LocalAI", privategpt: "PrivateGPT", crewai: "CrewAI", opencode: "OpenCode",
  unknown_agent: "Unrecognised agent",
};
// Agents read by the generic parser are named after their folder ("my_agent" -> "My agent").
function appName(app) {
  if (APP_NAMES[app]) return APP_NAMES[app];
  if (!app) return "";
  const words = app.replace(/_generic$/, "").replace(/[_-]+/g, " ").trim();
  return words.charAt(0).toUpperCase() + words.slice(1);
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
      if (!c && thinkingOf(r)) return clip(`${role} thinking: ${oneLine(thinkingOf(r))}`, n);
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
// A database row saved again and again while the model was still writing leaves one recovered copy per save
// (one per WAL frame), each a little longer. Keep the final text and hang the earlier copies off it as _versions,
// but only when every copy is a beginning of the final one (a reused row id would hold unrelated text).
// A second pass folds copies of one message kept in different rows: an app that deletes a message and saves
// it again (same role, same time, same text) leaves the deleted copy beside the stored one.
function collapseVersions(records) {
  const hidden = new Set();
  const size = r => (r.content || "").length + thinkingOf(r).length;
  const frame = r => r.wal_frame ?? -1;
  const begins = (part, whole) => whole.startsWith(part.trimEnd());
  const merge = keyOf => {
    const groups = new Map();
    for (const r of records) {
      if (r.artifact_type !== "message" || hidden.has(r.record_id)) continue;
      const k = keyOf(r);
      if (k == null) continue;
      if (!groups.has(k)) groups.set(k, []);
      groups.get(k).push(r);
    }
    for (const g of groups.values()) {
      if (g.length < 2) continue;
      const final = g.find(r => r.provenance === "intact")
        || g.reduce((a, b) => (size(b) > size(a) || (size(b) === size(a) && frame(b) > frame(a)) ? b : a));
      const copies = g.filter(r => r !== final && begins(r.content || "", final.content || "") && begins(thinkingOf(r), thinkingOf(final)));
      if (!copies.length) continue;
      const versions = [...(final._versions || []), ...copies.flatMap(c => [...(c._versions || []), c])];
      versions.sort((a, b) => size(a) - size(b) || frame(a) - frame(b));
      final._versions = versions;
      for (const v of versions) { hidden.add(v.record_id); v._finalId = final.record_id; delete v._versions; }
    }
  };
  merge(r => (r.sqlite_rowid == null ? null : [r.app, r.session_id, r.sqlite_table, r.sqlite_rowid, r.role].join("|")));
  merge(r => (r.timestamp_utc && r.session_id && (r.content || thinkingOf(r)) ? [r.app, r.session_id, r.role, r.timestamp_utc].join("|") : null));
  return hidden;
}
// Did the text change between saved copies (a replay is worth showing), or are they the same text kept twice?
const growsOverVersions = r => (r._versions || []).some(v => (v.content || "") !== (r.content || "") || thinkingOf(v) !== thinkingOf(r));

function buildIndex(records) {
  const hidden = collapseVersions(records);
  const idx = {
    byId: new Map(), sessions: new Map(), results: new Map(), assistantByRow: new Map(),
    fileOps: new Map(), callByKey: new Map(), prompts: new Map(), actions: [], typeCounts: {},
  };
  idx.hiddenVersions = hidden.size;
  for (const r of records) {
    idx.byId.set(r.record_id, r);
    if (hidden.has(r.record_id)) continue;   // an earlier saved copy: shown inside its final message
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
  idx.timeline = records.filter(r => !hidden.has(r.record_id)).sort(cmpRecords);
  return idx;
}
