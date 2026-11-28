"use strict";
/* AlibiTrace UI / Execution evidence (Windows): Prefetch, Amcache and SRUM set against the agent's tool calls.
   Loaded as a classic script after diskcheck.js; shares its globals. The matching is done by the parser
   (winexec.py): execution records carry extra.calls, tool calls carry extra.execution. */

const EXEC_SOURCES = [["prefetch", "Prefetch", "program start times"], ["amcache", "Amcache", "program files and their SHA-1"],
  ["srum", "SRUM", "CPU, disk and network use per program, per hour"]];
const EXEC_STATUS = {
  found: ["✓", "Found", "ok"],
  empty: ["!", "Empty", "warn"],
  missing: ["✗", "Missing", "danger"],
};
const EXEC_HOW = {
  command: ["named in command", "The program's name appears in the call's command or arguments"],
  time_window: ["started while it ran", "Prefetch records a start between the call and its result (allowing ~10 s for Prefetch's delay). Another process could have started it"],
  prefetch_run: ["ran in this call", "Prefetch shows this program started while the call ran"],
  agent_download: ["written by this call", "This call wrote the program to disk"],
  same_hour: ["same hour", "SRUM sums about an hour per row: the call ran inside this hour, but the use cannot be split further"],
};
const AGENT_LABEL = { hermes: "Hermes", ollama: "Ollama", openclaw: "OpenClaw", lmstudio: "LM Studio", other: "local LLM" };

/* call record id -> its execution records (built once per loaded case). */
function execIndex() {
  const idx = state.cur.idx;
  if (idx.execByCall) return idx.execByCall;
  const m = new Map();
  idx.execRecords = state.cur.records.filter(r => r.artifact_type === "execution" && (r.app === "windows" || r.app === "linux") && r.extra?.source);
  for (const r of idx.execRecords) for (const c of r.extra.calls || []) {
    if (!m.has(c.record_id)) m.set(c.record_id, []);
    m.get(c.record_id).push(r);
  }
  idx.execByCall = m;
  return m;
}
const execSummary = () => state.cur?.summary?.execution || state.cur?.summary?.linux_logs || null;
const execIsLinux = () => !state.cur?.summary?.execution && !!state.cur?.summary?.linux_logs;

function execStatusPill(status, title) {
  const [icon, label, tone] = EXEC_STATUS[status] || EXEC_STATUS.missing;
  return h("span", { class: `verdict ${tone}`, title: title || null }, h("span", { "aria-hidden": "true" }, icon), label);
}
function howBadges(det) {
  return (det || []).filter(d => EXEC_HOW[d]).map(d => h("span", { class: "badge tiny-badge", title: EXEC_HOW[d][1] }, EXEC_HOW[d][0]));
}
function cycles(n) {
  if (!n) return "0";
  return n >= 1e9 ? `${(n / 1e9).toFixed(1)} G cycles` : n >= 1e6 ? `${(n / 1e6).toFixed(1)} M cycles` : `${fmtN(n)} cycles`;
}
function srumText(r) {
  const e = r.extra;
  return e.table === "net"
    ? `↑ ${fmtBytes(e.bytes_sent || 0)} sent · ↓ ${fmtBytes(e.bytes_received || 0)} received${e.interface ? ` · ${e.interface}` : ""}`
    : `CPU ${cycles(e.cpu_foreground_cycles)} foreground, ${cycles(e.cpu_background_cycles)} background · disk ${fmtBytes(e.bytes_read || 0)} read, ${fmtBytes(e.bytes_written || 0)} written`;
}
function srumHour(r) {
  const e = r.extra;
  return `${fmtTs(e.interval_start_utc)} – ${fmtTs(e.interval_end_utc, false)}`;
}
function callRefLink(ref) {
  const call = state.cur.idx.byId.get(ref.record_id);
  const label = `${ref.tool_name || "action"}${call?._n != null ? ` #${call._n}` : ""}`;
  const pill = h("span", { class: "badge tool" }, label);
  return call ? h("button", { class: "linkish", type: "button", title: "Go to that action", onclick: () => jumpToRecord(call) }, pill) : pill;
}

// ---------------------------------------------------------------- linkage to the conversation
/* Sessions with a time span, for "which chat was open then" and "the nearest chat". */
const CHAT_MARGIN_MS = 600e3;   // as winexec.CHAT_MARGIN_S
function execSessions() {
  const idx = state.cur.idx;
  if (idx.execSess) return idx.execSess;
  idx.execSess = (idx.sessionList || []).filter(s => s.first != null).map(s => {
    const timed = s.items.filter(r => !isReplay(r) && ["message", "tool_call", "tool_result"].includes(r.artifact_type) && tsMs(r.timestamp_utc) != null);
    return { s, app: (s.rec || s.items[0])?.app, a: s.first, b: s.last ?? s.first, timed };
  }).filter(x => x.timed.length).sort((x, y) => x.a - y.a);
  return idx.execSess;
}
/* The chat record of SESS closest to time T: where "open in chat" should land. */
function chatRecordNear(x, t) {
  let best = x.timed[0];
  for (const r of x.timed) if (Math.abs(tsMs(r.timestamp_utc) - t) < Math.abs(tsMs(best.timestamp_utc) - t)) best = r;
  return best;
}
function chatButton(x, t, text) {
  const r = chatRecordNear(x, t);
  return h("button", { class: "linkish", type: "button", title: `Open session ${x.s.n} in Sessions, at ${fmtTs(r.timestamp_utc)}`, onclick: () => showInSession(r) },
    h("span", { class: "badge accent tiny-badge" }, appName(x.app)), ` #${x.s.n} ${clip(oneLine(sessionTitle(x.s)), 48)}`, text ? h("span", { class: "faint" }, ` ${text}`) : null);
}
/* What chat surrounds [T0, T1]: sessions open at the time (any app, so an Ollama run inside a Hermes
   chat shows up), else the nearest chat of APP before and after, with the gap. */
function chatContext(t0, t1, app, { compact = false } = {}) {
  if (t0 == null) return null;
  t1 = t1 ?? t0;
  const list = execSessions();
  const during = chatsDuring(t0, t1);
  if (during.length) {
    const own = during.filter(x => x.app === app);
    return h("div", { class: "ex-ctx" }, h("span", { class: "faint" }, own.length ? "During " : "No own chat; during "),
      ...during.slice(0, 3).flatMap((x, i) => [i ? h("span", { class: "faint" }, ", ") : null, chatButton(x, (t0 + t1) / 2)]),
      during.length > 3 ? h("span", { class: "faint" }, ` +${during.length - 3} more`) : null);
  }
  const same = app && app !== "other" && list.some(x => x.app === app) ? list.filter(x => x.app === app) : list;
  const before = same.filter(x => x.b < t0).pop(), after = same.find(x => x.a > t1);
  if (!before && !after) return h("div", { class: "ex-ctx faint" }, "No chat of this app survives at all");
  const gap = ms => ms >= 48 * 3600e3 ? `${Math.floor(ms / 86400e3)} d ${Math.floor(ms % 86400e3 / 3600e3)} h` : fmtDuration(Math.round(ms / 1000));
  return h("div", { class: "ex-ctx" }, h("span", { class: "faint" }, compact ? "Nearest: " : "Nearest chat: "),
    before ? chatButton(before, before.b, `ended ${gap(t0 - before.b)} before`) : null,
    before && after ? h("span", { class: "faint" }, " · ") : null,
    after ? chatButton(after, after.a, `starts ${gap(after.a - t1)} after`) : null);
}
/* The time an execution record covers: the SRUM hour, or the run time. */
function execSpan(r) {
  const e = r.extra || {};
  return e.source === "srum" ? [tsMs(e.interval_start_utc), tsMs(e.interval_end_utc)] : [tsMs(r.timestamp_utc), tsMs(r.timestamp_utc)];
}
const chatsDuring = (t0, t1) => t0 == null ? [] : execSessions().filter(x => x.a - CHAT_MARGIN_MS <= t1 && t0 <= x.b + CHAT_MARGIN_MS);
/* A tool call, with the session it belongs to, the prompt it answered and its command: the
   conversation around a matched program run, without leaving the Execution tab. */
function callContext(ref) {
  const call = state.cur.idx.byId.get(ref.record_id);
  if (!call) return callRefLink(ref);
  const s = state.cur.idx.sessions.get(call.session_id);
  const t = tsMs(call.timestamp_utc);
  const prompt = s?.items.filter(r => r.artifact_type === "message" && r.role === "user" && !r.extra?.synthetic && r.content && tsMs(r.timestamp_utc) <= t).pop();
  const args = oneLine(call.tool_args || "");
  return h("div", { class: "ex-call" },
    h("div", null, callRefLink(ref), " ",
      h("button", { class: "linkish", type: "button", title: "Open this action in its session", onclick: () => showInSession(call) },
        s ? `in #${s.n} ${clip(oneLine(sessionTitle(s)), 40)}` : "open in session", " ↗")),
    args && args !== "{}" ? h("div", { class: "mono faint ex-args", title: call.tool_args }, clip(args, 140)) : null,
    prompt ? h("div", { class: "faint ex-prompt", title: prompt.content }, "asked: “", clip(oneLine(prompt.content), 120), "”")
      : call.attribution === "autonomous" ? h("div", { class: "faint ex-prompt" }, "no prompt: the agent acted on its own") : null);
}
/* Several calls: the conversation once per session, the session's other calls as pills. */
function callsInContext(refs) {
  const bySess = new Map();
  for (const c of refs || []) {
    const k = c.session_id || c.record_id;
    if (!bySess.has(k)) bySess.set(k, []);
    bySess.get(k).push(c);
  }
  return [...bySess.values()].slice(0, 3).map(list => h("div", { class: "ex-call" }, callContext(list[0]),
    list.length > 1 ? h("div", { class: "faint" }, "also ", ...list.slice(1, 8).map(c => callRefLink(c)), list.length > 8 ? ` +${list.length - 8}` : null) : null));
}
const downloadFlag = e => e.agent_download
  ? h("span", { class: "badge danger", title: `Written to disk by the agent (${e.agent_download.tool_name || "a tool call"}, ${fmtTs(e.agent_download.timestamp_utc)})` }, "agent download")
  : null;
const noChatFlag = e => e.no_chat
  ? h("span", { class: "badge warn", title: "No message, tool call or result of this agent survives within 10 minutes of this time (SRUM: within the hour)" }, "no surviving chat")
  : null;

/* What the execution evidence says about one tool call: shown under the call like the disk check. */
function execChecks(call) {
  const info = call.extra?.execution;
  if (!info) return null;
  if (execIsLinux()) return linuxExecChecks(call, info);
  const recs = (execIndex().get(call.record_id) || []).slice().sort((a, b) => (a.timestamp_utc || "").localeCompare(b.timestamp_utc || ""));
  const rows = [];
  if (info.arguments_logged === false) {
    rows.push(h("div", { class: `dc-row${info.inferred ? "" : " faint"}` },
      h("span", { class: `verdict ${info.inferred ? "ok" : "neutral"}` }, h("span", { "aria-hidden": "true" }, info.inferred ? "✓" : "?"), "Arguments not logged"),
      h("span", null, info.inferred ? `Prefetch shows what started while it ran: ${(info.programs || []).join(", ")}`
        : info.status === "not_checked" ? `and program runs were not checked: ${info.reason}` : "and Prefetch shows no program starting while it ran")));
  }
  for (const r of recs) {
    const e = r.extra, ref = (e.calls || []).find(c => c.record_id === call.record_id) || {};
    if (e.source === "prefetch") {
      rows.push(h("div", { class: "dc-row" }, h("span", { class: "badge tiny-badge", title: "Prefetch (PECmd)" }, "Prefetch"),
        h("span", { class: "dc-path", title: e.path || "" }, e.executable), h("span", { class: "faint" }, `started ${fmtTs(r.timestamp_utc, false)}${e.run_count ? ` · run ${fmtN(e.run_count)} times in all` : ""}`),
        ...howBadges(ref.detection), downloadFlag(e), e.window_shared ? h("span", { class: "badge tiny-badge", title: "Another tool call ran at the same time" }, "shared window") : null,
        recordLink(r.record_id, "details")));
    } else if (e.source === "amcache") {
      rows.push(h("div", { class: "dc-row" }, h("span", { class: "badge tiny-badge", title: "Amcache (AmcacheParser)" }, "Amcache"),
        h("span", { class: "dc-path" }, e.path), h("span", { class: "faint" }, `first recorded ${fmtTs(r.timestamp_utc, false)}${e.sha1 ? ` · SHA-1 ${e.sha1}` : ""}`),
        downloadFlag(e), recordLink(r.record_id, "details")));
    } else if (e.source === "srum") {
      rows.push(h("div", { class: "dc-row" }, h("span", { class: "badge tiny-badge", title: `SRUM ${e.table === "net" ? "NetworkUsages" : "AppResourceUseInfo"} (SrumECmd)` }, "SRUM"),
        h("span", { class: "dc-path", title: e.path }, basenameOf(e.path)), h("span", { class: "faint" }, `${srumText(r)} in ${srumHour(r)}`),
        ...howBadges(ref.detection), downloadFlag(e), recordLink(r.record_id, "details")));
    }
  }
  if (!recs.length && info.arguments_logged !== false) {
    if (info.status === "not_checked") rows.push(h("div", { class: "dc-row faint" }, execStatusPill("missing"), `Program runs not checked: ${info.reason}`));
    else return null;   // checked, nothing started: nothing to say under every call
  }
  if (info.missing_sources?.length && recs.length)
    rows.push(h("div", { class: "dc-row faint" }, `Not in this collection: ${info.missing_sources.join(", ")}`));
  if (info.window_capped) rows.push(h("div", { class: "dc-row faint" }, info.window_capped));
  return h("div", { class: "dc-wrap" }, h("div", { class: "dc-rows", "aria-label": "Programs run" }, ...rows));
}
const basenameOf = p => String(p || "").split(/[\\/]/).pop();
/* PECmd and SrumECmd name the volume by GUID or device: the rest of the path is what matters. */
const shortPath = p => String(p || "").replace(/^\\(?:VOLUME\{[^}]*\}|Device\\HarddiskVolume\d+)/i, "…");

/* The drawer section for one execution record. */
function execDetail(r) {
  const e = r.extra || {};
  if (r.app === "linux") return linuxExecDetail(r);
  const kv = pairs => h("dl", { class: "kv" }, pairs.filter(([, v]) => v != null && v !== "" && v !== false).flatMap(([k, v]) => [h("dt", null, k), h("dd", null, v)]));
  const dl = e.agent_download;
  return [kv([
    ["Source", { prefetch: "Prefetch (PECmd)", amcache: "Amcache (AmcacheParser)", srum: `SRUM ${e.table === "net" ? "NetworkUsages" : "AppResourceUseInfo"} (SrumECmd)` }[e.source]],
    ["Program", e.path || e.executable ? h("span", { class: "mono" }, e.path || e.executable) : null],
    ["Started", e.run_time_utc ? fmtTs(e.run_time_utc) : null],
    ["Run count", e.run_count != null ? fmtN(e.run_count) : null],
    ["Prefetch file", e.prefetch_file ? h("span", { class: "mono" }, e.prefetch_file) : null],
    ["First recorded", e.first_seen_utc ? fmtTs(e.first_seen_utc) : null],
    ["SHA-1", e.sha1 ? h("span", { class: "mono" }, e.sha1) : null],
    ["Product", [e.product, e.version].filter(Boolean).join(" ") || null],
    ["Hour", e.interval_end_utc ? srumHour(r) : null],
    ["Use", e.source === "srum" ? srumText(r) : null],
    ["User", e.user],
    ["Agent program", e.agent_program ? AGENT_LABEL[e.agent_program] || e.agent_program : null],
    ["Surviving chat", e.agent_program ? (e.no_chat ? h("span", { class: "badge warn" }, "none around this time") : "yes") : null],
    ["Written by the agent", dl ? h("span", null, actionLink(dl), h("span", { class: "faint" }, ` ${dl.operation || "wrote"} ${fmtTs(dl.timestamp_utc)}`)) : null],
    ["Tool calls", (e.calls || []).length ? h("ul", { class: "files" }, e.calls.map(c => h("li", null, callContext(c), " ", ...howBadges(c.detection), h("span", { class: "faint" }, ` ${fmtTs(c.timestamp_utc)}`)))) : "none matched by time"],
    ["Conversation", (e.calls || []).length ? null : chatContext(...execSpan(r), e.agent_program)],
    ["Original artifact", e.artifact_path ? h("span", { class: "mono" }, e.artifact_path) : null],
  ])];
}

// ---------------------------------------------------------------- grouping by conversation
/* How far a time-only match can be trusted: a call that cannot start programs (search, read, write)
   only ran at the same moment, so the user or another program is the likelier starter. */
const SPAWN_TOOL = /terminal|shell|exec|command|run|bash|powershell|cmd|process|python|script|spawn|launch|start|open_app|install/i;
const STRENGTH = {
  strong: ["started by the call", "verdict danger", "The call's command names this program"],
  weak: ["started while it ran", "verdict warn", "Only the time matches: the user or another program may have started it"],
  unlikely: ["probably unrelated", "verdict neutral", "Only the time matches, and this tool does not start programs: most likely the user or another program"],
};
function matchStrength(c) {
  const d = c.detection || [];
  if (d.includes("command") || d.includes("agent_download")) return "strong";
  return SPAWN_TOOL.test(c.tool_name || "") ? "weak" : "unlikely";
}
const execDay = r => fmtTs(r.timestamp_utc).slice(0, 10);
/* Execution records by the session they fall in (the call's own session first; else every session
   open at the time), and the agent-program records outside any chat. */
function execBySession(recs) {
  const bySess = new Map(), outside = [];
  const sess = execSessions(), bySid = new Map(sess.map(x => [x.s.sid, x]));
  for (const r of recs) {
    if (r.extra.source === "amcache" && !(r.extra.calls || []).length) continue;
    let pick = [...new Set((r.extra.calls || []).map(c => bySid.get(c.session_id)).filter(Boolean))];
    if (!pick.length) pick = chatsDuring(...execSpan(r));
    if (!pick.length) { if (r.extra.agent_program) outside.push(r); continue; }
    for (const x of pick) {
      if (!bySess.has(x)) bySess.set(x, []);
      bySess.get(x).push(r);
    }
  }
  return { bySess, outside };
}
function sessionLinks(x, list) {
  const out = [];
  for (const r of list) if (r.extra.source === "prefetch") for (const c of r.extra.calls || []) if (c.session_id === x.s.sid) out.push({ r, c, st: matchStrength(c) });
  return out;
}
/* Program name ×count chips; a click opens the first record. */
function progChips(list, max = 12) {
  const m = new Map();
  for (const r of list) {
    const k = basenameOf(r.extra.path || r.extra.executable).toLowerCase();
    if (!m.has(k)) m.set(k, []);
    m.get(k).push(r);
  }
  const all = [...m.values()].sort((a, b) => b.length - a.length);
  return h("span", { class: "ex-chips" }, all.slice(0, max).map(rs =>
    h("button", { class: "badge outline tiny-badge ex-chip", type: "button", title: `${rs[0].extra.path || ""}\n${fmtTs(rs[0].timestamp_utc)}${rs.length > 1 ? ` … ${fmtTs(rs[rs.length - 1].timestamp_utc)}` : ""}`, onclick: e => { e.preventDefault(); openDrawer(rs[0], true); } },
      basenameOf(rs[0].extra.path || rs[0].extra.executable), rs.length > 1 ? ` ×${fmtN(rs.length)}` : "")),
    all.length > max ? h("span", { class: "faint" }, ` +${all.length - max} more`) : null);
}
function srumTotals(list) {
  const m = new Map();
  for (const r of list) {
    const e = r.extra, k = basenameOf(e.path).toLowerCase();
    if (!m.has(k)) m.set(k, { name: basenameOf(e.path), cpu: 0, sent: 0, recv: 0, hours: new Set() });
    const t = m.get(k);
    t.cpu += (e.cpu_foreground_cycles || 0) + (e.cpu_background_cycles || 0);
    t.sent += e.bytes_sent || 0; t.recv += e.bytes_received || 0;
    t.hours.add(e.interval_end_utc);
  }
  return [...m.values()].sort((a, b) => (b.recv + b.sent) - (a.recv + a.sent) || b.cpu - a.cpu);
}
function srumTotalsEl(list) {
  const tots = srumTotals(list);
  if (!tots.length) return null;
  return h("div", { class: "ex-srum" }, tots.slice(0, 6).map(t => h("div", null, h("span", { class: "mono" }, t.name), h("span", { class: "faint" },
    ` CPU ${cycles(t.cpu)}${t.sent || t.recv ? ` · ↑ ${fmtBytes(t.sent)} ↓ ${fmtBytes(t.recv)}` : ""} · ${fmtN(t.hours.size)} hour${t.hours.size === 1 ? "" : "s"}`))),
    tots.length > 6 ? h("div", { class: "faint" }, `+${tots.length - 6} more programs`) : null);
}
function sessionExecCard(x, list) {
  const s = x.s, links = sessionLinks(x, list);
  const linkedIds = new Set(links.map(l => l.r.record_id));
  const otherRuns = list.filter(r => r.extra.source === "prefetch" && !linkedIds.has(r.record_id));
  const srum = list.filter(r => r.extra.source === "srum");
  const byStrength = st => links.filter(l => l.st === st);
  const nStrong = byStrength("strong").length;
  const linkRow = l => h("div", { class: "ex-link" }, h("span", { class: STRENGTH[l.st][1], title: STRENGTH[l.st][2] }, STRENGTH[l.st][0]),
    h("span", { class: "mono" }, l.r.extra.executable), h("span", { class: "faint" }, ` ${fmtTs(l.r.timestamp_utc, false)} during`), callRefLink(l.c),
    h("button", { class: "linkish", type: "button", title: "Open this action in the conversation", onclick: () => { const c = state.cur.idx.byId.get(l.c.record_id); if (c) showInSession(c); } }, "in chat ↗"));
  const weakish = [...byStrength("weak"), ...byStrength("unlikely")];
  return h("div", { class: `card card-pad ex-sess${nStrong ? " ex-hot" : ""}` },
    h("div", { class: "ex-sess-head" },
      h("span", { class: "badge accent" }, appName(x.app)),
      h("button", { class: "linkish ex-sess-title", type: "button", title: "Open this conversation", onclick: () => showInSession(x.timed[0]) }, `#${s.n} ${clip(oneLine(sessionTitle(s)), 80)} ↗`),
      h("span", { class: "faint" }, `${fmtTs(new Date(x.a).toISOString())} – ${fmtTs(new Date(x.b).toISOString(), false)} · ${fmtDuration(Math.round((x.b - x.a) / 1000))} · ${fmtN(s.calls)} tool call${s.calls === 1 ? "" : "s"}`)),
    nStrong ? h("div", { class: "ex-block" }, h("div", { class: "ex-label" }, "Programs its tool calls started"), ...byStrength("strong").map(linkRow)) : null,
    weakish.length ? h("details", { class: "ex-block" }, h("summary", { class: "ex-label" }, `${fmtN(weakish.length)} program start${weakish.length === 1 ? "" : "s"} matched by time only `,
      h("span", { class: "faint" }, "(the user or another program may have started them)")), ...weakish.map(linkRow)) : null,
    otherRuns.length ? h("div", { class: "ex-block" }, h("div", { class: "ex-label" }, "Agent programs started while it was open"), progChips(otherRuns)) : null,
    srum.length ? h("div", { class: "ex-block" }, h("div", { class: "ex-label", title: "SRUM sums about an hour per row, so these totals can include use just before or after the chat" }, "Resource use in its hours (SRUM, hourly)"), srumTotalsEl(srum)) : null);
}
function outsideDayRow(day, list) {
  list.sort((a, b) => (a.timestamp_utc || "").localeCompare(b.timestamp_utc || ""));
  const apps = [...new Set(list.map(r => r.extra.agent_program))];
  const spans = list.map(execSpan).filter(([a]) => a != null);
  const t0 = Math.min(...spans.map(s => s[0])), t1 = Math.max(...spans.map(s => s[1]));
  const net = srumTotals(list.filter(r => r.extra.source === "srum")).reduce((a, t) => [a[0] + t.sent, a[1] + t.recv], [0, 0]);
  const pfN = list.filter(r => r.extra.source === "prefetch").length;
  const box = h("details", { class: "dc-row ex-day" }, h("summary", null,
    h("strong", null, day), ...apps.map(a => h("span", { class: "badge accent tiny-badge" }, AGENT_LABEL[a] || a)),
    progChips(list, 6), h("span", { class: "faint" }, `${pfN ? `${fmtN(pfN)} start${pfN === 1 ? "" : "s"}` : ""}${pfN && (net[0] || net[1]) ? " · " : ""}${net[0] || net[1] ? `↑ ${fmtBytes(net[0])} ↓ ${fmtBytes(net[1])}` : ""}`),
    chatContext(t0, t1, apps.length === 1 ? apps[0] : null, { compact: true })));
  box.addEventListener("toggle", () => {
    if (!box.open || box.dataset.filled) return;
    box.dataset.filled = "1";
    const pfs = list.filter(r => r.extra.source === "prefetch");
    box.append(h("div", { class: "ex-day-body" }, pfs.length ? h("ul", { class: "files ex-runs" }, pfs.map(r => h("li", null, `${fmtTs(r.timestamp_utc, false)} `, h("span", { class: "mono" }, r.extra.executable), " ", recordLink(r.record_id, "details")))) : null,
      srumTotalsEl(list.filter(r => r.extra.source === "srum"))));
  });
  return box;
}

// ---------------------------------------------------------------- the Execution tab
function execSourcesCard(ex) {
  const cov = ex.coverage || {};
  return h("div", { class: "card card-pad" },
    h("div", { class: "section-title" }, h("h2", null, "Execution evidence"), h("span", { class: "muted" }, "what this collection holds")),
    h("div", { class: "dc-rows" }, EXEC_SOURCES.map(([k, label, what]) => {
      const s = ex.sources?.[k] || { status: "missing" };
      return h("div", { class: "dc-row" }, execStatusPill(s.status), h("strong", null, label), h("span", { class: "faint" }, what),
        s.csvs?.length ? h("span", { class: "dc-path faint" }, s.csvs.join(", ")) : null,
        k === "prefetch" && cov.prefetch_utc ? h("span", { class: "faint" }, `${fmtTs(cov.prefetch_utc[0])} – ${fmtTs(cov.prefetch_utc[1])}`) : null,
        k === "srum" && cov.srum_utc ? h("span", { class: "faint" }, `${fmtTs(cov.srum_utc[0])} – ${fmtTs(cov.srum_utc[1])}`) : null,
        s.status !== "found" ? h("div", { class: "dc-later" }, h("span", { class: s.status === "missing" ? "dc-warn" : null }, `${s.note || "not found"}: `), s.means || "") : null,
        s.status === "found" && s.note ? h("div", { class: "dc-later" }, s.note) : null,
        s.status === "found" && s.kape?.status === "generated" ? h("div", { class: "dc-later faint" }, kapeLine(s.kape)) : null);
    })),
    kapeCard(state.cur?.summary?.kape),
    Object.values(ex.sources || {}).some(s => s.status === "missing" && (!s.kape || s.kape.status === "not_collected"))
      ? h("p", { class: "help" }, "Collect with the AlibiTrace_Execution (and AlibiTrace_FileSystem) KAPE targets. AlibiTrace runs the parsing modules itself; you can also put PECmd, AmcacheParser and SrumECmd CSVs in the collection before uploading.")
      : null);
}

/* KAPE modules AlibiTrace ran on the raw artifacts (kape_modules.py). */
const KAPE_STATUS = {
  generated: ["✓", "Generated", "ok"], csv_in_zip: ["✓", "CSV in upload", "ok"], not_collected: ["–", "Not collected", "neutral"],
  kape_not_found: ["✗", "KAPE not found", "danger"], kape_failed: ["✗", "Could not run", "danger"],
  tool_failed: ["✗", "Tool failed", "danger"], disabled: ["–", "Turned off", "neutral"],
};
const KAPE_SOURCES = [["prefetch", "Prefetch"], ["amcache", "Amcache"], ["srum", "SRUM"], ["mft", "$MFT"], ["usn", "$J"]];
function kapeLine(k) {
  return [k.note, ...(k.repairs || [])].filter(Boolean).join(" · ");
}
function kapeCard(kape) {
  if (!kape?.sources) return null;
  const ver = Object.entries(kape.tool_versions || {}).filter(([, v]) => v).map(([t, v]) => `${t} ${v}`).join(", ");
  return h("details", { class: "section", open: Object.values(kape.sources).some(s => /failed|not_found/.test(s.status)) || null },
    h("summary", null, h("strong", null, "KAPE modules"), " ",
      h("span", { class: "faint" }, kape.modules_run?.length ? `ran ${kape.modules_run.join(", ")}${ver ? ` (${ver})` : ""} in ${kape.seconds}s` : "none needed to run")),
    h("div", { class: "dc-rows" }, KAPE_SOURCES.filter(([k]) => kape.sources[k]).map(([k, label]) => {
      const s = kape.sources[k], [icon, text, tone] = KAPE_STATUS[s.status] || ["?", s.status, "neutral"];
      return h("div", { class: "dc-row" }, h("span", { class: `verdict ${tone}` }, h("span", { "aria-hidden": "true" }, icon), text),
        h("strong", null, label), h("span", { class: "badge tiny-badge" }, s.module),
        h("span", { class: "faint" }, kapeLine(s)),
        s.error && s.status === "generated" ? h("div", { class: "dc-later faint" }, s.error) : null);
    })),
    kape.kape_dir ? h("p", { class: "help mono" }, kape.kape_dir) : null);
}

function renderExecution(body) {
  const ex = execSummary();
  if (ex && execIsLinux()) { renderLinuxExecution(body, ex); return; }
  if (!ex) { body.append(h("div", { class: "card empty" }, "No execution evidence in this case: Windows needs Prefetch, Amcache or SRUM; Linux needs the system logs check (not run with --no-system-logs).")); return; }
  execIndex();
  const recs = state.cur.idx.execRecords;
  const calls = state.cur.idx.actions;
  const noArgs = calls.filter(c => c.extra?.execution?.arguments_logged === false);
  const filled = noArgs.filter(c => c.extra.execution.inferred);
  const matched = calls.filter(c => (c.extra?.execution?.prefetch_runs || 0) > 0);
  const dls = ex.downloads || [];
  const ranDl = dls.filter(d => d.ran === "yes");
  const tile = (num, label, sub, cls = "") => h("div", { class: `card tile ${cls}` }, h("div", { class: "num" }, typeof num === "number" ? fmtN(num) : num), h("div", { class: "label" }, label), sub ? h("div", { class: "sub" }, sub) : null);
  const pf = ex.sources?.prefetch?.status === "found";
  const { bySess, outside } = execBySession(recs);
  const sessCount = execSessions().length;
  const links = [...bySess.entries()].flatMap(([x, list]) => sessionLinks(x, list));
  const strong = links.filter(l => l.st === "strong").length, weak = links.filter(l => l.st !== "strong").length;
  const outDays = new Set(outside.map(execDay)).size;
  body.append(h("div", { class: "tiles" },
    tile(bySess.size, "Conversations with program activity", `of ${fmtN(sessCount)} sessions`),
    tile(pf ? strong : "—", "Programs started by tool calls", pf ? `the command names them · ${fmtN(weak)} more by time only` : "Prefetch missing", pf ? "" : "warn"),
    tile(dls.length, "Programs the agent wrote", pf ? `${fmtN(ranDl.length)} ran` : "runs not checked: Prefetch missing", ranDl.length ? "alert" : ""),
    pf || ex.sources?.srum?.status === "found"
      ? tile(outDays, "Days with activity outside any chat", `${fmtN(outside.length)} runs and SRUM hours of agent programs`, outDays ? "warn" : "")
      : tile("—", "Activity outside any chat", "not checked: Prefetch and SRUM missing", "warn")));
  if (noArgs.length) body.append(h("p", { class: "help" }, `${fmtN(noArgs.length)} tool call${noArgs.length === 1 ? " was" : "s were"} logged without arguments; Prefetch filled in what ran for ${fmtN(filled.length)}.`));

  const corr = execCorrelation(ex);
  if (corr) body.append(corr);

  // programs the agent wrote to disk (only when there are some)
  const ranCell = d => d.ran === "yes" ? h("span", { class: "verdict danger" }, "✓ ran") : d.ran === "no" ? h("span", { class: "verdict ok" }, "no run recorded")
    : h("span", { class: "verdict neutral", title: "Prefetch is not in this collection" }, "? not checked");
  if (dls.length) body.append(h("div", { class: "section" }, h("div", { class: "section-title" }, h("h2", null, "Programs the agent wrote to disk"), h("span", { class: "muted" }, "downloads, copies and new files with an executable extension")),
    h("div", { class: "card" }, h("div", { class: "table-wrap" }, h("table", { class: "table" },
      h("thead", null, h("tr", null, ["Program", "Written by", "Ran?", "First run", "SHA-1 (Amcache)", "SRUM hours"].map(t => h("th", null, t)))),
      h("tbody", null, dls.map(d => h("tr", null,
        h("td", { class: "mono" }, d.path), h("td", { class: "ex-conv" }, d.call_record_id && state.cur.idx.byId.get(d.call_record_id) ? callContext({ record_id: d.call_record_id, tool_name: d.tool_name })
          : actionLink(d), h("div", { class: "faint" }, fmtTs(d.timestamp_utc))),
        h("td", null, ranCell(d)), h("td", { class: "nowrap" }, d.first_run_utc ? fmtTs(d.first_run_utc) : "—"),
        h("td", { class: "mono" }, d.sha1 || (ex.sources?.amcache?.status === "found" ? "not in Amcache" : "—")),
        h("td", null, ex.sources?.srum?.status === "found" ? fmtN(d.srum_rows) : "—")))))))));

  // what ran during each conversation
  const sessList = [...bySess.entries()].sort((a, b) => a[0].a - b[0].a);
  body.append(h("div", { class: "section" }, h("div", { class: "section-title" }, h("h2", null, "What ran during each conversation"),
    h("span", { class: "muted" }, `Prefetch starts and SRUM hours inside each session's time span, times in ${tzLabel()}`)),
    sessList.length ? h("div", { class: "ex-sessions" }, sessList.map(([x, list]) => sessionExecCard(x, list)))
      : h("div", { class: "card empty" }, "No program activity falls inside a surviving conversation.")));

  // activity outside any conversation, one row per day
  const days = new Map();
  for (const r of outside) {
    const d = execDay(r);
    if (!days.has(d)) days.set(d, []);
    days.get(d).push(r);
  }
  body.append(h("div", { class: "section" }, h("div", { class: "section-title" }, h("h2", null, "Agent programs active outside any conversation"),
    h("span", { class: "muted" }, "no chat of any app survives at these times: deleted sessions, a background service, or use outside the chat apps")),
    h("div", { class: "card card-pad" }, days.size ? h("div", { class: "dc-rows" }, [...days.entries()].sort().map(([d, list]) => outsideDayRow(d, list)))
      : h("p", { class: "muted" }, ex.sources?.prefetch?.status !== "found" && ex.sources?.srum?.status !== "found"
        ? "Not checked: neither Prefetch nor SRUM is in this collection." : "Every recorded run of an agent program falls inside a surviving chat."))));

  // the raw evidence, folded away
  const raw = h("div");
  raw.append(h("div", { class: "section" }, execSourcesCard(ex)));
  const runs = recs.filter(r => r.extra.source === "prefetch" && (r.extra.calls || []).length)
    .sort((a, b) => (a.timestamp_utc || "").localeCompare(b.timestamp_utc || ""));
  raw.append(h("div", { class: "section" }, h("div", { class: "section-title" }, h("h2", null, "Prefetch runs matched to tool calls"), h("span", { class: "muted" }, `times in ${tzLabel()}`)),
    h("div", { class: "card" }, runs.length ? h("div", { class: "table-wrap" }, h("table", { class: "table" },
      h("thead", null, h("tr", null, ["Started", "Program", "Action and its conversation", "How it was matched", ""].map(t => h("th", null, t)))),
      h("tbody", null, runs.map(r => h("tr", null,
        h("td", { class: "nowrap" }, fmtTs(r.timestamp_utc)),
        h("td", { class: "ex-prog" }, h("span", { class: "mono" }, r.extra.executable), r.extra.path ? h("div", { class: "faint mono", title: r.extra.path }, shortPath(r.extra.path)) : null),
        h("td", { class: "ex-conv" }, callsInContext(r.extra.calls)),
        h("td", null, ...howBadges([...new Set(r.extra.calls.flatMap(c => c.detection))]), downloadFlag(r.extra)),
        h("td", null, recordLink(r.record_id, "details")))))))
      : h("div", { class: "empty" }, pf ? "No program started while a tool call ran." : "Not checked: no Prefetch in this collection."))));
  const srum = recs.filter(r => r.extra.source === "srum").sort((a, b) => (a.timestamp_utc || "").localeCompare(b.timestamp_utc || ""));
  if (srum.length) {
    const shown = srum.slice(0, 300);
    raw.append(h("div", { class: "section" }, h("div", { class: "section-title" }, h("h2", null, "SRUM rows"), h("span", { class: "muted" }, "CPU and network use per program, per hour")),
      h("div", { class: "card" }, h("div", { class: "table-wrap" }, h("table", { class: "table" },
        h("thead", null, h("tr", null, ["Hour", "Program", "Use", ""].map(t => h("th", null, t)))),
        h("tbody", null, shown.map(r => h("tr", null,
          h("td", { class: "nowrap" }, srumHour(r)),
          h("td", null, h("span", { class: "mono", title: r.extra.path }, basenameOf(r.extra.path)), " ", downloadFlag(r.extra)),
          h("td", null, srumText(r)),
          h("td", null, recordLink(r.record_id, "details"))))))),
        srum.length > shown.length ? h("p", { class: "help card-pad" }, `${fmtN(srum.length - shown.length)} more rows in records.jsonl and records.csv (artifact type "execution").`) : null)));
  }
  body.append(h("details", { class: "section ex-raw" }, h("summary", null, h("strong", null, "Raw evidence"), " ",
    h("span", { class: "faint" }, `sources, ${fmtN(runs.length)} matched Prefetch runs, ${fmtN(srum.length)} SRUM rows`)), raw));
}

/* One line on the Overview when the execution evidence has something to say. */
function execOverviewNote() {
  const ex = execSummary();
  if (!ex) return null;
  if (execIsLinux()) return linuxOverviewNote(ex);
  const missing = EXEC_SOURCES.filter(([k]) => ex.sources?.[k]?.status !== "found").map(([, label]) => label);
  const ran = (ex.downloads || []).filter(d => d.ran === "yes").length;
  const noChat = (ex.agent_runs_no_chat || 0) + (ex.agent_srum_rows_no_chat || 0);
  const go = h("a", { href: caseHash(state.cur.id, "execution") }, "Open Execution");
  return h("div", { class: "card card-pad section" }, h("div", { class: "section-title" }, h("h2", null, "Programs run on the host"), go),
    h("div", { class: "dc-rows" },
      missing.length ? h("div", { class: "dc-row" }, execStatusPill("missing"), `Not in this collection: ${missing.join(", ")}. Execution checks that need ${missing.length === 1 ? "it" : "them"} were skipped.`) : null,
      ran ? h("div", { class: "dc-row" }, h("span", { class: "verdict danger" }, "!"), `${fmtN(ran)} program${ran === 1 ? "" : "s"} the agent wrote to disk ran.`) : null,
      noChat ? h("div", { class: "dc-row" }, h("span", { class: "verdict warn" }, "!"), `${fmtN(noChat)} run${noChat === 1 ? "" : "s"} or hour${noChat === 1 ? "" : "s"} of agent program activity with no surviving chat.`) : null,
      !missing.length && !ran && !noChat ? h("div", { class: "dc-row" }, execStatusPill("found"), "Prefetch, Amcache and SRUM checked: nothing stands out.") : null));
}
