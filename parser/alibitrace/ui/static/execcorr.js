"use strict";
/* AlibiTrace UI / Cross-artifact correlation (Windows execution page).
   Sets what the agents' own apps kept (chat, app logs, file writes) against what Windows kept about the
   same programs (Prefetch starts, SRUM network and CPU), per agent and per day. Where both sides agree the
   activity is corroborated; where only one side shows it, that is the lead worth triaging.
   Loaded after execcheck.js; shares its globals. Everything is derived from the loaded records. */

const CORR_AGENTS = ["hermes", "ollama", "lmstudio", "openclaw"];
const CORR_LANES = [
  ["chat", "Chat", "app", "Messages, tool calls and results that survive in the agent's own database"],
  ["logs", "App logs", "app", "Entries in the agent's own log files (gateway, server, runtime)"],
  ["files", "File writes", "app", "Files the agent's tool calls wrote or changed"],
  ["pf", "Prefetch", "host", "Windows Prefetch: the program started (any program of this agent, including its helpers)"],
  ["net", "SRUM network", "host", "SRUM: at least 64 KB sent or received by the agent's programs in the hour (smaller is idle chatter)"],
  ["cpu", "SRUM CPU", "host", "SRUM: at least 5 G CPU cycles used by the agent's programs in the hour (smaller is idle)"],
];
const CORR_NET_MIN = 64 * 1024, CORR_CPU_MIN = 5e9, CORR_UPLOAD_MIN = 1024 * 1024;
const CORR_VERDICT = {
  both: ["✓", "Corroborated", "ok", "The agent's own records and Windows both show activity this day"],
  host_inside: ["!", "Host only, records missing", "danger", "Windows shows the agent's programs active, but no chat, log or file record survives, although the agent's records cover this period: deleted or never stored"],
  host_bg: ["i", "Background use only", "neutral", "Only SRUM network or CPU shows the agent's programs working, with no program start recorded and no deletion indicator: consistent with a resident service (gateway, tray app) running unattended. Weak evidence of use"],
  host_before: ["!", "Host only, before records begin", "warn", "Windows shows activity before the earliest surviving record of this agent: older data was rotated, wiped or never collected"],
  host_after: ["!", "Host only, after records end", "warn", "Windows shows activity after the last surviving record of this agent"],
  app_only: ["?", "Records only, no host trace", "warn", "The agent's records show activity, but Prefetch and SRUM, which cover this day, show nothing: the records may be copied in, replayed, or the host evidence incomplete"],
  app_nocov: ["–", "Records only, host not covered", "neutral", "Prefetch and SRUM do not cover this day, so it cannot be checked"],
};
const corrAgentName = a => AGENT_LABEL[a] || a;
const corrHourOf = ms => { const p = tsParts(ms); return [p.date, p.time.slice(0, 2)]; };

function corrBucket() {
  return { chat: 0, logs: 0, files: 0, pf: 0, sent: 0, recv: 0, cpu: 0, prog: new Map(), t: Infinity };
}
function corrAdd(b, ms, lane, n = 1, prog) {
  b[lane] += n;
  if (ms < b.t) b.t = ms;
  if (prog) b.prog.set(prog, (b.prog.get(prog) || 0) + 1);
}
/* agent -> day -> hour -> bucket. Built once per loaded case. */
function corrData() {
  const idx = state.cur.idx;
  if (idx.corr && idx.corr.tz === tzLabel()) return idx.corr;
  const agents = new Map(), appRange = new Map(), dels = new Map();
  const put = (agent, ms, lane, n, prog, extra) => {
    if (ms == null || !agent) return;
    const [day, hour] = corrHourOf(ms);
    if (!agents.has(agent)) agents.set(agent, new Map());
    const days = agents.get(agent);
    if (!days.has(day)) days.set(day, new Map());
    const hrs = days.get(day);
    if (!hrs.has(hour)) hrs.set(hour, corrBucket());
    const b = hrs.get(hour);
    corrAdd(b, ms, lane, n, prog);
    if (extra) { b.sent += extra.sent || 0; b.recv += extra.recv || 0; }
    if (lane === "chat" || lane === "logs" || lane === "files") {
      const r = appRange.get(agent) || [ms, ms];
      appRange.set(agent, [Math.min(r[0], ms), Math.max(r[1], ms)]);
    }
  };
  for (const r of state.cur.records) {
    const t = r.artifact_type, e = r.extra || {};
    if (t === "deletion_indicator") { dels.set(r.app, (dels.get(r.app) || 0) + 1); continue; }
    if (t === "execution" && r.app === "windows" && e.source) {
      if (!e.agent_program || !CORR_AGENTS.includes(e.agent_program)) continue;
      if (e.source === "prefetch") put(e.agent_program, tsMs(r.timestamp_utc), "pf", 1, e.executable);
      else if (e.source === "srum") {
        const ms = tsMs(e.interval_start_utc);
        if (e.table === "net") put(e.agent_program, ms, "pf", 0, null, { sent: e.bytes_sent, recv: e.bytes_received });
        else put(e.agent_program, ms, "cpu", (e.cpu_foreground_cycles || 0) + (e.cpu_background_cycles || 0), basenameOf(e.path));
      }
      continue;
    }
    if (!CORR_AGENTS.includes(r.app) || isReplay(r)) continue;
    const ms = tsMs(r.timestamp_utc);
    if (t === "message" || t === "tool_call" || t === "tool_result") put(r.app, ms, "chat");
    else if (t === "file_operation") put(r.app, ms, "files");
    else if (t === "log_event" || (t === "execution" && r.app !== "windows")) put(r.app, ms, "logs");
  }
  idx.corr = { tz: tzLabel(), agents, appRange, dels };
  return idx.corr;
}

/* Merge the chosen agents' buckets into day -> {lanes, hours}. */
function corrDays(data, pick) {
  const days = new Map();
  for (const a of pick) for (const [day, hrs] of data.agents.get(a) || []) {
    if (!days.has(day)) days.set(day, { day, hours: new Map(), t: Infinity, agents: new Set() });
    const d = days.get(day);
    d.agents.add(a);
    for (const [hr, b] of hrs) {
      if (!d.hours.has(hr)) d.hours.set(hr, { ...corrBucket(), agents: new Set() });
      const m = d.hours.get(hr);
      for (const k of ["chat", "logs", "files", "pf", "sent", "recv", "cpu"]) m[k] += b[k];
      for (const [p, n] of b.prog) m.prog.set(p, (m.prog.get(p) || 0) + n);
      m.t = Math.min(m.t, b.t); m.agents.add(a);
      d.t = Math.min(d.t, b.t);
    }
  }
  for (const d of days.values()) {
    d.lane = { chat: 0, logs: 0, files: 0, pf: 0, net: 0, cpu: 0, sent: 0, recv: 0, cpuCycles: 0, idle: false };
    for (const b of d.hours.values()) {
      b.netActive = b.sent + b.recv >= CORR_NET_MIN;
      b.cpuActive = b.cpu >= CORR_CPU_MIN;
      b.app = b.chat + b.logs + b.files > 0;
      b.host = b.pf > 0 || b.netActive || b.cpuActive;
      d.lane.chat += b.chat; d.lane.logs += b.logs; d.lane.files += b.files; d.lane.pf += b.pf;
      d.lane.net += b.netActive ? 1 : 0; d.lane.cpu += b.cpuActive ? 1 : 0;
      d.lane.sent += b.sent; d.lane.recv += b.recv; d.lane.cpuCycles += b.cpu;
    }
    d.app = d.lane.chat + d.lane.logs + d.lane.files > 0;
    d.host = d.lane.pf > 0 || d.lane.net > 0 || d.lane.cpu > 0;
  }
  return [...days.values()].filter(d => d.app || d.host).sort((a, b) => a.t - b.t);
}
function corrCovered(ex, ms) {
  const cov = ex.coverage || {};
  return [cov.prefetch_utc, cov.srum_utc].some(c => c && ms >= tsMs(c[0]) - 3600e3 && ms <= tsMs(c[1]) + 3600e3);
}
/* Verdict for a day or hour: agents' own app range decides what "host only" means. */
function corrVerdict(x, pick, data, ex) {
  if (x.app && x.host) return "both";
  if (x.host) {
    const ranges = pick.map(a => data.appRange.get(a)).filter(Boolean);
    if (!ranges.length) return "host_before";
    const lo = Math.min(...ranges.map(r => r[0])), hi = Math.max(...ranges.map(r => r[1]));
    if (x.t < lo - 3600e3) return "host_before";
    if (x.t > hi + 3600e3) return "host_after";
    const lost = pick.some(a => data.dels.get(a));
    return (x.lane ? x.lane.pf : x.pf) > 0 || lost ? "host_inside" : "host_bg";
  }
  if (x.app) return corrCovered(ex, x.t) ? "app_only" : "app_nocov";
  return null;
}

// ---------------------------------------------------------------- findings
function corrFindings(data, ex) {
  const out = [], all = CORR_AGENTS.filter(a => data.agents.has(a));
  const dayStats = new Map();   // agent -> verdict -> days[]
  for (const a of all) {
    const m = new Map();
    for (const d of corrDays(data, [a])) {
      const v = corrVerdict(d, [a], data, ex);
      if (v) { if (!m.has(v)) m.set(v, []); m.get(v).push(d); }
    }
    dayStats.set(a, m);
  }
  const span = ds => ds.length === 1 ? ds[0].day : `${ds[0].day} to ${ds[ds.length - 1].day}`;
  const delsFor = a => data.dels.get(a) || 0;
  for (const a of all) {
    const m = dayStats.get(a), name = corrAgentName(a);
    const inside = m.get("host_inside");
    if (inside) out.push({ tone: "danger", agent: a, key: "host_inside", title: `${name}: ${fmtN(inside.length)} day${inside.length === 1 ? "" : "s"} of activity on the host with no surviving record`,
      detail: `${span(inside)}. Prefetch or SRUM shows ${name} programs working while its own records cover this period but hold nothing for these days.${delsFor(a) ? ` ${name}'s database also shows ${fmtN(delsFor(a))} deletion indicator${delsFor(a) === 1 ? "" : "s"}: records were deleted.` : ""}` });
    const bg = m.get("host_bg");
    if (bg) out.push({ tone: "info", agent: a, key: "host_bg", title: `${name}: ${fmtN(bg.length)} day${bg.length === 1 ? "" : "s"} of background-only activity with no record`,
      detail: `${span(bg)}. SRUM shows network or CPU use but no program start: most likely ${name} running as a resident service. Open the days to check for spikes.` });
    const before = m.get("host_before");
    if (before) {
      const first = data.appRange.get(a);
      out.push({ tone: "warn", agent: a, key: "host_before", title: `${name}: ${fmtN(before.length)} day${before.length === 1 ? "" : "s"} of activity before its earliest surviving record`,
        detail: `${span(before)}. ${first ? `${name}'s own records begin ${fmtTs(new Date(first[0]).toISOString())}. ` : `Nothing of ${name}'s own survives. `}Earlier use is known only from Prefetch and SRUM: a rotated log, a wiped database, or data not collected.` });
    }
    const after = m.get("host_after");
    if (after) out.push({ tone: "warn", agent: a, key: "host_after", title: `${name}: ${fmtN(after.length)} day${after.length === 1 ? "" : "s"} of activity after its last surviving record`, detail: span(after) + "." });
    const appOnly = m.get("app_only");
    if (appOnly) out.push({ tone: "warn", agent: a, key: "app_only", title: `${name}: ${fmtN(appOnly.length)} day${appOnly.length === 1 ? "" : "s"} of records the host does not confirm`,
      detail: `${span(appOnly)}. Prefetch and SRUM cover these days but show no ${name} program running.` });
    if (!inside && !bg && !before && !after && !appOnly && m.get("both")) out.push({ tone: "ok", agent: a, key: "both", title: `${name}: every active day is corroborated`, detail: `${fmtN(m.get("both").length)} days seen by both the app and Windows.` });
  }
  // the largest uploads by agent programs, and what the agent's own records say about that hour
  const ups = [];
  for (const a of all) for (const [day, hrs] of data.agents.get(a)) for (const [hr, b] of hrs) if (b.sent >= CORR_UPLOAD_MIN) ups.push({ a, day, hr, b });
  ups.sort((x, y) => y.b.sent - x.b.sent);
  if (ups.length) out.push({ tone: "info", key: "uploads", title: `Largest uploads by agent programs`, uploads: ups.slice(0, 5),
    detail: `${fmtN(ups.length)} hour${ups.length === 1 ? "" : "s"} with 1 MB or more sent (SRUM). Each is set against the chat around it.` });
  // install to first use
  for (const a of all) {
    const setup = state.cur.records.filter(r => r.app === "windows" && r.artifact_type === "execution" && r.extra?.source === "prefetch" && r.extra.agent_program === a
      && /setup|install/i.test(r.extra.executable || "")).sort((x, y) => (x.timestamp_utc || "").localeCompare(y.timestamp_utc || ""))[0];
    const first = data.appRange.get(a);
    if (setup && first) {
      const gap = first[0] - tsMs(setup.timestamp_utc);
      if (gap > 24 * 3600e3) out.push({ tone: "info", agent: a, key: "install", title: `${corrAgentName(a)}: installer ran ${Math.floor(gap / 86400e3)} days before its earliest surviving record`,
        detail: `${setup.extra.executable} started ${fmtTs(setup.timestamp_utc)}; the app's own records begin ${fmtTs(new Date(first[0]).toISOString())}.`, rec: setup });
    }
  }
  const fc = state.cur?.summary?.file_checks;
  if (fc && (fc.verdict_missing || 0) > 0) out.push({ tone: "warn", key: "missing", title: `${fmtN(fc.verdict_missing)} file${fc.verdict_missing === 1 ? "" : "s"} an agent wrote ${fc.verdict_missing === 1 ? "is" : "are"} gone from disk`, detail: "NTFS shows no such file: deleted after the agent wrote it, or never created. See the Files tab." });
  const order = { danger: 0, warn: 1, info: 2, ok: 3 };
  return out.sort((x, y) => order[x.tone] - order[y.tone]);
}

// ---------------------------------------------------------------- rendering
function corrCell(lane, d) {
  const n = lane === "net" || lane === "cpu" ? d.lane[lane] : d.lane[lane];
  if (!n) return h("span", { class: "corr-cell" }, "·");
  const lvl = n >= 50 ? 3 : n >= 5 ? 2 : 1;
  let text = fmtN(n), title = "";
  if (lane === "net") { text = `${fmtN(n)} h`; title = `↑ ${fmtBytes(d.lane.sent)} sent · ↓ ${fmtBytes(d.lane.recv)} received over ${n} active hour(s)`; }
  else if (lane === "cpu") { text = `${fmtN(n)} h`; title = `${cycles(d.lane.cpuCycles)} in all`; }
  return h("span", { class: `corr-cell on l${lvl} ${CORR_LANES.find(l => l[0] === lane)[2]}`, title }, text);
}
function corrVerdictPill(v, extra) {
  const [icon, label, tone, title] = CORR_VERDICT[v];
  return h("span", { class: `verdict ${tone}`, title: title + (extra || "") }, h("span", { "aria-hidden": "true" }, icon), label);
}
function corrHourRows(d, pick, data, ex) {
  const dayV = corrVerdict(d, pick, data, ex);
  const rows = [...d.hours.entries()].filter(([, b]) => b.app || b.host).sort((a, b) => a[0].localeCompare(b[0]));
  return h("div", { class: "corr-hours" }, rows.map(([hr, b]) => {
    const v = corrVerdict(b, pick, data, ex);
    const progs = [...b.prog.entries()].sort((x, y) => y[1] - x[1]).slice(0, 5).map(([p]) => p);
    const bits = [b.chat ? `${fmtN(b.chat)} chat` : null, b.logs ? `${fmtN(b.logs)} log` : null, b.files ? `${fmtN(b.files)} file write${b.files === 1 ? "" : "s"}` : null,
      b.pf ? `${fmtN(b.pf)} start${b.pf === 1 ? "" : "s"}` : null, b.sent + b.recv ? `↑ ${fmtBytes(b.sent)} ↓ ${fmtBytes(b.recv)}` : null, b.cpu ? `CPU ${cycles(b.cpu)}` : null].filter(Boolean);
    const t0 = b.t, t1 = b.t + 3599e3;
    return h("div", { class: "corr-hour" },
      h("span", { class: "mono corr-hr" }, `${hr}:00`),
      v && (dayV !== "both" || v === "both") ? corrVerdictPill(v) : v ? h("span", { class: "faint", title: "The day as a whole is corroborated; this hour has host evidence only" }, "host only") : null,
      h("span", { class: "faint" }, bits.join(" · ")),
      progs.length ? h("span", { class: "ex-chips" }, progs.map(p => h("span", { class: "badge outline tiny-badge mono" }, p))) : null,
      pick.length > 1 ? h("span", { class: "faint" }, [...b.agents].map(corrAgentName).join(", ")) : null,
      b.host && !b.app ? chatContext(t0, t1, pick.length === 1 ? pick[0] : null, { compact: true }) : null);
  }));
}
function corrDayRow(d, pick, data, ex) {
  const v = corrVerdict(d, pick, data, ex);
  const box = h("details", { class: `corr-day v-${v}` }, h("summary", { class: "corr-grid" },
    h("strong", { class: "mono" }, d.day),
    ...CORR_LANES.map(l => corrCell(l[0], d)),
    h("span", null, corrVerdictPill(v))));
  box.addEventListener("toggle", () => {
    if (!box.open || box.dataset.filled) return;
    box.dataset.filled = "1";
    box.append(corrHourRows(d, pick, data, ex));
  });
  return box;
}
function corrMatrix(data, ex, pick, onPick) {
  const rows = CORR_AGENTS.filter(a => data.agents.has(a));
  return h("div", { class: "corr-matrix" },
    h("div", { class: "corr-mhead corr-mgrid" }, h("span", null, "Agent"), ...CORR_LANES.map(l => h("span", { class: `corr-lh ${l[2]}`, title: l[3] }, l[1])), h("span", null, "Active days seen by…")),
    ...rows.map(a => {
      const days = corrDays(data, [a]);
      const tot = { chat: 0, logs: 0, files: 0, pf: 0, net: 0, cpu: 0 };
      const vs = new Map();
      for (const d of days) {
        for (const k of Object.keys(tot)) tot[k] += d.lane[k];
        const v = corrVerdict(d, [a], data, ex);
        if (v) vs.set(v, (vs.get(v) || 0) + 1);
      }
      const sel = pick.length === 1 && pick[0] === a;
      return h("button", { type: "button", class: `corr-mrow corr-mgrid${sel ? " sel" : ""}`, title: `Show only ${corrAgentName(a)} below`, onclick: () => onPick(sel ? null : a) },
        h("strong", null, corrAgentName(a)),
        ...CORR_LANES.map(([k, , side]) => h("span", { class: `corr-cell${tot[k] ? ` on l2 ${side}` : ""}` }, tot[k] ? (k === "net" || k === "cpu" ? `${fmtN(tot[k])} h` : fmtN(tot[k])) : "none")),
        h("span", { class: "corr-vs" }, [...vs.entries()].sort((x, y) => y[1] - x[1]).map(([v, n]) => h("span", { class: `verdict ${CORR_VERDICT[v][2]}`, title: CORR_VERDICT[v][3] }, `${fmtN(n)} ${CORR_VERDICT[v][1].toLowerCase()}`))));
    }));
}
function corrFindingEl(f, data, ex, onPick) {
  const icon = { danger: "!", warn: "!", info: "i", ok: "✓" }[f.tone];
  const el = h("div", { class: `corr-find t-${f.tone}` }, h("span", { class: `verdict ${f.tone === "info" ? "neutral" : f.tone}`, "aria-hidden": "true" }, icon),
    h("div", { class: "corr-find-body" }, h("div", { class: "corr-find-title" }, f.title,
      f.agent ? h("button", { class: "linkish", type: "button", onclick: () => onPick(f.agent) }, " show days ↓") : null,
      f.rec ? [" ", recordLink(f.rec.record_id, "details")] : null),
      h("div", { class: "faint" }, f.detail),
      f.uploads ? h("div", { class: "corr-ups" }, f.uploads.map(u => {
        const t = u.b.t;
        return h("div", { class: "corr-up" }, h("span", { class: "mono" }, `${u.day} ${u.hr}:00`), h("span", { class: "badge accent tiny-badge" }, corrAgentName(u.a)),
          h("strong", null, `↑ ${fmtBytes(u.b.sent)}`), h("span", { class: "faint" }, `↓ ${fmtBytes(u.b.recv)}`),
          [...u.b.prog.keys()].length ? h("span", { class: "faint" }, [...u.b.prog.keys()].slice(0, 2).join(", ")) : null,
          chatContext(t, t + 3599e3, u.a, { compact: true }));
      })) : null));
  return el;
}

/* The section on the Execution tab. */
function execCorrelation(ex) {
  const data = corrData();
  const wrap = h("div", { class: "section corr" });
  if (!data.agents.size) return null;
  const missing = EXEC_SOURCES.filter(([k]) => k !== "amcache" && ex.sources?.[k]?.status !== "found").map(([, l]) => l);
  let pick = CORR_AGENTS.filter(a => data.agents.has(a));
  const all = pick.slice();
  const draw = () => {
    wrap.replaceChildren();
    const days = corrDays(data, pick);
    const counts = new Map();
    for (const d of days) { const v = corrVerdict(d, pick, data, ex); if (v) counts.set(v, (counts.get(v) || 0) + 1); }
    wrap.append(h("div", { class: "section-title" }, h("h2", null, "Cross-artifact correlation"),
      h("span", { class: "muted" }, `what the agents' own records say, set against what Windows kept · times in ${tzLabel()}`)));
    if (missing.length) wrap.append(h("p", { class: "help" }, `Not in this collection: ${missing.join(", ")}. Days can look "records only" for that reason; the host lanes are blank, not clean.`));
    const picked = pick.length === 1 ? pick[0] : null;
    wrap.append(h("div", { class: "card card-pad" },
      h("div", { class: "ex-label" }, "Triage findings"),
      h("div", { class: "corr-finds" }, corrFindings(data, ex).map(f => corrFindingEl(f, data, ex, a => { pick = a ? [a] : all.slice(); draw(); wrap.scrollIntoView({ block: "start" }); }))),
    ));
    wrap.append(h("div", { class: "card card-pad" },
      h("div", { class: "ex-label" }, "Evidence by agent ", h("span", { class: "faint" }, "(click an agent to filter the days below)")),
      corrMatrix(data, ex, pick, a => { pick = a ? [a] : all.slice(); draw(); })));
    wrap.append(h("div", { class: "card card-pad" },
      h("div", { class: "corr-days-head" }, h("div", { class: "ex-label" }, `Day by day${picked ? `: ${corrAgentName(picked)}` : ""} `, h("span", { class: "faint" }, `${fmtN(days.length)} active days · click a day for its hours`)),
        picked ? h("button", { class: "btn ghost small", type: "button", onclick: () => { pick = all.slice(); draw(); } }, "Show all agents") : null),
      h("div", { class: "corr-legend faint" }, [...counts.entries()].map(([v, n]) => h("span", null, corrVerdictPill(v), ` ${fmtN(n)}`))),
      h("div", { class: "corr-grid corr-dhead" }, h("span", null, "Day"), ...CORR_LANES.map(l => h("span", { class: `corr-lh ${l[2]}`, title: l[3] }, l[1])), h("span", null, "Verdict")),
      h("div", { class: "corr-daylist" }, days.length ? days.map(d => corrDayRow(d, pick, data, ex)) : h("p", { class: "muted" }, "No activity."))));
  };
  draw();
  return wrap;
}
