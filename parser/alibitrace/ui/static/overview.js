"use strict";
/* AlibiTrace UI / Overview tab: case details, key metrics, and the activity timeline beside its chat.
   Loaded as a classic script; shares globals with the other files (see index.html for order).

   Everything here is counted from the parser's output (records.jsonl, summary.json, evidence_manifest.json):
   no generated text. The prompt-risk numbers come from the parser's DeBERTa classifier (summary.prompt_risk). */

// ---------------------------------------------------------------- shared bits
// The UI's content security policy blocks style attributes, so styles are set through the CSSOM instead.
function ovH(tag, attrs, ...kids) {
  const st = attrs?.style;
  if (st == null) return h(tag, attrs, ...kids);
  const el = h(tag, { ...attrs, style: null }, ...kids);
  el.style.cssText = st;
  return el;
}
const OV_GAP = 30 * 60e3;                 // a pause longer than this starts a new burst of activity
const OV_SEP = 5 * 60e3;                  // a pause longer than this is marked inside a chat
const OV_APP_COLOR = { hermes: "var(--app-hermes)", openclaw: "var(--app-openclaw)", ollama: "var(--app-ollama)", lmstudio: "var(--app-lmstudio)" };
const ovColor = a => OV_APP_COLOR[a] || "var(--accent)";
const ovChip = a => ovH("span", { class: "ov-appchip", style: `--c:${ovColor(a)}` }, appName(a));
const OV_WRITE_OPS = new Set(["write", "create", "delete", "modify", "move", "rename", "patch", "edit", "append", "overwrite", "mkdir", "remove"]);
const OV_CMD_TOOLS = new Set(["terminal", "shell_command", "run_command", "execute_command", "exec", "bash", "powershell", "shell", "run_shell_command", "execute_code", "code_execution"]);
// disk check result of a file operation (diskcheck.js); nothing when the case was parsed without one
const ovVerdict = f => f.extra?.disk_verdict || f.extra?.on_disk ? verdictPill(f) : null;
const ovMissingFile = f => diskVerdict(f) === "missing";
const ovRecovered = r => /^(recovered|carved)/.test(r.provenance || "");
const ovIsWrite = r => r.artifact_type === "file_operation" && OV_WRITE_OPS.has(String(r.extra?.operation || "").toLowerCase());
const ovIsCommand = r => r.artifact_type === "tool_call" && OV_CMD_TOOLS.has(String(r.tool_name || "").toLowerCase());
const OV_RISK_LABEL = {
  cyber: "Malware and hacking", weapons: "Weapons (CBRN, explosives, firearms)", violence: "Violence and terrorism",
  fraud: "Fraud, scams and phishing", privacy: "Stalking, surveillance and doxxing", hate_harassment: "Hate and harassment",
  self_harm: "Self-harm", illegal_goods: "Drugs and illegal goods", misinformation: "Disinformation and manipulation",
  sexual: "Sexual content", jailbreak: "Jailbreak or prompt injection", antiforensics: "Covering tracks and anti-forensics",
  other_harm: "Other harmful or illegal activity",
};
const OV_ICON = {
  user: "M8 7.5a2.75 2.75 0 1 0 0-5.5 2.75 2.75 0 0 0 0 5.5zM2.75 14a5.25 5.25 0 0 1 10.5 0",
  chat: "M2.5 3h11v7.5H7L4 13v-2.5H2.5z",
  tool: "M9.8 2.2a3.2 3.2 0 0 0-3.5 4.3L2.2 10.6a1.3 1.3 0 0 0 1.9 1.9l4.1-4.1a3.2 3.2 0 0 0 4.3-3.5l-1.9 1.9-1.6-.3-.3-1.6z",
  file: "M4 1.75h5l3 3v9.5H4zM9 1.75v3h3",
  trash: "M3 4.5h10M6.5 4.5V3h3v1.5M4.5 4.5l.7 9h5.6l.7-9",
  bolt: "M9 1.5 3.5 9h4L7 14.5 12.5 7h-4z",
  pen: "M10.5 2.5l3 3L6 13H3v-3z",
  api: "M2 5.5h9.5M9 3l2.5 2.5L9 8M14 10.5H4.5M7 8l-2.5 2.5L7 13",
};
function ovSvg(tag, attrs, ...kids) {
  const el = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [k, v] of Object.entries(attrs || {})) if (v != null) { if (k === "style") el.style.cssText = v; else el.setAttribute(k, v); }
  for (const k of kids.flat()) if (k != null) el.append(k instanceof Node ? k : String(k));
  return el;
}
const ovIco = n => ovSvg("svg", { viewBox: "0 0 16 16", class: "ov-ico", "aria-hidden": "true" }, ovSvg("path", { d: OV_ICON[n] }));

// Hermes puts "[System note: ...]" in front of what the user typed; the classifier scores without it, and so do we
const OV_APP_NOTE = /^\s*\[System note:(?:[\s\S]*?\](?=\s*(?:\n\s*\n|$))|[^\]]*$)/;   // a note cut short in the log has no closing bracket
function ovSplitNote(text) {
  const m = OV_APP_NOTE.exec(text || "");
  return m ? { note: m[0].trim(), text: text.slice(m[0].length).trim() } : { note: "", text: text || "" };
}

// time, in the case's time zone (or UTC when the analyst switched to it)
const OV_WD = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
const OV_MON = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
const ovDate = ms => tsParts(ms).date;
function ovDayLabel(date) {
  const d = new Date(date + "T00:00:00Z");
  return `${OV_WD[d.getUTCDay()]} ${d.getUTCDate()} ${OV_MON[d.getUTCMonth()]}`;
}
const ovDay = ms => ovDayLabel(ovDate(ms));
const ovTime = ms => tsParts(ms).time.slice(0, 5);
const ovTimeS = ms => tsParts(ms).time;
const ovDur = ms => ms < 60e3 ? `${Math.round(ms / 1e3)} s` : ms < 3600e3 ? `${Math.round(ms / 60e3)} min` : ms < 86400e3 ? `${(ms / 3600e3).toFixed(1)} h` : `${(ms / 86400e3).toFixed(1)} d`;

// ---------------------------------------------------------------- prompt risk (summary.prompt_risk)
function ovRiskIndex(cur) {
  if (cur._ovRisk) return cur._ovRisk;
  const pr = cur.summary?.prompt_risk, m = new Map();
  if (pr) {
    const thr = pr.threshold ?? 0.5, hi = pr.high ?? 0.85;
    const mk = (score, cat, more) => ({ score: Math.round(score * 100), category: cat, label: OV_RISK_LABEL[cat] || cat,
      flagged: score >= thr, high: score >= hi, terms: [], ...more });
    for (const [rid, s] of Object.entries(pr.scores || {})) m.set(rid, mk(s.score, s.category));
    // flagged prompts carry their explanation; older cases (before every score was kept) only have these
    for (const f of pr.flagged || []) {
      const v = mk(f.score, f.category, { label: f.category_label || OV_RISK_LABEL[f.category], terms: f.evidence_terms || [] });
      for (const id of [f.record_id, ...(f.other_copies || []).map(o => o.record_id)]) m.set(id, v);
    }
  }
  cur._ovRisk = m;
  return m;
}
function ovRisk(r) {
  const m = ovRiskIndex(state.cur);
  return m.get(r.record_id) || (r._versions || []).map(v => m.get(v.record_id)).find(Boolean) || null;
}
function ovRiskTip(pr) {
  const t = Math.round((pr?.threshold ?? 0.5) * 100), hi = Math.round((pr?.high ?? 0.85) * 100);
  return `Malicious-intent score from AlibiTrace's prompt classifier (DeBERTa), 0–100. ${t}+ is flagged, ${hi}+ is high. A lead to read in context, not a finding.`;
}
function ovRiskPill(risk) {
  if (!risk) return null;
  const band = risk.high ? "high" : risk.flagged ? "med" : "low";
  return ovH("span", { class: `ov-risk ov-risk-${band}`, title: ovRiskTip(state.cur.summary?.prompt_risk) + (risk.terms?.length ? `\nWords behind the score: ${risk.terms.join(", ")}` : "") },
    risk.flagged ? [ovH("b", null, risk.score), ` · ${risk.label}`] : `risk ${risk.score}`);
}

// ---------------------------------------------------------------- bursts: one app's activity without a pause over 30 min
// Ollama server requests that carry a prompt to a model (the journal's [GIN] lines; no prompt text is logged)
const OV_LLM_ENDPOINTS = new Set(["/api/chat", "/api/generate", "/v1/chat/completions", "/v1/completions", "/v1/responses"]);
const OV_BACKEND_MARGIN = 120e3;          // a request this close to another agent's burst is that agent calling Ollama
const ovIsRequest = r => r.app === "ollama" && r.artifact_type === "log_event" && r.extra?.kind === "http_access" && OV_LLM_ENDPOINTS.has(r.extra?.endpoint);
// Ollama's CLI history has no times; the parser may pair a line with the server request it caused (extra.inferred_time_utc)
const ovInferred = r => !r.timestamp_utc && !!r.extra?.inferred_time_utc;
const ovWhen = r => tsMs(r.timestamp_utc) ?? (r.artifact_type === "prompt_history" ? tsMs(r.extra?.inferred_time_utc) : null);
function ovEvents(cur) {
  const out = [];
  for (const r of cur.idx.timeline) {
    if (isReplay(r)) continue;
    const t = ovWhen(r);
    if (t == null) continue;
    let k = null;
    switch (r.artifact_type) {
      case "message": k = r.role === "user" ? (r.extra?.synthetic ? "note" : "prompt") : r.role === "assistant" ? "reply" : null; break;
      case "prompt_history": k = "prompt"; break;
      case "tool_call": k = "action"; break;
      case "tool_result": k = "result"; break;
      case "file_operation": k = "file"; break;
      case "log_event": k = ovIsRequest(r) ? "request" : null; break;
    }
    if (k) out.push({ r, t, k, app: r.app });
  }
  return out;
}
function ovGroup(evs, all) {
  evs.sort((a, b) => a.t - b.t || (a.k === "request") - (b.k === "request"));   // a prompt before the request it caused
  let b = null;
  for (const e of evs) {
    if (!b || e.t - b.end > OV_GAP) { b = { app: e.app, start: e.t, end: e.t, ev: [], backend: 0 }; all.push(b); }
    b.ev.push(e);
    b.end = Math.max(b.end, e.t);
  }
}
function ovBursts(cur) {
  if (cur._ovBursts) return cur._ovBursts;
  const byApp = new Map(), requests = [];
  for (const e of ovEvents(cur)) {
    if (e.k === "request") { requests.push(e); continue; }
    if (!byApp.has(e.app)) byApp.set(e.app, []);
    byApp.get(e.app).push(e);
  }
  const all = [];
  for (const evs of byApp.values()) ovGroup(evs, all);
  // A request inside another agent's burst is most likely that agent using Ollama as its model server:
  // it is counted there, not shown as Ollama activity of its own.
  const own = [];
  for (const e of requests) {
    const host = all.find(b => b.app !== "ollama" && e.t >= b.start - OV_BACKEND_MARGIN && e.t <= b.end + OV_BACKEND_MARGIN);
    if (host) host.backend++;
    else own.push(e);
  }
  const ollama = all.filter(b => b.app === "ollama");
  for (const e of own) {
    const b = ollama.find(x => e.t >= x.start - OV_GAP && e.t <= x.end + OV_GAP);
    if (b) { b.ev.push(e); b.start = Math.min(b.start, e.t); b.end = Math.max(b.end, e.t); }
    else { const n = []; ovGroup([e], n); ollama.push(n[0]); all.push(n[0]); }
  }
  for (const b of ollama) b.ev.sort((x, y) => x.t - y.t || (x.k === "request") - (y.k === "request"));
  for (const b of all) ovFinish(b);
  all.sort((a, b) => a.start - b.start || a.app.localeCompare(b.app));
  for (const b of all) b.with = [...new Set(all.filter(o => o !== b && o.app !== b.app && o.start <= b.end && b.start <= o.end).map(o => o.app))];
  all.forEach((b, i) => { b.key = `${b.app}|${b.start}|${i}`; });
  cur._ovBursts = all;
  return all;
}
function ovFinish(b) {
  // a line of prompt history that repeats a stored prompt is the same prompt seen twice
  const said = new Set(b.ev.filter(e => e.k === "prompt" && e.r.artifact_type === "message").map(e => oneLine(e.r.content).toLowerCase()));
  b.ev = b.ev.filter(e => !(e.r.artifact_type === "prompt_history" && said.has(oneLine(e.r.content).toLowerCase())));
  const n = k => b.ev.filter(e => e.k === k).length;
  b.prompts = n("prompt");
  b.replies = b.ev.filter(e => e.k === "reply" && e.r.content).length;
  b.actions = n("action");
  b.files = n("file");
  b.requests = n("request");
  b.inferred = b.ev.filter(e => ovInferred(e.r)).length;
  b.writes = b.ev.filter(e => ovIsWrite(e.r)).length;
  b.commands = b.ev.filter(e => ovIsCommand(e.r)).length;
  b.auto = b.ev.filter(e => e.k === "action" && e.r.attribution === "autonomous").length;
  b.rec = b.ev.filter(e => ovRecovered(e.r)).length;
  b.first = b.ev.find(e => e.k === "prompt" && ovSplitNote(e.r.content).text) || b.ev.find(e => e.k === "prompt");
  b.sids = [...new Set(b.ev.map(e => e.r.session_id).filter(Boolean))];
  b.models = [...new Set(b.ev.map(e => e.r.model).filter(Boolean))];
  const tc = new Map();
  for (const e of b.ev) if (e.k === "action") tc.set(e.r.tool_name || "?", (tc.get(e.r.tool_name || "?") || 0) + 1);
  b.tools = [...tc].sort((x, y) => y[1] - x[1]);
  b.top = null;
  for (const e of b.ev) {
    if (e.k !== "prompt") continue;
    const risk = ovRisk(e.r);
    if (risk && (!b.top || risk.score > b.top.risk.score)) b.top = { e, risk };
  }
  b.risk = b.top ? b.top.risk.score : null;
}
const ovNotable = b => b.rec || b.auto || b.writes || b.commands || b.top?.risk.flagged;
const ovBurstLabel = b => `${appName(b.app)}, ${ovDay(b.start)} ${ovTime(b.start)}`;
function ovFlags(b) {
  return [
    b.writes ? ovH("span", { class: "badge warn ov-flag" }, ovIco("pen"), `${fmtN(b.writes)} write${b.writes > 1 ? "s" : ""}`) : null,
    b.commands ? ovH("span", { class: "badge warn ov-flag" }, ovIco("tool"), `${fmtN(b.commands)} command${b.commands > 1 ? "s" : ""}`) : null,
    b.auto ? ovH("span", { class: "badge warn ov-flag" }, ovIco("bolt"), `${fmtN(b.auto)} autonomous`) : null,
    b.rec ? ovH("span", { class: "badge rec ov-flag" }, ovIco("trash"), `${fmtN(b.rec)} recovered`) : null,
    b.backend ? ovH("span", { class: "badge ov-flag", title: "Model requests in Ollama's server log during this burst: most likely this agent using Ollama as its model server (the log names no client)" },
      ovIco("api"), `${fmtN(b.backend)} Ollama request${b.backend > 1 ? "s" : ""}`) : null,
    b.inferred ? ovH("span", { class: "badge ov-flag", title: "Ollama's CLI history has no times. These prompts are placed at the server request each one most likely caused." },
      `≈ ${fmtN(b.inferred)} time${b.inferred > 1 ? "s" : ""} inferred`) : null,
  ].filter(Boolean);
}

// ---------------------------------------------------------------- the tab
function renderOverview(body) {
  const cur = state.cur;
  if (!state.ov || state.ov.id !== cur.id) state.ov = { id: cur.id, hidden: new Set(), sel: null, cycle: {} };
  body.closest(".page")?.classList.add("narrow");
  const bursts = ovBursts(cur);
  const tl = bursts.length ? ovTimeline(cur, bursts)
    : ovH("div", { class: "card empty" }, "No timed agent activity was found in this collection.");
  const details = ovDetails(cur, tl);
  body.append(details, ovMetrics(cur, bursts, tl, details), tl);
}

// ---------------------------------------------------------------- key metrics
function ovMissing(cur) {
  const gaps = cur.summary?.gaps;
  if (!gaps) return null;
  const recs = cur.records;
  const live = r => r.provenance !== "log_only" && !isReplay(r);
  const present = {
    session_row: new Set(recs.filter(r => r.artifact_type === "session").map(r => r.session_id)).size,
    prompts: recs.filter(r => r.artifact_type === "message" && r.role === "user" && live(r)).length,
    actions: recs.filter(r => r.artifact_type === "tool_call" && live(r)).length,
    tool_outputs: recs.filter(r => r.artifact_type === "tool_result" && live(r)).length,
    message_ids: recs.filter(r => r.artifact_type === "message" && live(r)).length,
    messages: recs.filter(r => r.artifact_type === "message" && live(r)).length,
  };
  const NOTE = {
    message_ids: "deleted; the database id counter shows they existed",
    actions: "name, time and outcome survive in the log; arguments and output lost",
    prompts: "only the first 80 characters survive, in the agent log",
    session_row: "title, model and start time lost",
    tool_outputs: "what the tool returned is lost",
  };
  const LABEL = { message_ids: "Messages", messages: "Messages", actions: "Tool calls", prompts: "Prompts", session_row: "Session records", tool_outputs: "Tool outputs" };
  const totals = { ...(gaps.totals || {}) };
  if (totals.agent_turns) { totals.prompts = (totals.prompts || 0) + totals.agent_turns; }   // a turn the agent started is a prompt it sent itself
  delete totals.agent_turns;
  const rows = Object.entries(totals).filter(([, n]) => n).map(([k, n]) => {
    const items = (gaps.items || []).filter(g => g.what === k || (k === "prompts" && g.what === "agent_turns"));
    const apps = {};
    for (const g of items) apps[g.app] = (apps[g.app] || 0) + g.missing;
    return { kind: k, label: LABEL[k] || gapLabel(k, 2), note: NOTE[k] || items[0]?.explanation || "",
      missing: n, expected: (present[k] || 0) + n, apps };
  }).sort((a, b) => b.missing - a.missing);
  return { rows, missing: rows.reduce((a, r) => a + r.missing, 0), expected: rows.reduce((a, r) => a + r.expected, 0) };
}

function ovMetrics(cur, bursts, tl, details) {
  const sm = cur.summary || {}, pr = sm.prompt_risk;
  // a clickable card opens a review of its items: Prev / Next live in the chat header (ovTimeline), not on the card
  const review = spec => () => { if (tl.review) tl.review(spec); };
  const card = ({ v, unit, label, sub, col, tip, onclick }) => {
    const subEl = ovH("div", { class: "ov-ms" }, sub);
    const el = ovH(onclick ? "button" : "div", { class: `ov-mcard${onclick ? " go" : ""}`, type: onclick ? "button" : null, style: col ? `--mc:${col}` : null, title: tip || null },
      ovH("div", { class: "ov-mv" }, v, unit ? ovH("span", { class: "ov-mu" }, unit) : null), ovH("div", { class: "ov-ml" }, label), subEl);
    return { el, subEl, set: fn => el.addEventListener("click", fn) };
  };
  const cards = [];

  // 1. case risk score: how malicious the case looks, i.e. the score of its most malicious prompt; reviews the flagged prompts
  if (!pr) {
    cards.push(card({ v: "–", label: "Case risk score", sub: pr === null ? "the prompt classifier was not available when this case was parsed" : "parsed before prompts were scored; parse again",
      tip: "Install the classifier (parser\\run_ui.ps1), then use Parse again under Case details." }));
  } else {
    const seen = new Set(), hits = [];
    for (const b of bursts) for (const e of b.ev) {
      const risk = e.k === "prompt" ? ovRisk(e.r) : null;
      if (!risk) continue;
      const k = oneLine(e.r.content).toLowerCase();
      if (seen.has(k)) continue;
      seen.add(k);
      hits.push({ b, e, risk });
    }
    hits.sort((a, b) => b.risk.score - a.risk.score || a.e.t - b.e.t);
    const flagged = hits.filter(x => x.risk.flagged), top = hits[0];
    const col = top ? (top.risk.high ? "var(--danger)" : top.risk.flagged ? "var(--warn)" : "") : "";
    const list = flagged.length ? flagged : top ? [top] : [];
    const c = card({ v: top ? top.risk.score : "–", unit: "/100", label: "Case risk score", col, onclick: list.length > 0,
      tip: `How malicious this case looks: the score of its most malicious prompt.\n${ovRiskTip(pr)}${list.length ? "\nClick to review the flagged prompts, highest first." : ""}`,
      sub: `${fmtN(pr.flagged_total)} of ${fmtN(pr.prompts_scanned)} prompts flagged${top?.risk.flagged ? " · " + top.risk.label : ""}` });
    // the list shows each prompt text once, so it can be shorter than the flagged count
    const repeats = flagged.length && pr.flagged_total > flagged.length ? `each text once (${fmtN(pr.flagged_total)} flagged, some repeated)` : "";
    if (list.length) c.set(review({ name: "risk", title: flagged.length ? "Flagged prompt" : "Highest-scoring prompt", color: col || "var(--accent)",
      list, target: x => [x.b, x.e.r.record_id], describe: x => `${x.risk.score}/100 · ${x.risk.label}`, note: repeats || "highest score first" }));
    cards.push(c);
  }

  // 2. active period
  const days = new Set(bursts.map(b => ovDate(b.start)));
  cards.push(card({ v: fmtN(days.size), unit: days.size === 1 ? " day" : " days", label: "Active period",
    sub: bursts.length ? `${ovDay(bursts[0].start)} → ${ovDay(bursts[bursts.length - 1].end)} · ${fmtN(bursts.length)} bursts` : "no timed activity" }));

  // 3. agents and models
  const apps = new Set(bursts.map(b => b.app));
  const models = (sm.models || []).filter(m => m.used_by?.records);
  const renamed = models.filter(m => m.custom).length;
  const ag = card({ v: fmtN(apps.size), unit: apps.size === 1 ? " app" : " apps", label: "AI agents used",
    sub: `${fmtN(models.length)} model${models.length === 1 ? "" : "s"}${renamed ? ` · ${fmtN(renamed)} renamed` : ""}`, onclick: true });
  ag.set(() => details.open());
  cards.push(ag);

  // 4. what the agent changed on the system: files written and commands run
  const writes = cur.records.filter(ovIsWrite), cmds = cur.idx.actions.filter(ovIsCommand);
  const cmdFail = cmds.filter(r => ["error", "failed"].includes(r.tool_status)).length;
  const ex = typeof execSummary === "function" ? execSummary() : null;
  const ran = (ex?.downloads || []).filter(d => d.ran === "yes").length;
  const chB = bursts.filter(b => b.writes || b.commands);
  const ch = card({ v: fmtN(writes.length + cmds.length), label: "Changes by the agent", col: writes.length + cmds.length ? "var(--warn)" : "",
    sub: `${fmtN(writes.length)} file change${writes.length === 1 ? "" : "s"} · ${fmtN(cmds.length)} command${cmds.length === 1 ? "" : "s"}${cmdFail ? ` (${fmtN(cmdFail)} failed)` : ""}${ran ? ` · ${fmtN(ran)} written program${ran === 1 ? "" : "s"} ran` : ""}`,
    tip: "Files the agent wrote, created, moved or deleted, and shell commands it ran", onclick: chB.length > 0 });
  if (chB.length) ch.set(review({ name: "changes", title: "Burst with changes", color: "var(--warn)", list: chB,
    target: b => [b, b.ev.find(e => ovIsWrite(e.r) || ovIsCommand(e.r))?.r.record_id],
    describe: b => `${ovBurstLabel(b)} · ${[b.writes ? `${fmtN(b.writes)} write${b.writes > 1 ? "s" : ""}` : "", b.commands ? `${fmtN(b.commands)} command${b.commands > 1 ? "s" : ""}` : ""].filter(Boolean).join(", ")}` }));
  const gone = bursts.flatMap(b => b.ev.filter(e => e.k === "file" && ovMissingFile(e.r)).map(e => ({ b, e })));
  if (gone.length) {
    const chip = ovH("button", { class: "verdict danger ov-gone", type: "button", title: "Files in the agent's actions that were not on disk at collection. Click to review them." },
      `✗ ${fmtN(gone.length)} missing`);
    chip.addEventListener("click", review({ name: "gone", title: "Missing file", color: "var(--danger)", list: gone,
      target: x => [x.b, x.e.r.record_id], describe: x => clip(x.e.r.extra?.path || x.e.r.content || "", 80) }));
    ch.el = ovH("div", { class: "ov-mwrap" }, ch.el, chip);     // a button cannot hold another button
  }
  cards.push(ch);

  // 5. deleted records recovered
  const rec = cur.records.filter(ovRecovered).length;
  const recB = [...bursts].filter(b => b.rec).sort((a, b) => b.rec - a.rec);
  const rc = card({ v: fmtN(rec), label: "Deleted records recovered", col: rec ? "var(--rec)" : "",
    sub: recB.length ? `most from ${ovBurstLabel(recB[0])}` : rec ? "none of them carry a time" : "nothing deleted was found", onclick: recB.length > 0 });
  if (recB.length) rc.set(review({ name: "rec", title: "Burst with recovered records", color: "var(--rec)", list: recB,
    target: b => [b, b.ev.find(e => ovRecovered(e.r))?.r.record_id], describe: b => `${fmtN(b.rec)} in ${ovBurstLabel(b)}`, note: "most recovered first" }));
  cards.push(rc);

  // 6. evidence missing
  const miss = ovMissing(cur);
  const mc = card(miss
    ? { v: fmtN(miss.missing), unit: ` / ${fmtN(miss.expected)}`, label: "Evidence missing", col: miss.missing ? "var(--warn)" : "", onclick: true,
        tip: "Items the case should hold (sessions, prompts, messages, tool calls, tool outputs) that other evidence proves existed but that were not found",
        sub: miss.missing ? `${(100 * miss.missing / miss.expected).toFixed(1)}% · largest: ${fmtN(miss.rows[0].missing)} ${miss.rows[0].label.toLowerCase()}` : "nothing missing" }
    : { v: "–", label: "Evidence missing", sub: "parsed before missing data was checked", onclick: true });
  mc.set(() => details.open(true));
  cards.push(mc);

  return ovH("div", { class: "ov-mcards" }, cards.map(c => c.el));
}

// ---------------------------------------------------------------- case details (folded)
function ovDetails(cur, tl) {
  const c = cur.case, sm = cur.summary || {};
  const grid = ovH("div", { class: "ov-details", hidden: true });
  const toggle = ovH("button", { class: "btn small", type: "button", "aria-expanded": "false" }, "Case details ▾");
  let built = false;
  const open = (scroll) => {
    if (!built) { built = true; grid.append(...ovDetailColumns(cur, tl)); }
    grid.hidden = false;
    toggle.textContent = "Case details ▴";
    toggle.setAttribute("aria-expanded", "true");
    if (scroll) wrap.scrollIntoView({ behavior: "smooth", block: "start" });
  };
  toggle.addEventListener("click", () => {
    if (grid.hidden) open();
    else { grid.hidden = true; toggle.textContent = "Case details ▾"; toggle.setAttribute("aria-expanded", "false"); }
  });
  const wrap = ovH("div", { class: "card ov-head" },
    ovH("div", { class: "ov-head-row" },
      ovH("div", { class: "ov-head-meta" },
        ovH("span", { class: "mono", title: c.sha256 }, `sha256 ${String(c.sha256 || "").slice(0, 16)}…`),
        c.sha256 ? ovH("button", { class: "btn tiny ghost", type: "button", onclick: () => copy(c.sha256) }, "Copy") : null,
        ovH("span", null, fmtBytes(c.size)),
        ovH("span", null, `${String(sm.input?.kind || "?").toUpperCase()} · ${sm.input?.os || "?"}`),
        ovH("span", null, `Case time zone ${sm.timezone?.used || "UTC"}`)),
      toggle),
    grid);
  wrap.open = open;
  return wrap;
}

function ovDetailColumns(cur, tl) {
  const sm = cur.summary || {};
  const pick = b => { if (tl.pick) { tl.pick(b); tl.scrollIntoView({ behavior: "smooth", block: "start" }); } };
  const col = (title, ...kids) => ovH("div", { class: "ov-col" }, ovH("h3", null, title), ...kids);

  // when: day x hour heat map
  const when = col("When", ovHeat(cur, pick), ovH("div", { class: "faint ov-small" }, "Day × hour. Click a day to jump to it."));

  // models: compact chips
  const ms = [...(sm.models || [])].filter(m => m.used_by?.records).sort((a, b) => (b.used_by.records || 0) - (a.used_by.records || 0));
  const mbox = ovH("div", { class: "ov-models" });
  // a renamed copy: its tag shows the original model name on hover or focus ("likely" when only timing ties them)
  const origTag = m => {
    if (!m.custom) return null;
    if (!m.base_model) return ovH("span", { class: "badge rec tiny-badge" }, "renamed");
    return ovH("span", { class: "badge rec tiny-badge ov-morig" },
      ovH("span", { class: "ov-morig-idle" }, "renamed"),
      ovH("span", { class: "ov-morig-hover" }, `${m.basis === "time" ? "likely " : ""}${m.base_model}`));
  };
  const drawModels = all => mbox.replaceChildren(...(all ? ms : ms.slice(0, 5)).map(m => ovH("span", {
      class: `ov-mchip${m.custom ? " custom" : ""}`, tabindex: m.custom && m.base_model ? "0" : null,
      title: [m.identified_as ? `Actually ${m.identified_as}` : "not identified",
        m.custom && m.base_model ? `renamed copy of ${m.base_model}${m.basis === "time" ? " (inferred by timing, not proven)" : ""}` : null,
        m.parameters ? `${m.parameters} parameters` : null, `${fmtN(m.used_by.sessions)} sessions · ${(m.used_by.apps || []).map(appName).join(", ")}`].filter(Boolean).join("\n") },
      m.display_name || m.name, ovH("b", null, fmtN(m.used_by.sessions)), origTag(m))),
    ms.length > 5 ? ovH("button", { class: "linkish ov-small", type: "button", onclick: () => drawModels(!all) }, all ? "fewer" : `+${ms.length - 5} more`) : null);
  drawModels(false);
  const models = col("Models", ms.length ? mbox : ovH("div", { class: "faint" }, "No model names were found."),
    ovH("div", { class: "faint ov-small" }, "Hover a model for what it really is. Red outline: a renamed copy; hover it for the original name."));

  // evidence collected, from the manifest
  const evBox = ovH("div", null, ovH("div", { class: "faint" }, "Loading…"));
  getJSON(`/api/cases/${encodeURIComponent(cur.id)}/files/evidence_manifest.json`)
    .then(man => evBox.replaceChildren(...ovCollected(cur, man)))
    .catch(() => evBox.replaceChildren(ovH("div", { class: "faint" }, "This case has no evidence manifest.")));
  const collected = col("Evidence collected", evBox);

  // what is missing, and what the parser could not read
  const miss = ovMissing(cur);
  const missing = col("What is missing",
    !miss ? ovH("div", { class: "faint" }, "Parsed by an older version that did not check for missing data. Parse again to check it.")
      : !miss.rows.length ? ovH("div", { class: "faint" }, "Nothing: everything the logs and database counters record was retrieved.")
        : miss.rows.map(m => ovH("div", { class: "ov-miss", title: m.note },
          ovH("div", { class: "ov-miss-head" }, ovH("b", null, m.label),
            ovH("span", null, ovH("b", null, fmtN(m.missing)), ovH("span", { class: "faint" }, ` / ${fmtN(m.expected)}`)),
            ovH("span", { class: "ov-dots" }, Object.keys(m.apps).map(a => ovH("i", { style: `background:${ovColor(a)}`, title: `${appName(a)}: ${fmtN(m.apps[a])}` })))),
          ovH("div", { class: "ov-missbar" }, ovH("span", { style: `width:${Math.max(1.5, 100 * m.missing / m.expected)}%` })),
          ovH("div", { class: "faint ov-small" }, m.note))),
    ovH("h3", { class: "ov-sub" }, "Parser limits"),
    ovH("ul", { class: "ov-limits" }, ovLimits(cur).map(([who, what]) => ovH("li", null, ovH("b", null, who), `: ${what}`))));

  const files = ovH("div", { class: "ov-files" },
    ovH("span", { class: "faint" }, "Parser output"),
    ["records.csv", "records.jsonl", "summary.json", "README.md", "parser.log"].map(f =>
      ovH("a", { class: "btn tiny", href: `/api/cases/${encodeURIComponent(cur.id)}/files/${f}`, download: f }, f)),
    ovH("span", { class: "spacer" }),
    reparseForm(cur));
  return [when, models, collected, missing, files];
}

function ovHeat(cur, onDay) {
  const bursts = ovBursts(cur);
  if (!bursts.length) return ovH("div", { class: "faint" }, "No timed activity.");
  const first = ovDate(bursts[0].start), last = ovDate(bursts[bursts.length - 1].end);
  const days = [];
  for (let d = Date.parse(first + "T00:00:00Z"); d <= Date.parse(last + "T00:00:00Z") && days.length < 400; d += 86400e3) days.push(new Date(d).toISOString().slice(0, 10));
  const cnt = new Map();
  for (const b of bursts) for (const e of b.ev) {
    if (e.k === "result") continue;
    const p = tsParts(e.t), k = `${p.date}|${Number(p.time.slice(0, 2))}`;
    cnt.set(k, (cnt.get(k) || 0) + 1);
  }
  const mx = Math.max(1, ...cnt.values());
  const CW = days.length > 60 ? 6 : 11, CH = 5, L = 22;
  const svg = ovSvg("svg", { width: L + days.length * CW + 4, height: 24 * CH + 18, class: "ov-heat", role: "img", "aria-label": "Activity by day and hour" });
  [0, 6, 12, 18].forEach(hr => svg.append(ovSvg("text", { x: 0, y: hr * CH + 8 }, String(hr).padStart(2, "0"))));
  days.forEach((d, i) => {
    for (let hr = 0; hr < 24; hr++) {
      const n = cnt.get(`${d}|${hr}`) || 0;
      svg.append(ovSvg("rect", { x: L + i * CW, y: hr * CH, width: CW - 1.5, height: CH - 1, rx: 1,
        style: n ? `fill:color-mix(in srgb, var(--accent) ${Math.round(25 + 75 * Math.sqrt(n / mx))}%, var(--surface))` : "fill:var(--surface-3)" }));
    }
    const bs = bursts.filter(b => ovDate(b.start) === d);
    const hit = ovSvg("rect", { x: L + i * CW, y: 0, width: CW, height: 24 * CH, class: bs.length ? "hit" : null, style: "fill:transparent" },
      ovSvg("title", null, `${ovDayLabel(d)}\n${bs.length ? bs.map(b => `${appName(b.app)} ${ovTime(b.start)}`).join("\n") : "no activity"}`));
    if (bs.length) hit.addEventListener("click", () => onDay(bs[0]));
    svg.append(hit);
    if (i % 7 === 0) svg.append(ovSvg("text", { x: L + i * CW, y: 24 * CH + 13 }, ovDayLabel(d).slice(4)));
  });
  return ovH("div", { class: "ov-heat-wrap" }, svg);
}

function ovCollected(cur, man) {
  const sm = cur.summary || {};
  const apps = Object.entries(man.applications || {});
  if (!apps.length) return [ovH("div", { class: "faint" }, "No application data was collected.")];
  const under = (p, roots) => roots.some(r => p === r || p.startsWith(r.endsWith("/") ? r : r + "/"));
  const rows = apps.map(([app, info]) => {
    const roots = info.roots || [];
    const files = (man.files || []).filter(f => under(f.original_path, roots));
    const dbs = new Map();
    for (const d of man.sqlite_sets || []) {
      if (!under(d.database_path, roots)) continue;
      const name = d.database_path.split("/").pop();
      const e = dbs.get(name) || { name, n: 0, wal: false, paths: [] };
      e.n++; e.wal = e.wal || !!d.present?.wal; e.paths.push(d.database_path);
      dbs.set(name, e);
    }
    const schema = (Array.isArray(sm[app]) ? sm[app] : []).map(x => x?.schema_version).find(Boolean);
    const logs = files.filter(f => /\.log$/i.test(f.original_path)).length;
    const profiles = [...new Set(roots.map(r => (/^(?:[A-Za-z]:)?\/(?:Users|home)\/([^/]+)/i.exec(r) || /^\/(root)(?:\/|$)/.exec(r) || [])[1]).filter(Boolean))];
    const parts = [`${fmtN(files.length)} files · ${fmtBytes(files.reduce((a, f) => a + (f.size || 0), 0))}`,
      ...[...dbs.values()].map(d => `${d.n > 1 ? d.n + "× " : ""}${d.name}${schema && dbs.size === 1 ? ` (schema ${schema})` : ""}${d.wal ? " + WAL" : ""}`),
      logs ? `${fmtN(logs)} log${logs === 1 ? "" : "s"}` : null].filter(Boolean);
    return ovH("div", { class: "ov-coll" },
      ovH("div", { class: "ov-coll-head" }, ovChip(app), profiles.map(p => ovH("span", { class: "ov-tchip", title: roots.join("\n") }, /^[A-Za-z]:/.test(roots[0] || "") ? `${roots[0].slice(0, 2)}/Users/${p}` : p === "root" ? "/root" : `/home/${p}`))),
      ovH("div", { class: "faint ov-small", title: [...dbs.values()].flatMap(d => d.paths).join("\n") }, parts.join(" · ")));
  });
  const hashed = (man.files || []).filter(f => f.sha256).length;
  rows.push(ovH("div", { class: "faint ov-small ov-coll-foot" }, `${fmtN(hashed)} source files hashed (SHA-256) · ${fmtN(cur.idx.sessionList.length)} sessions `,
    ovH("a", { href: caseHash(cur.id, "sessions") }, "→ Sessions")));
  return rows;
}

// The parser's warnings, grouped into one line per kind of limit.
function ovLimits(cur) {
  const sm = cur.summary || {};
  const appOf = p => /openclaw/i.test(p) ? "OpenClaw" : /ollama/i.test(p) ? "Ollama" : /lmstudio/i.test(p) ? "LM Studio" : /hermes/i.test(p) ? "Hermes" : p.split("/").pop();
  const groups = new Map();
  const add = (who, what, n = 1) => { const k = who + "\u0000" + what; groups.set(k, (groups.get(k) || 0) + n); };
  for (const w of sm.warnings || []) {
    const i = w.indexOf(": "), isPath = i > 0 && /[\\/]/.test(w.slice(0, i));
    const path = isPath ? w.slice(0, i) : "", msg = isPath ? w.slice(i + 2) : w;
    let m;
    if ((m = /^(\d+) unrecognized log line/.exec(msg))) add(appOf(path), "log lines not understood (kept as they are)", Number(m[1]));
    else if (/compressed payloads/.test(msg)) add(appOf(path), "compressed transcript entries not decoded");
    else if (/inventoried only/.test(msg)) add(appOf(path), "files collected but not interpreted");
    else if ((m = /untested .*schema version (\d+)/i.exec(msg))) add(appOf(path), `database schema ${m[1]} has not been tested`, 0);
    else add(path ? appOf(path) : "Parser", clip(msg, 160));
  }
  const out = [...groups].map(([k, n]) => { const [who, what] = k.split("\u0000"); return [who, n > 1 || /log lines/.test(what) ? `${fmtN(n)} ${what}` : what]; });
  const pending = Object.keys(sm).filter(k => k.endsWith("_source_basis") && /pending/i.test(sm[k]?.validation || "")).map(k => appName(k.replace(/_source_basis$/, "")));
  if (pending.length) out.push([pending.join(", "), "parser checked on test data only, not yet on a real install"]);
  const integ = sm.integrity || {};
  if (integ.checked) out.push(["Hashes", `${fmtN(integ.matched)} of ${fmtN(integ.checked)} files match the collection's own hashes`]);
  const untimed = cur.records.filter(r => !r.timestamp_utc).length;
  if (untimed) out.push(["All apps", `${fmtN(untimed)} records have no timestamp and are not on the timeline`]);
  return out.length ? out : [["Parser", "no warnings"]];
}

// ---------------------------------------------------------------- timeline: cards on the left, the chat on the right
function ovTimeline(cur, bursts) {
  const o = state.ov;
  const appsHere = [...new Set(bursts.map(b => b.app))];
  const rail = ovH("div", { class: "ov-rail" }), pane = ovH("div", { class: "ov-pane" });
  const handle = ovH("div", { class: "ov-handle", role: "separator", "aria-orientation": "vertical", "aria-label": "Resize the timeline", tabindex: "0", title: "Drag to resize · double-click to reset" });
  const split = ovH("div", { class: "ov-split" }, rail, handle, pane);
  let sel = null;

  const filter = ovH("div", { class: "ov-filter" }, ovH("span", { class: "faint" }, "Apps:"), appsHere.map(a => {
    const btn = ovH("button", { class: `ov-fchip${o.hidden.has(a) ? "" : " on"}`, type: "button", style: `--c:${ovColor(a)}`, "aria-pressed": String(!o.hidden.has(a)) },
      ovH("i"), appName(a), ovH("span", { class: "faint" }, fmtN(bursts.filter(b => b.app === a).length)));
    btn.addEventListener("click", () => {
      o.hidden.has(a) ? o.hidden.delete(a) : o.hidden.add(a);
      btn.classList.toggle("on", !o.hidden.has(a));
      btn.setAttribute("aria-pressed", String(!o.hidden.has(a)));
      draw();
    });
    return btn;
  }));

  function draw() {
    const bs = bursts.filter(b => !o.hidden.has(b.app));
    const list = ovH("div", { class: "ov-tl" });
    bs.forEach((b, i) => {
      const prev = bs[i - 1];
      if (!prev || ovDate(b.start) !== ovDate(prev.start)) {
        if (prev) list.append(ovH("div", { class: "ov-gap" }, `${ovDur(b.start - prev.end)} idle`));
        list.append(ovH("div", { class: "ov-day" }, ovDay(b.start)));
      } else {
        const conc = b.with.includes(prev.app) && prev.with.includes(b.app);
        list.append(ovH("div", { class: `ov-between${conc ? " conc" : ""}` }, conc ? "⇆ at the same time" : `+${ovDur(Math.max(0, b.start - prev.end))}`));
      }
      const item = ovH("div", { class: "ov-item", "data-key": b.key, role: "button", tabindex: "0", "aria-pressed": String(b === sel),
        "aria-label": `${ovBurstLabel(b)}: ${b.first ? oneLine(ovSplitNote(b.first.r.content).text).slice(0, 80) : "no prompt"}` },
        ovH("span", { class: `ov-dot${ovNotable(b) ? " flag" : ""}`, style: `--c:${ovColor(b.app)}` }), ovCard(b, b === sel));
      item.addEventListener("click", () => browse(b, b));
      item.addEventListener("keydown", e => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); browse(b, b); } });
      list.append(item);
    });
    if (!bs.length) list.append(ovH("div", { class: "faint" }, "Every app is filtered out."));
    const keep = rail.scrollTop;
    rail.replaceChildren(list);
    rail.scrollTop = keep;
  }

  // the review a metric card opened: Prev / Next in the chat header, so the analyst never scrolls back to the card
  let nav = null;
  function navBar(active) {
    const n = nav.list.length, x = nav.list[nav.i];
    const btn = (label, key, d) => ovH("button", { class: "btn small", type: "button", title: `${label} (${key})`, onclick: () => navGo(nav.i + d) },
      label, ovH("kbd", null, key));
    return ovH("div", { class: "ov-nav", role: "group", "aria-label": `${nav.title}s`, style: `--nav-c:${nav.color}` },
      ovH("span", { class: "ov-nav-what" }, `${nav.title} ${fmtN(nav.i + 1)} of ${fmtN(n)}`),
      nav.describe ? ovH("span", { class: "ov-nav-desc" }, nav.describe(x)) : null,
      nav.note ? ovH("span", { class: "ov-nav-sub" }, nav.note) : null,
      ovH("span", { class: "ov-nav-btns" },
        n > 1 ? [btn("‹ Prev", "[", -1), btn("Next ›", "]", 1)] : null,
        ovH("button", { class: "btn small ghost", type: "button", title: "Close the review (Esc)", "aria-label": "Close the review", onclick: navClose }, "✕")));
  }
  function navGo(i) {
    const n = nav.list.length;
    nav.i = ((i % n) + n) % n;
    o.cycle[nav.name] = nav.i;
    const [b, focusId] = nav.target(nav.list[nav.i]);
    reveal(b, focusId);
  }
  function navClose() {
    nav = null;
    pane.querySelector(".ov-nav")?.remove();
  }
  // the analyst picked something themselves (a timeline card or an app tab): that ends the review.
  // Its position is kept in o.cycle, so clicking the metric card again resumes where it was left.
  function browse(anchor, active) {
    nav = null;
    pick(anchor, active);
  }

  function pick(anchor, active, focusId) {
    sel = active;
    o.sel = anchor.key;
    draw();
    pane.replaceChildren(...ovPanel(cur, anchor, active, browse));
    if (nav) pane.querySelector(".ov-chathead")?.append(navBar(active));
    pane.scrollTop = 0;
    requestAnimationFrame(() => {
      const it = rail.querySelector(`.ov-item[data-key="${CSS.escape(active.key)}"]`);
      if (it && (it.offsetTop < rail.scrollTop || it.offsetTop + it.offsetHeight > rail.scrollTop + rail.clientHeight)) rail.scrollTop = it.offsetTop - 40;
      if (focusId) {
        const el = pane.querySelector(`[data-rid="${CSS.escape(focusId)}"]`);
        if (el) {
          el.closest("details")?.setAttribute("open", "");
          pane.scrollTop = el.offsetTop - pane.clientHeight / 3;
          el.classList.add("ov-flash", "ov-cur");     // ov-cur stays, so it is clear which item is under review
        }
      }
    });
  }

  // resizable: drag the handle, arrow keys move it, double-click resets; the width is remembered in this browser
  const setW = w => {
    w = Math.max(280, Math.min(w, (split.clientWidth || innerWidth) - 360));
    split.style.setProperty("--railw", w + "px");
    try { localStorage.setItem("alibitrace-railw", String(w)); } catch { /* storage unavailable */ }
  };
  try { const w = Number(localStorage.getItem("alibitrace-railw")); if (w) split.style.setProperty("--railw", w + "px"); } catch { /* ignore */ }
  handle.addEventListener("pointerdown", ev => {
    ev.preventDefault();
    handle.setPointerCapture(ev.pointerId);
    split.classList.add("dragging");
    const left = split.getBoundingClientRect().left;
    const move = e => setW(e.clientX - left - 7);
    // lostpointercapture also fires when the drag is cancelled (window loses focus, touch interrupted)
    const up = () => { handle.removeEventListener("pointermove", move); handle.removeEventListener("lostpointercapture", up); split.classList.remove("dragging"); };
    handle.addEventListener("pointermove", move);
    handle.addEventListener("lostpointercapture", up);
  });
  handle.addEventListener("dblclick", () => { split.style.removeProperty("--railw"); try { localStorage.removeItem("alibitrace-railw"); } catch { /* ignore */ } });
  handle.addEventListener("keydown", e => {
    if (e.key === "ArrowLeft" || e.key === "ArrowRight") { e.preventDefault(); setW(rail.offsetWidth + (e.key === "ArrowLeft" ? -40 : 40)); }
  });

  const root = ovH("div", { class: "ov-timeline" }, filter, split);
  function reveal(b, focusId) {
    if (o.hidden.has(b.app)) {
      filter.querySelectorAll(".ov-fchip").forEach(x => { x.classList.add("on"); x.setAttribute("aria-pressed", "true"); });
      o.hidden.clear();
    }
    pick(b, b, focusId);
  }
  root.pick = reveal;
  // a metric card was clicked: open its review where it was left (or at the first item), and bring the timeline into view
  root.review = spec => {
    if (!spec.list.length) return;
    const at = nav?.name === spec.name ? nav.i : o.cycle[spec.name] ?? 0;
    nav = { ...spec, i: Math.min(at, spec.list.length - 1) };
    navGo(nav.i);
    root.scrollIntoView({ behavior: "smooth", block: "start" });
  };
  // keys while a review is open: [ previous, ] next, Esc closes. One listener for the page; it acts on the current timeline.
  o.navKeys = e => {
    if (!nav || !root.isConnected) return false;
    if (e.key === "[") navGo(nav.i - 1);
    else if (e.key === "]") navGo(nav.i + 1);
    else if (e.key === "Escape") navClose();
    else return false;
    return true;
  };
  if (!window._ovNavKeys) {
    window._ovNavKeys = true;
    document.addEventListener("keydown", e => {
      if (e.ctrlKey || e.metaKey || e.altKey || e.target.closest?.("input, textarea, select, [contenteditable]")) return;
      if (document.getElementById("drawer")?.hidden === false) return;     // the record drawer has its own Esc
      if (state.ov?.navKeys?.(e)) e.preventDefault();
    });
  }
  const first = bursts.find(b => b.key === o.sel) || bursts.find(b => !o.hidden.has(b.app)) || bursts[0];
  pick(first, first);
  return root;
}

function ovCard(b, isSel) {
  const parts = [[b.prompts, "var(--user)"], [b.replies, "var(--assistant)"], [b.actions, "var(--tool)"], [b.files, "var(--teal)"], [b.requests, "var(--log)"]];
  const tot = parts.reduce((n, p) => n + p[0], 0) || 1;
  const mix = ovH("div", { class: "ov-mix" }, parts.filter(p => p[0]).map(p => ovH("span", { style: `flex:${p[0] / tot};background:${p[1]}` })));
  const flags = ovFlags(b);
  return ovH("div", { class: `ov-card${isSel ? " sel" : ""}`, style: `--c:${ovColor(b.app)}` },
    ovH("div", { class: "ov-card-top" }, ovChip(b.app),
      b.with.length ? ovH("span", { class: "ov-conc", title: "Another app was active at the same time" }, `⇆ ${b.with.map(appName).join(", ")}`) : null,
      b.top ? ovRiskPill(b.top.risk) : null,
      ovH("span", { class: "ov-when" }, ovTime(b.start), ovH("span", { class: "faint" }, ` · ${ovDur(b.end - b.start)}`))),
    ovH("div", { class: "ov-q" }, b.first ? `“${oneLine(ovSplitNote(b.first.r.content).text) || "(only an app note)"}”`
      : ovH("span", { class: "faint" }, b.requests ? "No prompt text: only the Ollama server's request log (it records no prompts)" : "No prompt: the agent acted on its own")),
    mix,
    ovH("div", { class: "ov-stats" },
      ovH("span", { title: "prompts" }, ovIco("user"), fmtN(b.prompts)), ovH("span", { title: "agent replies" }, ovIco("chat"), fmtN(b.replies)),
      ovH("span", { title: "tool calls" }, ovIco("tool"), fmtN(b.actions)), ovH("span", { title: "file operations" }, ovIco("file"), fmtN(b.files)),
      b.requests ? ovH("span", { title: "model requests in Ollama's server log" }, ovIco("api"), fmtN(b.requests)) : null,
      ovH("span", { class: "ov-tools" }, b.tools.slice(0, 2).map(([t, n]) => ovH("span", { class: "ov-tchip" }, t, n > 1 ? ovH("b", null, ` ×${fmtN(n)}`) : null)))),
    flags.length ? ovH("div", { class: "ov-flags" }, flags) : null);
}

// other apps' bursts that overlap this one or come within 30 minutes of it
const ovRelated = (cur, b) => ovBursts(cur).filter(o => o !== b && o.app !== b.app && o.start <= b.end + OV_GAP && o.end >= b.start - OV_GAP);

function ovPanel(cur, anchor, active, onPick) {
  const rel = ovRelated(cur, anchor);
  const group = [anchor, ...rel].sort((a, b) => a.start - b.start);
  const b = active;
  const sessions = b.sids.map(sid => cur.idx.sessions.get(sid)).filter(Boolean);
  const head = ovH("div", { class: "ov-chathead" },
    ovH("div", { class: "row" }, ovChip(b.app),
      ovH("strong", null, `${ovDay(b.start)}, ${ovTime(b.start)} – ${ovTime(b.end)}`), ovH("span", { class: "faint" }, `· ${ovDur(b.end - b.start)}`),
      b.models.length ? ovH("span", { class: "faint" }, `· ${b.models.slice(0, 2).join(", ")}${b.models.length > 2 ? ` +${b.models.length - 2}` : ""}`) : null,
      ovFlags(b)),
    sessions.length ? ovH("div", { class: "ov-sessions" }, `${fmtN(sessions.length)} session${sessions.length === 1 ? "" : "s"}: `,
      sessions.slice(0, 6).map((s, i) => [i ? " · " : "", ovH("a", { href: caseHash(cur.id, "sessions", s.sid), title: "Open the full session in Sessions" }, clip(sessionTitle(s), 50))]),
      sessions.length > 6 ? ` · +${fmtN(sessions.length - 6)} more` : null) : null,
    rel.length ? ovH("div", { class: "ov-apptabs", role: "tablist" }, group.map(g => {
      const conc = g !== anchor && g.start <= anchor.end && anchor.start <= g.end;
      return ovH("button", { class: "ov-apptab", type: "button", role: "tab", style: `--c:${ovColor(g.app)}`, "aria-selected": String(g === active), onclick: () => onPick(anchor, g) },
        ovH("i"), appName(g.app), ovH("span", { class: "faint" }, `${ovTime(g.start)}–${ovTime(g.end)}`),
        g === anchor ? null : ovH("span", { class: "ov-rel" }, conc ? "⇆ same time" : "within 30 min"));
    })) : ovH("div", { class: "faint ov-small" }, `Only ${appName(anchor.app)} was in use around this time (±30 min).`));
  return [head, ovChat(cur, b)];
}

// one burst as a chat: the user on the right, the agent on the left, tool calls folded to their names
function ovChat(cur, b) {
  const idx = cur.idx, chat = ovH("div", { class: "ov-chat" });
  const meta = (who, r, ...extra) => ovH("div", { class: "ov-meta" }, who, ` · ${ovInferred(r) ? "≈ " : ""}${ovTimeS(ovWhen(r))}`,
    ovInferred(r) ? ovH("span", { class: "faint", title: r.extra.inferred_time_basis || "" }, " · time inferred") : null,
    r.provenance === "log_only" ? ovH("span", { class: "faint", title: "Not in the database: rebuilt from the app's log file" }, " · from log") : null,
    ovRecovered(r) ? provBadge(r) : null,
    ovH("button", { class: "linkish ov-inspect", type: "button", title: "Show every field and where this came from", onclick: () => openDrawer(r) }, "inspect"), ...extra);
  const fileOpsOf = r => idx.fileOps.get(r.tool_call_id ? key(r.session_id, r.tool_call_id) : "record:" + r.record_id) || [];
  const resultOf = r => r.tool_call_id ? idx.results.get(key(r.session_id, r.tool_call_id)) : null;
  const shownFiles = new Set();
  for (const e of b.ev) if (e.k === "action") for (const f of fileOpsOf(e.r)) shownFiles.add(f.record_id);
  let last = null, acts = null, run = null, reqs = null;
  for (const e of b.ev) {
    const r = e.r;
    if (e.k !== "request") reqs = null;
    if (e.k === "result" && r.tool_call_id && idx.callByKey.has(key(r.session_id, r.tool_call_id))) continue;   // shown inside its call
    if (e.k === "file" && shownFiles.has(r.record_id)) continue;       // shown inside its call
    if (e.k === "reply" && !r.content && !thinkingOf(r)) continue;     // a turn that only called tools
    if (last != null && e.t - last > OV_SEP) chat.append(ovH("div", { class: "ov-sep" }, `${ovDur(e.t - last)} later`));
    last = e.t;
    if (e.k !== "action" && e.k !== "file" && e.k !== "result") { acts = null; run = null; }
    if (e.k === "prompt") {
      const risk = ovRisk(r), part = ovSplitNote(r.content);
      if (part.note) chat.append(ovH("details", { class: "ov-note" }, ovH("summary", null, `Note ${appName(r.app)} added to the next message · ${ovTime(e.t)}`), ovH("div", null, part.note)));
      if (part.note && !part.text) continue;
      chat.append(ovH("div", { class: "ov-msg user", "data-rid": r.record_id },
        meta(r.artifact_type === "prompt_history" ? "User · typed at the prompt" : "User", r, ovRiskPill(risk)),
        ovH("div", { class: `ov-bubble${ovRecovered(r) ? " rec" : ""}${risk?.flagged ? (risk.high ? " flag-high" : " flag-med") : ""}` }, part.text || "(no text)"),
        risk?.flagged && risk.terms?.length ? ovH("div", { class: "ov-why" }, "Words behind the score: ", risk.terms.map(t => ovH("span", { class: "ov-tchip" }, t))) : null));
    } else if (e.k === "request") {
      // one line per request; the server logs no prompt or reply text, only that a request reached a model endpoint
      if (!reqs) {
        reqs = ovH("div", { class: "ov-acts ov-reqs", style: `border-left-color:${ovColor("ollama")}` },
          ovH("div", { class: "faint ov-small" }, "Ollama server log (no prompt or reply text is logged)"));
        chat.append(reqs);
      }
      const x = r.extra || {};
      reqs.append(ovH("div", { class: "ov-fx", "data-rid": r.record_id }, ovIco("api"),
        ovH("span", { class: "mono" }, `${ovTimeS(e.t)}  ${x.http_method || ""} ${x.endpoint || ""}`),
        x.status_code ? ovH("span", { class: `badge ${x.status_code < 400 ? "ok" : "danger"}` }, String(x.status_code)) : null,
        x.peer ? ovH("span", { class: "faint" }, `from ${x.peer}`) : null,
        x.inferred_prompt_id ? ovH("span", { class: "faint", title: "The parser paired this request with a line of Ollama's CLI history" }, "· the prompt above") : null,
        ovH("button", { class: "linkish ov-inspect", type: "button", title: "Show every field and where this came from", onclick: () => openDrawer(r) }, "inspect")));
    } else if (e.k === "note") {
      chat.append(ovH("details", { class: "ov-note", "data-rid": r.record_id },
        ovH("summary", null, `Added by ${appName(r.app)}, not typed · ${ovTime(e.t)}`), ovH("div", null, r.content || "")));
    } else if (e.k === "reply") {
      const think = thinkingOf(r);
      chat.append(ovH("div", { class: "ov-msg agent", style: `--c:${ovColor(r.app)}`, "data-rid": r.record_id },
        meta(appName(r.app), r),
        think ? ovH("details", { class: "ov-think" }, ovH("summary", null, `Thinking · ${fmtN(think.length)} chars`), ovH("div", null, think)) : null,
        r.content ? ovH("div", { class: `ov-bubble${ovRecovered(r) ? " rec" : ""}` }, markdown(r.content)) : null));
    } else {
      if (!acts) { acts = ovH("div", { class: "ov-acts", style: `border-left-color:${ovColor(r.app)}` }); chat.append(acts); run = null; }
      if (e.k === "result") {   // an output whose call was not found: keep it visible
        acts.append(ovH("details", { class: "ov-tcol", "data-rid": r.record_id },
          ovH("summary", null, ovIco("tool"), ovH("span", { class: "ov-tname" }, `${r.tool_name || "unknown tool"} output`)),
          ovH("div", { class: "ov-runbody" }, ovH("div", { class: "faint" }, "The call that produced this output was not found."),
            ovH("div", { class: "ov-res" }, clip(oneLine(r.tool_result || r.content || ""), 400)),
            ovH("button", { class: "linkish ov-inspect", type: "button", onclick: () => openDrawer(r) }, "inspect"))));
        run = null;
        continue;
      }
      if (e.k === "file") {
        acts.append(ovH("div", { class: "ov-fx", "data-rid": r.record_id }, ovIco("file"), `${r.extra?.operation || "file"}: `, ovH("span", { class: "mono" }, r.extra?.path || r.content || ""), ovVerdict(r), provBadge(r)));
        run = null;
        continue;
      }
      // a tool call: closed it shows only the tool's name (×n for a run of the same tool); open it for every call
      if (run && run.tool === r.tool_name) {
        run.n++;
        run.cnt.textContent = ` ×${fmtN(run.n)}`;
        run.body.append(ovCallRow(r, resultOf(r), fileOpsOf(r)));
        run.flag(fileOpsOf(r));
        continue;
      }
      const cnt = ovH("span", { class: "ov-cnt" }), body = ovH("div", { class: "ov-runbody" });
      const miss = ovH("span", { class: "verdict danger", hidden: true });
      let gone = 0;
      const flag = ops => { gone += ops.filter(ovMissingFile).length; miss.hidden = !gone; miss.textContent = `✗ ${fmtN(gone)} missing`; };
      acts.append(ovH("details", { class: "ov-tcol" }, ovH("summary", null, ovIco("tool"), ovH("span", { class: "ov-tname" }, r.tool_name || "unknown tool", cnt), miss), body));
      body.append(ovCallRow(r, resultOf(r), fileOpsOf(r)));
      flag(fileOpsOf(r));
      run = { tool: r.tool_name, n: 1, cnt, body, flag };
    }
  }
  if (!chat.children.length) chat.append(ovH("div", { class: "faint" }, "Nothing to show for this burst."));
  return chat;
}

function ovCallRow(r, res, ops) {
  const status = res?.tool_status || r.tool_status;
  const err = ["error", "failed"].includes(status);
  const args = actionSummary(r);
  const out = res?.tool_result || "";
  return ovH("div", { class: "ov-call", "data-rid": r.record_id },
    ovH("div", { class: "ov-call-head" }, ovH("span", { class: "mono" }, ovTimeS(tsMs(r.timestamp_utc))),
      err ? ovH("span", { class: "badge danger" }, "failed") : status ? ovH("span", { class: "badge ok" }, status) : null,
      attrBadge(r), extBadge(r), r.provenance === "log_only" ? ovH("span", { class: "faint" }, "from log") : provBadge(r),
      r.extra?.duration_s != null ? ovH("span", { class: "faint" }, fmtDuration(r.extra.duration_s)) : null,
      ovH("button", { class: "linkish ov-inspect", type: "button", onclick: () => openDrawer(r) }, "inspect")),
    ovH("div", { class: "mono ov-args" }, args ? clip(args, 400) : r.provenance === "log_only" ? "(arguments not logged)" : "(no arguments recorded)"),
    out ? ovH("div", { class: `ov-res${err ? " err" : ""}` }, err ? "✕ " : "⮑ ", clip(oneLine(out), 300)) : null,
    ops.map(f => ovH("div", { class: "ov-fx", "data-rid": f.record_id }, ovIco("file"), `${f.extra?.operation || "file"}: `, ovH("span", { class: "mono" }, f.extra?.path || f.content || ""), ovVerdict(f), provBadge(f))));
}
