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
    ["Tool calls", (e.calls || []).length ? h("ul", { class: "files" }, e.calls.map(c => h("li", null, callRefLink(c), " ", ...howBadges(c.detection), h("span", { class: "faint" }, ` ${fmtTs(c.timestamp_utc)}`)))) : "none matched by time"],
    ["Original artifact", e.artifact_path ? h("span", { class: "mono" }, e.artifact_path) : null],
  ])];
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
  const noChat = recs.filter(r => r.extra.no_chat);
  const dls = ex.downloads || [];
  const ranDl = dls.filter(d => d.ran === "yes");
  const tile = (num, label, sub, cls = "") => h("div", { class: `card tile ${cls}` }, h("div", { class: "num" }, typeof num === "number" ? fmtN(num) : num), h("div", { class: "label" }, label), sub ? h("div", { class: "sub" }, sub) : null);
  const pf = ex.sources?.prefetch?.status === "found";
  body.append(h("div", { class: "tiles" },
    tile(pf ? matched.length : "—", "Actions with program runs", pf ? `of ${fmtN(calls.length)} tool calls` : "Prefetch missing", pf ? "" : "warn"),
    tile(pf ? `${fmtN(filled.length)} / ${fmtN(noArgs.length)}` : "—", "Filled-in actions", "logged without arguments, programs found"),
    tile(dls.length, "Programs the agent wrote", pf ? `${fmtN(ranDl.length)} ran` : "runs not checked: Prefetch missing", ranDl.length ? "alert" : ""),
    pf || ex.sources?.srum?.status === "found"
      ? tile(noChat.length, "Activity without chat", "agent program runs and SRUM hours", noChat.length ? "warn" : "")
      : tile("—", "Activity without chat", "not checked: Prefetch and SRUM missing", "warn")));
  body.append(h("div", { class: "section" }, execSourcesCard(ex)));

  // programs the agent wrote to disk
  const ranCell = d => d.ran === "yes" ? h("span", { class: "verdict danger" }, "✓ ran") : d.ran === "no" ? h("span", { class: "verdict ok" }, "no run recorded")
    : h("span", { class: "verdict neutral", title: "Prefetch is not in this collection" }, "? not checked");
  body.append(h("div", { class: "section" }, h("div", { class: "section-title" }, h("h2", null, "Programs the agent wrote to disk"), h("span", { class: "muted" }, "downloads, copies and new files with an executable extension")),
    h("div", { class: "card" }, dls.length ? h("div", { class: "table-wrap" }, h("table", { class: "table" },
      h("thead", null, h("tr", null, ["Program", "Written by", "Ran?", "First run", "SHA-1 (Amcache)", "SRUM hours"].map(t => h("th", null, t)))),
      h("tbody", null, dls.map(d => h("tr", null,
        h("td", { class: "mono" }, d.path), h("td", { class: "nowrap" }, actionLink(d), h("div", { class: "faint" }, fmtTs(d.timestamp_utc))),
        h("td", null, ranCell(d)), h("td", { class: "nowrap" }, d.first_run_utc ? fmtTs(d.first_run_utc) : "—"),
        h("td", { class: "mono" }, d.sha1 || (ex.sources?.amcache?.status === "found" ? "not in Amcache" : "—")),
        h("td", null, ex.sources?.srum?.status === "found" ? fmtN(d.srum_rows) : "—"))))))
      : h("div", { class: "empty" }, "The agent's recorded actions wrote no program files."))));

  // activity of agent programs with no surviving chat
  const byProg = new Map();
  for (const r of noChat) {
    const k = `${r.extra.agent_program}\u0000${r.extra.path_key}`;
    if (!byProg.has(k)) byProg.set(k, []);
    byProg.get(k).push(r);
  }
  body.append(h("div", { class: "section" }, h("div", { class: "section-title" }, h("h2", null, "Agent activity with no surviving chat"),
    h("span", { class: "muted" }, "the agent's own programs ran, but no conversation from that time is left")),
    h("div", { class: "card card-pad" }, byProg.size ? h("div", { class: "dc-rows" }, [...byProg.values()].map(list => {
      const e = list[0].extra;
      list.sort((a, b) => (a.timestamp_utc || "").localeCompare(b.timestamp_utc || ""));
      return h("details", { class: "dc-row" }, h("summary", null, h("span", { class: "badge accent" }, AGENT_LABEL[e.agent_program] || e.agent_program), " ",
        h("span", { class: "dc-path", title: e.path || "" }, shortPath(e.path) || e.executable), h("span", { class: "faint" }, ` ${fmtN(list.length)} time${list.length === 1 ? "" : "s"}, ${fmtTs(list[0].timestamp_utc)} – ${fmtTs(list[list.length - 1].timestamp_utc)}`)),
        h("ul", { class: "files" }, list.map(r => h("li", null, h("span", { class: "badge tiny-badge" }, r.extra.source === "srum" ? "SRUM" : "Prefetch"), " ",
          r.extra.source === "srum" ? `${srumHour(r)}: ${srumText(r)}` : `started ${fmtTs(r.timestamp_utc)}`, " ", recordLink(r.record_id, "details")))));
    })) : h("p", { class: "muted" }, ex.sources?.prefetch?.status !== "found" && ex.sources?.srum?.status !== "found"
      ? "Not checked: neither Prefetch nor SRUM is in this collection." : "Every recorded run of an agent program falls inside a surviving chat."))));

  // program runs matched to tool calls
  const runs = recs.filter(r => r.extra.source === "prefetch" && (r.extra.calls || []).length)
    .sort((a, b) => (a.timestamp_utc || "").localeCompare(b.timestamp_utc || ""));
  body.append(h("div", { class: "section" }, h("div", { class: "section-title" }, h("h2", null, "Programs started during tool calls"), h("span", { class: "muted" }, `Prefetch, times in ${tzLabel()}`)),
    h("div", { class: "card" }, runs.length ? h("div", { class: "table-wrap" }, h("table", { class: "table" },
      h("thead", null, h("tr", null, ["Started", "Program", "Action", "How it was matched", ""].map(t => h("th", null, t)))),
      h("tbody", null, runs.map(r => h("tr", null,
        h("td", { class: "nowrap" }, fmtTs(r.timestamp_utc)),
        h("td", null, h("span", { class: "mono" }, r.extra.executable), r.extra.path ? h("div", { class: "faint mono", title: r.extra.path }, shortPath(r.extra.path)) : null),
        h("td", null, r.extra.calls.map(c => callRefLink(c))),
        h("td", null, ...howBadges([...new Set(r.extra.calls.flatMap(c => c.detection))]), downloadFlag(r.extra)),
        h("td", null, recordLink(r.record_id, "details")))))))
      : h("div", { class: "empty" }, pf ? "No program started while a tool call ran." : "Not checked: no Prefetch in this collection."))));

  // agent programs per hour (SRUM)
  const srum = recs.filter(r => r.extra.source === "srum").sort((a, b) => (a.timestamp_utc || "").localeCompare(b.timestamp_utc || ""));
  if (srum.length) {
    const shown = srum.slice(0, 300);
    body.append(h("div", { class: "section" }, h("div", { class: "section-title" }, h("h2", null, "CPU and network use per hour"), h("span", { class: "muted" }, "SRUM rows of agent programs, programs the agent wrote, and programs its calls ran")),
      h("div", { class: "card" }, h("div", { class: "table-wrap" }, h("table", { class: "table" },
        h("thead", null, h("tr", null, ["Hour", "Program", "Use", "Tool calls in that hour", ""].map(t => h("th", null, t)))),
        h("tbody", null, shown.map(r => h("tr", null,
          h("td", { class: "nowrap" }, srumHour(r)),
          h("td", null, h("span", { class: "mono", title: r.extra.path }, basenameOf(r.extra.path)), " ", noChatFlag(r.extra), downloadFlag(r.extra)),
          h("td", null, srumText(r)),
          h("td", null, (r.extra.calls || []).length ? r.extra.calls.map(c => callRefLink(c)) : h("span", { class: "faint" }, "–")),
          h("td", null, recordLink(r.record_id, "details"))))))),
        srum.length > shown.length ? h("p", { class: "help card-pad" }, `${fmtN(srum.length - shown.length)} more rows in records.jsonl and records.csv (artifact type "execution").`) : null)));
  }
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
