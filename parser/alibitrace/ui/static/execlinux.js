"use strict";
/* AlibiTrace UI / Execution evidence (Linux): system logs set against the agent's tool calls.
   Loaded as a classic script after execcheck.js and shares its globals; execcheck.js calls into this file when
   the case has summary.linux_logs instead of summary.execution. The matching is done by the parser
   (linuxlogs/linexec.py): execution records (app "linux") carry extra.calls, tool calls carry extra.execution. */

const LX_STATUS = {
  found: ["✓", "Found", "ok"], empty: ["!", "Empty", "warn"], not_collected: ["✗", "Not collected", "danger"],
  not_enabled: ["–", "Not enabled", "neutral"], rotated_out: ["↻", "Rotated out", "warn"],
  unreadable: ["✗", "Unreadable", "danger"], unknown: ["?", "Unknown", "neutral"],
};
const LX_CALL = {
  matched: ["✓", "Ran", "ok"], none: ["–", "Nothing recorded", "neutral"], not_checked: ["?", "Not checked", "neutral"],
};
const LX_STRENGTH = { strong: "ok", moderate: "warn", weak: "neutral" };
const LX_BASIS = {
  pid: ["agent's child process", "The process descends from the agent's own process (same boot), by parent PID"],
  same_session: ["same login session", "Same audit/login session as the agent. A desktop session is shared by everything the user runs, so this alone is weak"],
  command: ["command matches", "The recorded command line contains the call's command"],
  program: ["program name only", "Only the executable's name matches: weak, another run of the same program would match too"],
  time_window: ["in the time window", "Recorded while the call ran. Anything else running then matches too"],
};
const LX_CLAIM = {
  presence: "program present", possible_access: "possible access", recorded_command: "command recorded",
  privileged_invocation: "sudo invocation", exec_attempt: "exec attempted", exec_success: "ran", completion: "ran to completion",
};
const LX_SOURCE_LABEL = {
  auth: "auth.log", syslog: "syslog", kern: "kern.log", journal: "journal", audit: "auditd", pacct: "pacct", wtmp: "wtmp",
  btmp: "btmp", lastlog: "lastlog", shell_history: "shell history", user_histories: "histories", sysstat: "sysstat",
  live: "live response", carved: "carved", journal_audit: "journal (audit)", trash: "trash", integrity: "integrity",
};

const lxPill = (map, key, title) => {
  const [icon, label, tone] = map[key] || ["?", key, "neutral"];
  return h("span", { class: `verdict ${tone}`, title: title || null }, h("span", { "aria-hidden": "true" }, icon), label);
};
const lxBasis = b => (b || []).filter(x => LX_BASIS[x]).map(x => h("span", { class: "badge tiny-badge", title: LX_BASIS[x][1] }, LX_BASIS[x][0]));
const lxStrength = s => s ? h("span", {
  class: `badge ${LX_STRENGTH[s] || ""}`,
  title: { strong: "lineage to the agent plus the command or program", moderate: "the command line, or lineage to the agent", weak: "program name or time only: not confirmation" }[s],
}, s) : null;
const lxClaim = (c, means) => c ? h("span", { class: "badge outline", title: means || null }, LX_CLAIM[c] || c) : null;
const lxSrc = s => h("span", { class: "badge tiny-badge" }, LX_SOURCE_LABEL[s] || s);
const lxNull = v => v == null ? h("span", { class: "faint", title: "not reported (unknown, not zero)" }, "—") : v;
const lxBytes = v => v == null ? lxNull(v) : fmtBytes(v);
const lxEpoch = v => v ? fmtTs(new Date(v * 1000).toISOString()) : "unknown";
const plural = (n, word, many) => `${fmtN(n)} ${n === 1 ? word : (many || word + "s")}`;

/* Under a tool call (sessions, actions, drawer). */
function linuxExecChecks(call, info) {
  const recs = (execIndex().get(call.record_id) || []).slice().sort((a, b) => (a.timestamp_utc || "").localeCompare(b.timestamp_utc || ""));
  const rows = [h("div", { class: "dc-row" }, lxPill(LX_CALL, info.status), lxStrength(info.strength), lxClaim(info.claim, info.claim_means),
    info.status === "matched"
      ? h("span", { class: "faint", title: info.observed_meaning || "" }, `${plural(info.observed_executions, "distinct execution")} observed${info.programs?.length ? ": " + info.programs.join(", ") : ""}`)
      : h("span", { class: "faint" }, info.reason || ""))];
  for (const r of recs) {
    const e = r.extra, ref = (e.calls || []).find(c => c.record_id === call.record_id) || {};
    rows.push(h("div", { class: "dc-row" }, lxSrc(e.source),
      h("span", { class: "dc-path mono", title: e.cmdline || r.content || "" }, (e.cmdline || r.content || "").slice(0, 160)),
      h("span", { class: "faint" }, fmtTs(r.timestamp_utc, false)), ...lxBasis(ref.detection), lxStrength(ref.strength), lxClaim(e.claim, e.claim_means),
      e.copies?.length ? h("span", { class: "badge tiny-badge", title: e.copies.map(c => c.source).join(", ") }, `+${plural(e.copies.length, "copy", "copies")}`) : null,
      downloadFlag(e), recordLink(r.record_id, "details")));
  }
  if (info.arguments_logged === false) {
    rows.push(h("div", { class: `dc-row${info.inferred ? "" : " faint"}` },
      h("span", { class: `verdict ${info.inferred ? "warn" : "neutral"}` }, "Arguments not logged"),
      info.inferred
        ? h("span", null, `Inferred from system logs (not the original arguments): ${info.inferred.slice(0, 5).map(i => `${i.command} [${i.strength}]`).join(" · ")}`)
        : h("span", null, "no command could be inferred")));
  }
  if (info.weak_candidates?.length) {
    rows.push(h("details", { class: "dc-row faint" },
      h("summary", null, `${plural(info.weak_candidates.length, "weak candidate")} (time or program name only, not confirmation)`),
      h("ul", { class: "files" }, info.weak_candidates.map(w => h("li", null, lxSrc(w.source), " ", w.program, " ",
        w.time_utc ? fmtTs(w.time_utc, false) : h("em", null, "no time"), " ", ...lxBasis(w.basis), w.note ? h("span", { class: "faint" }, ` ${w.note}`) : null)))));
  }
  for (const f of info.fallback || [])
    rows.push(h("div", { class: "dc-row faint" }, h("span", { class: "badge tiny-badge" }, "bodyfile atime"), h("span", { class: "mono" }, f.path),
      `accessed ${fmtTs(f.atime_utc, false)} (${f.atime_policy}): possible access, not execution`));
  if (info.status === "not_checked" && info.missing_sources?.length)
    rows.push(h("div", { class: "dc-row faint" }, `Not available: ${info.missing_sources.join(", ")}`));
  if (info.window_capped) rows.push(h("div", { class: "dc-row faint" }, info.window_capped));
  if (info.result_missing) rows.push(h("div", { class: "dc-row faint" }, info.result_missing));
  return h("div", { class: "dc-wrap" }, h("div", { class: "dc-rows", "aria-label": "Programs run (system logs)" }, ...rows));
}

/* The drawer section for one Linux execution or integrity record. */
function linuxExecDetail(r) {
  const e = r.extra || {};
  const kv = pairs => h("dl", { class: "kv" }, pairs.filter(([, v]) => v != null && v !== "" && v !== false).flatMap(([k, v]) => [h("dt", null, k), h("dd", null, v)]));
  const m = e.measurement;
  const dl = e.agent_download;
  const mono = v => v != null ? h("span", { class: "mono" }, String(v)) : null;
  return [kv([
    ["Source", LX_SOURCE_LABEL[e.source] || e.source],
    ["Record kind", e.kind],
    ["What it can say", e.claim ? `${LX_CLAIM[e.claim] || e.claim}: ${e.claim_means || ""}` : null],
    ["Tie to the call", e.strength ? h("span", null, lxStrength(e.strength)) : null],
    ["Command", mono(e.cmdline)],
    ["Process command line", e.process_cmdline && e.process_cmdline !== e.cmdline ? mono(e.process_cmdline) : null],
    ["Program", mono(e.exe || e.comm)],
    ["PID / parent", e.pid != null ? `${e.pid}${e.ppid != null ? ` / ${e.ppid}` : ""}` : null],
    ["User", e.user || e.uid != null ? `${e.user || ""}${e.uid != null ? ` (uid ${e.uid})` : ""}${e.run_as ? ` as ${e.run_as}` : ""}` : null],
    ["Working directory", mono(e.cwd)],
    ["Unit", e.unit || e.subject_unit || null],
    ["Started", e.start_time_utc ? fmtTs(e.start_time_utc) : null],
    ["Outcome", e.success === false ? `failed (exit ${e.exit})` : e.exit_status != null ? `exit status ${e.exit_status}${e.signal ? `, signal ${e.signal}` : ""}` : e.success ? "succeeded" : null],
    ["Time basis", e.time_basis ? `${e.time_basis}${e.time_note ? ` · ${e.time_note}` : ""}` : null],
    ["Boot", mono(e.boot_id)],
    ["Same event also in", e.copies?.length ? e.copies.map(c => `${c.source} (${c.file}${c.line_no ? `:${c.line_no}` : ""})`).join("; ") : null],
    ["Measurement", m ? h("ul", { class: "files" }, Object.entries(m).filter(([, v]) => typeof v !== "object").map(([k, v]) => h("li", null, `${k}: ${v == null ? "not reported" : v}`))) : null],
    ["Agent program", e.agent_program ? AGENT_LABEL[e.agent_program] || e.agent_program : null],
    ["No surviving chat", e.no_chat ? `${plural(e.events, "record")}, ${fmtTs(e.first_utc)} – ${fmtTs(e.last_utc, false)}` : null],
    ["Conversation", e.no_chat ? chatContext(tsMs(e.first_utc), tsMs(e.last_utc), e.agent_program || r.extra?.agent) : null],
    ["Sample", e.sample?.length ? h("ul", { class: "files" }, e.sample.map(s => h("li", null, `${fmtTs(s.time_utc, false)} ${s.text}`))) : null],
    ["Indicator", e.indicator ? `${e.indicator.replace(/_/g, " ")} (confidence ${e.confidence}; not confirmed tampering)` : null],
    ["Could also be", e.legitimate_explanations || null],
    ["Independent evidence", e.indicator ? (e.independent_evidence || "none") : null],
    ["Written by the agent", dl ? h("span", null, actionLink(dl), h("span", { class: "faint" }, ` ${dl.operation || "wrote"} ${fmtTs(dl.timestamp_utc)}`)) : null],
    ["Tool calls", (e.calls || []).length ? h("ul", { class: "files" }, e.calls.map(c => h("li", null, callRefLink(c), " ", ...lxBasis(c.detection), lxStrength(c.strength), h("span", { class: "faint" }, ` ${fmtTs(c.timestamp_utc)}`)))) : null],
    ["Message", e.message ? h("span", { class: "mono" }, e.message) : null],
  ])];
}

// ---------------------------------------------------------------- the Execution (Linux logs) tab
function lxCoverageBars(ex) {
  const sess = ex.coverage?.activity_sessions || [];
  const srcs = Object.entries(ex.sources || {}).filter(([, s]) => s.first_utc && s.last_utc);
  if (!sess.length || !srcs.length) return null;
  const t = v => Date.parse(v);
  const lo = Math.min(...sess.map(s => t(s.start_utc)), ...srcs.map(([, s]) => t(s.first_utc)));
  const hi = Math.max(...sess.map(s => t(s.end_utc)), ...srcs.map(([, s]) => t(s.last_utc)));
  const span = Math.max(hi - lo, 1);
  const pct = v => `${((t(v) - lo) / span * 100).toFixed(2)}%`;
  const width = (a, b) => `${Math.max((t(b) - t(a)) / span * 100, 0.4).toFixed(2)}%`;
  /* The page's CSP forbids style attributes; CSSOM properties are allowed. */
  const place = (el, a, b) => { el.style.left = pct(a); el.style.width = width(a, b); return el; };
  const bands = () => sess.map(s => place(h("span", { class: "cov-session", title: `${s.app} ${s.session_id}: ${fmtTs(s.start_utc)} – ${fmtTs(s.end_utc)}` }), s.start_utc, s.end_utc));
  const tone = c => c === "yes" ? "ok" : c === "no" ? "no" : "part";
  return h("div", { class: "cov-bars", "aria-label": "Source coverage over the agent sessions" },
    h("div", { class: "cov-row" }, h("span", { class: "cov-label" }, "agent sessions"), h("div", { class: "cov-bar" }, ...bands())),
    ...srcs.map(([k, s]) => h("div", { class: "cov-row" }, h("span", { class: "cov-label" }, s.label || k),
      h("div", { class: "cov-bar" }, ...bands(),
        place(h("span", { class: `cov-span ${tone(s.covers_activity)}`, title: `${s.label}: ${fmtTs(s.first_utc)} – ${fmtTs(s.last_utc)} (covers the sessions: ${s.covers_activity || "?"})` }), s.first_utc, s.last_utc)))),
    h("p", { class: "help" }, `${fmtTs(new Date(lo).toISOString())} – ${fmtTs(new Date(hi).toISOString())}. Temporal coverage only: a source spanning a session does not mean it recorded every process.`));
}

function lxCoverageCard(ex) {
  const order = ["audit", "pacct", "journal", "auth", "syslog", "kern", "shell_history", "user_histories", "wtmp", "btmp", "lastlog", "sysstat", "live"];
  return h("div", { class: "card card-pad" },
    h("div", { class: "section-title" }, h("h2", null, "Logging coverage"), h("span", { class: "muted" }, "what each source holds, and whether it could record the activity")),
    h("div", { class: "dc-rows" }, order.filter(k => ex.sources?.[k]).map(k => {
      const s = ex.sources[k];
      const cov = s.covers_activity && !["no_activity", "snapshot"].includes(s.covers_activity);
      return h("div", { class: "dc-row" }, lxPill(LX_STATUS, s.status), h("strong", null, s.label || k),
        s.status === "found" && s.first_utc ? h("span", { class: "faint" }, `${fmtN(s.events)} records · ${fmtTs(s.first_utc)} – ${fmtTs(s.last_utc)}`)
          : s.status === "found" ? h("span", { class: "faint" }, `${fmtN(s.events)} records, no times`) : null,
        s.parsing && s.parsing !== "complete" ? h("span", { class: "badge warn", title: (s.parsing_notes || []).join("; ") }, s.parsing === "partial" ? "partly read" : "some fields unreadable") : null,
        cov ? h("span", { class: `badge ${s.covers_activity === "yes" ? "ok" : s.covers_activity === "no" ? "danger" : "warn"}` }, `covers the sessions: ${s.covers_activity}`) : null,
        h("div", { class: "dc-later" }, h("span", { class: "faint" }, "Records executions: "), s.records_execution || "?"),
        s.status !== "found" ? h("div", { class: "dc-later" }, h("span", { class: ["not_collected", "unreadable"].includes(s.status) ? "dc-warn" : null }, `${s.note || s.reason || ""}. `), s.means || "") : null,
        s.basis ? h("div", { class: "dc-later faint" }, `Basis: ${s.basis}`) : null,
        s.rotation_evidence ? h("div", { class: "dc-later faint" }, s.rotation_evidence) : null,
        s.coverage_note ? h("div", { class: "dc-later faint" }, s.coverage_note) : null);
    })),
    lxCoverageBars(ex));
}

function lxTamperCard(ex) {
  const list = ex.tampering || [];
  return h("div", { class: "card card-pad" },
    h("div", { class: "section-title" }, h("h2", null, "Retention and integrity indicators"), h("span", { class: "muted" }, "observations, not confirmed tampering")),
    list.length ? h("div", { class: "dc-rows" }, list.slice(0, 200).map(i => h("div", { class: "dc-row" },
      h("span", { class: `verdict ${i.confidence === "medium" ? "danger" : "warn"}` }, `${i.confidence === "medium" ? "!" : "?"} ${i.kind.replace(/_/g, " ")}`),
      h("span", null, i.observation), i.time ? h("span", { class: "faint" }, lxEpoch(i.time)) : null,
      h("div", { class: "dc-later faint" }, `Could also be: ${i.legitimate_explanations || "unknown"}. Independent evidence: ${i.independent_evidence || "none"}.`))))
      : h("p", { class: "muted" }, "No retention or integrity indicator was observed in the collected logs."));
}

function lxTable(title, sub, cols, rows, empty) {
  return h("div", { class: "section" }, h("div", { class: "section-title" }, h("h2", null, title), sub ? h("span", { class: "muted" }, sub) : null),
    h("div", { class: "card" }, rows.length ? h("div", { class: "table-wrap" }, h("table", { class: "table" },
      h("thead", null, h("tr", null, cols.map(c => h("th", null, c)))), h("tbody", null, rows))) : h("div", { class: "empty" }, empty)));
}

function renderLinuxExecution(body, ex) {
  if (ex.error) { body.append(h("div", { class: "card empty" }, `The Linux system-log check failed: ${ex.error}`)); return; }
  execIndex();
  const calls = state.cur.idx.actions.filter(c => c.extra?.execution);
  const by = s => calls.filter(c => c.extra.execution.status === s);
  const noArgs = calls.filter(c => c.extra.execution.arguments_logged === false);
  const filled = noArgs.filter(c => c.extra.execution.inferred);
  const dls = ex.downloads || [];
  const noChat = ex.agent_activity_no_chat || [];
  const tile = (num, label, sub, cls = "") => h("div", { class: `card tile ${cls}` }, h("div", { class: "num" }, typeof num === "number" ? fmtN(num) : num), h("div", { class: "label" }, label), sub ? h("div", { class: "sub" }, sub) : null);
  body.append(h("div", { class: "tiles" },
    tile(by("matched").length, "Shell/code calls that ran", `of ${fmtN(calls.length)}; ${fmtN(by("none").length)} with nothing recorded where it would be`),
    tile(by("not_checked").length, "Not checked", "no source records every execution for them", by("not_checked").length ? "warn" : ""),
    tile(`${fmtN(filled.length)} / ${fmtN(noArgs.length)}`, "Filled-in actions", "logged without arguments, commands inferred"),
    tile(dls.length, "Programs the agent wrote", `${fmtN(dls.filter(d => d.ran === "yes").length)} ran, ${fmtN(dls.filter(d => d.ran === "unknown").length)} unknown`, dls.some(d => d.ran === "yes") ? "alert" : ""),
    tile(noChat.length, "Agent activity without chat", "bursts of agent log records", noChat.length ? "warn" : ""),
    tile((ex.tampering || []).length, "Integrity indicators", "possible, not confirmed", (ex.tampering || []).length ? "warn" : "")));
  body.append(h("div", { class: "section" }, lxCoverageCard(ex)));
  body.append(h("div", { class: "section" }, lxTamperCard(ex)));

  const matched = state.cur.idx.execRecords.filter(r => r.app === "linux" && (r.extra.calls || []).length)
    .sort((a, b) => (a.timestamp_utc || "").localeCompare(b.timestamp_utc || ""));
  body.append(lxTable("Executions tied to tool calls", `system logs, times in ${tzLabel()}`, ["Time", "Source", "What ran", "Action", "Tie", "Claim", ""],
    matched.map(r => h("tr", null, h("td", { class: "nowrap" }, fmtTs(r.timestamp_utc)), h("td", null, lxSrc(r.extra.source)),
      h("td", { class: "mono" }, (r.extra.cmdline || r.content || "").slice(0, 200)), h("td", null, r.extra.calls.slice(0, 3).map(c => callContext(c))),
      h("td", null, ...lxBasis([...new Set(r.extra.calls.flatMap(c => c.detection))]), lxStrength(r.extra.strength)),
      h("td", null, lxClaim(r.extra.claim, r.extra.claim_means)), h("td", null, recordLink(r.record_id, "details")))),
    "No execution in the surviving system logs could be tied to a tool call by process lineage or command."));

  const ranCell = d => d.ran === "yes" ? h("span", { class: "verdict danger" }, `✓ ran (${(d.run_sources || []).join(", ")})`)
    : d.ran === "possible_access" ? h("span", { class: "verdict warn", title: d.possible_access?.means || "" }, "possible access only")
      : d.ran === "no" ? h("span", { class: "verdict ok", title: d.reason || "" }, "no run recorded")
        : h("span", { class: "verdict neutral", title: d.reason || "" }, "? unknown");
  body.append(lxTable("Programs the agent wrote to disk", "executable files the agent's calls wrote or made executable", ["Program", "Written by", "Ran?", "Identity", "SHA-256 (collected copy)"],
    dls.map(d => h("tr", null, h("td", { class: "mono" }, d.path), h("td", { class: "nowrap" }, actionLink(d), h("div", { class: "faint" }, fmtTs(d.timestamp_utc))),
      h("td", null, ranCell(d)),
      h("td", null, d.executable?.file_type || "",
        d.executable?.elf ? h("div", { class: "faint" }, [d.executable.elf.class, d.executable.elf.machine, d.executable.elf.build_id ? `build-id ${d.executable.elf.build_id.slice(0, 12)}…` : null].filter(Boolean).join(" · ")) : null,
        d.executable?.interpreter ? h("div", { class: "faint" }, `interpreter ${d.executable.interpreter}`) : null,
        h("div", { class: "faint" }, `ownership: ${d.executable?.ownership || "?"}`)),
      h("td", { class: "mono" }, d.sha256 || h("span", { class: "faint" }, d.present_at_collection === false ? "file gone" : "content not collected")))),
    "The agent's recorded actions wrote no executable files."));

  const exes = ex.executables || [];
  body.append(lxTable("Executable identity", "programs tied to agent activity (the Linux counterpart of Amcache)", ["Path", "Type", "Package", "Hashes", "Claims", "Times (bodyfile)"],
    exes.map(x => h("tr", null,
      h("td", { class: "mono" }, x.path, x.historical_only ? h("div", { class: "faint" }, x.historical_note) : null, h("div", { class: "faint" }, (x.why_listed || []).join(", "))),
      h("td", null, x.file_type, x.elf ? h("div", { class: "faint" }, [x.elf.class, x.elf.machine, x.elf.type].filter(Boolean).join(" · ")) : null,
        x.script ? h("div", { class: "faint mono" }, x.script.shebang) : null, x.metadata?.setuid ? h("span", { class: "badge warn" }, "setuid") : null,
        x.capabilities ? h("span", { class: "badge warn", title: x.capabilities }, "capabilities") : null),
      h("td", null, x.package?.ownership === "package" ? `${x.package.package} ${x.package.version || ""}` : x.package?.ownership,
        x.hashes?.matches_package === false ? h("div", { class: "verdict warn" }, "differs from the package's shipped MD5") : null),
      h("td", { class: "mono" }, x.hashes?.current_sha256 ? `sha256 ${x.hashes.current_sha256.slice(0, 16)}… (copy)` : "",
        x.hashes?.recorded_at_collection ? h("div", null, Object.entries(x.hashes.recorded_at_collection).map(([a, v]) => `${a} ${v.slice(0, 12)}… (UAC)`).join(" ")) : null),
      h("td", null, x.claims?.executed ? h("span", { class: "badge danger" }, "executed") : null, x.claims?.privileged_invocation ? h("span", { class: "badge warn" }, "sudo") : null,
        h("span", { class: "badge outline", title: x.claims?.presence ? "in the bodyfile or the collection" : "neither in the bodyfile nor in the collection" }, x.claims?.presence ? "present" : "not seen at collection")),
      h("td", { class: "nowrap faint" }, x.macb ? `M ${lxEpoch(x.macb.modified)} · A ${lxEpoch(x.macb.accessed)} · C ${lxEpoch(x.macb.changed)} · B ${lxEpoch(x.macb.born)}` : "not in bodyfile"))),
    "No executable could be tied to agent activity."));

  const res = ex.resources || {};
  body.append(lxTable("Resource use of agent services", "systemd accounting per run; — means not reported, never zero", ["Stopped", "Unit", "CPU", "Memory peak", "Disk read / written", "IP in / out"],
    (res.services || []).filter(s => s.attribution).map(s => h("tr", null, h("td", { class: "nowrap" }, fmtTs(s.time_utc)), h("td", { class: "mono" }, s.subject),
      h("td", null, s.cpu_seconds == null ? lxNull(null) : `${s.cpu_seconds} s`), h("td", null, lxBytes(s.memory_peak_bytes)),
      h("td", null, lxBytes(s.io_read_bytes), " / ", lxBytes(s.io_write_bytes)), h("td", null, lxBytes(s.ip_ingress_bytes), " / ", lxBytes(s.ip_egress_bytes)))),
    "No resource accounting was recorded for agent services."));
  if ((res.agent_service_runtimes || []).length)
    body.append(lxTable("Agent service runs", "start and stop of agent units", ["Unit", "Started", "Stopped", "Runtime", "Result"],
      res.agent_service_runtimes.map(r => h("tr", null, h("td", { class: "mono" }, r.unit), h("td", null, r.start_utc ? fmtTs(r.start_utc) : "—"),
        h("td", null, r.stop_utc ? fmtTs(r.stop_utc) : h("span", { class: "faint", title: r.note || "" }, "—")),
        h("td", null, r.runtime_s != null ? `${fmtN(r.runtime_s)} s` : "—"), h("td", null, r.result || ""))), ""));
  const ctx = res.system_and_interface || [];
  if (ctx.length)
    body.append(h("details", { class: "section card card-pad" }, h("summary", null, h("strong", null, "System and interface measurements around the activity"), " ", h("span", { class: "faint" }, `${fmtN(ctx.length)} rows, never attributed to one application`)),
      h("div", { class: "table-wrap" }, h("table", { class: "table" }, h("thead", null, h("tr", null, ["End", "Source", "Scope", "Subject", "Value", "Interval"].map(c => h("th", null, c)))),
        h("tbody", null, ctx.slice(0, 300).map(c => h("tr", null, h("td", null, fmtTs(c.time_utc || c.interval_end)), h("td", null, lxSrc(c.source)), h("td", null, c.scope), h("td", { class: "mono" }, c.subject),
          h("td", null, c.metric === "network_bytes" ? h("span", null, "rx ", lxBytes(c.rx_bytes), " · tx ", lxBytes(c.tx_bytes),
            c.cumulative ? h("span", { class: "badge tiny-badge" }, "cumulative") : null, c.derived ? h("span", { class: "badge tiny-badge" }, "derived") : null) : `${c.value} ${c.unit || ""}`),
          h("td", { class: "faint" }, c.interval_start ? `${fmtTs(c.interval_start)} – ${fmtTs(c.interval_end, false)}` : c.observation))))))));

  const net = ex.network || {};
  body.append(h("div", { class: "section card card-pad" }, h("div", { class: "section-title" }, h("h2", null, "Network"), h("span", { class: "muted" }, net.note || "")),
    h("div", { class: "dc-rows" },
      h("div", { class: "dc-row" }, h("strong", null, "Remote logins"), `${fmtN((net.remote_logins || []).length)} accepted, ${fmtN(net.failed_logins || 0)} failed`),
      h("div", { class: "dc-row" }, h("strong", null, "Agent API requests"), `${fmtN(net.agent_requests || 0)} request log lines (e.g. Ollama GIN)`),
      h("div", { class: "dc-row" }, h("strong", null, "Agent sockets at collection"), (net.agent_sockets_live || []).length
        ? (net.agent_sockets_live || []).slice(0, 10).map(s => h("span", { class: "badge tiny-badge mono" }, `${s.comm || "?"} ${s.local} → ${s.remote} ${s.state}`)) : h("span", { class: "faint" }, "none")),
      h("div", { class: "dc-row" }, h("strong", null, "Firewall records"), fmtN((net.firewall || []).length)))));

  const fs = ex.filesystem || {};
  body.append(h("details", { class: "section card card-pad" },
    h("summary", null, h("strong", null, "File system metadata"), " ", h("span", { class: "faint" }, `${fmtN((fs.timeline || []).length)} MACB events for ${fmtN(fs.timeline_paths || 0)} agent-related paths · ${fs.birth_time_available || ""}`)),
    h("ul", { class: "files" }, (fs.limitations || []).map(l => h("li", null, l))),
    (fs.mounts || []).length ? h("p", { class: "help" }, "Access-time policy: ", fs.mounts.map(m => `${m.mount_point} ${m.atime_policy}`).join(" · ")) : null,
    (fs.hard_link_candidates || []).length ? h("p", null, "Candidate hard links: ", fs.hard_link_candidates.map(x => `${x.path} = ${x.same_inode_same_mount.join(", ")}`).join("; ")) : null,
    (fs.setuid_in_writable_dirs || []).length ? h("p", null, h("span", { class: "badge warn" }, "setuid/setgid in writable directories"), " ", fs.setuid_in_writable_dirs.map(x => x.path).join(", ")) : null,
    (fs.deleted_or_missing || []).length ? h("p", null, h("strong", null, "Deleted or missing: "), fs.deleted_or_missing.slice(0, 30).map(d => `${d.path} (${d.verdict})`).join("; ")) : null,
    h("div", { class: "table-wrap" }, h("table", { class: "table" }, h("thead", null, h("tr", null, ["Time", "Path", "", "Meaning"].map(c => h("th", null, c)))),
      h("tbody", null, (fs.timeline || []).slice(0, 400).map(t => h("tr", null, h("td", { class: "nowrap" }, fmtTs(t.time_utc)), h("td", { class: "mono" }, t.path),
        h("td", null, h("span", { class: "badge tiny-badge" }, t.macb)), h("td", { class: "faint" }, t.meaning))))))));

  body.append(h("details", { class: "section card card-pad" }, h("summary", null, h("strong", null, "Limitations of this check")),
    h("ul", { class: "files" }, (ex.limitations || []).map(l => h("li", null, l)))));
}

/* One card on the Overview. */
function linuxOverviewNote(ex) {
  const title = h("div", { class: "section-title" }, h("h2", null, "Programs run on the host (Linux logs)"), h("a", { href: caseHash(state.cur.id, "execution") }, "Open Execution"));
  if (ex.error) return h("div", { class: "card card-pad section" }, title, h("p", { class: "dc-warn" }, `The system-log check failed: ${ex.error}`));
  const missing = ["audit", "pacct", "journal", "auth"].filter(k => ex.sources?.[k] && ex.sources[k].status !== "found")
    .map(k => `${ex.sources[k].label} (${ex.sources[k].status.replace(/_/g, " ")})`);
  const ran = (ex.downloads || []).filter(d => d.ran === "yes").length;
  const nc = (ex.agent_activity_no_chat || []).length;
  const notChecked = ex.calls_not_checked || 0;
  const ind = (ex.tampering || []).length;
  return h("div", { class: "card card-pad section" }, title,
    h("div", { class: "dc-rows" },
      missing.length ? h("div", { class: "dc-row" }, lxPill(LX_STATUS, "unknown"), `Missing or limited: ${missing.join(", ")}.`) : null,
      notChecked ? h("div", { class: "dc-row" }, h("span", { class: "verdict neutral" }, "?"), `${plural(notChecked, "shell/code call")} could not be checked: no source that records every execution covers ${notChecked === 1 ? "it" : "them"}.`) : null,
      ex.calls_matched ? h("div", { class: "dc-row" }, lxPill(LX_CALL, "matched"), `${plural(ex.calls_matched, "call")} tied to recorded executions.`) : null,
      ran ? h("div", { class: "dc-row" }, h("span", { class: "verdict danger" }, "!"), `${plural(ran, "program")} the agent wrote to disk ran.`) : null,
      nc ? h("div", { class: "dc-row" }, h("span", { class: "verdict warn" }, "!"), `${plural(nc, "burst")} of agent activity with no surviving chat.`) : null,
      ind ? h("div", { class: "dc-row" }, h("span", { class: "verdict warn" }, "?"), `${plural(ind, "retention/integrity indicator")} (not confirmed tampering).`) : null));
}
