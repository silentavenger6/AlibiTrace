"use strict";
/* AlibiTrace UI / Record drawer (raw record inspection). Loaded as a classic script; shares globals with the other files (see index.html for order). */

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
    const ops = idx.fileOps.get(r.tool_call_id ? key(r.session_id, r.tool_call_id) : "record:" + r.record_id);
    if (ops?.length) parts.push(sec("Files", diskChecks(ops, recordLink)));
    const xc = execChecks(r);
    if (xc) parts.push(sec(execIsLinux() ? "Programs run (system logs)" : "Programs run (Prefetch, Amcache, SRUM)", xc));
  } else if (r.artifact_type === "file_operation") {
    const e = r.extra || {};
    const call = r.tool_call_id ? idx.callByKey.get(key(r.session_id, r.tool_call_id))
      : r.extra?.call_record_id ? idx.byId.get(r.extra.call_record_id) : null;
    if (call) parts.push(sec("Tool call", recordLink(call.record_id)));
    const ft = e.file_times || {};
    const v = diskVerdict(r);
    parts.push(sec("Disk check", DISK_PANEL.has(v) ? diskPanel(r, true) : diskRow(r, true), kv([
      ["Path", h("span", { class: "mono" }, e.resolved_path || r.content)],
      ["As written by the agent", e.resolved_path ? h("span", { class: "mono" }, e.path || r.content) : null],
      ["Resolved", e.path_resolution || null],
      ["How it was found", (e.detection || []).map(d => ({ tool_arguments: "the tool's own arguments", command: "parsed from the command or code", time_window: "changed on disk while the call ran" })[d] || d).join("; ")],
      ["Why not checked", e.on_disk_reason || null],
      ["Size on disk", e.file_size != null ? bytes(e.file_size) : null],
      ["Size the agent wrote", e.expected_size != null ? bytes(e.expected_size) : null],
      ["Created", ft.crtime ? fmtTs(ft.crtime) : null],
      ["Modified", ft.mtime ? fmtTs(ft.mtime) : null],
      ["Changed (metadata)", ft.ctime ? fmtTs(ft.ctime) : null],
      ["Accessed", ft.atime ? fmtTs(ft.atime) : null],
      ["Call ran", e.call_window_utc ? `${fmtTs(e.call_window_utc[0])} \u2013 ${fmtTs(e.call_window_utc[1], false)}` : null],
      ["Change journal ($J)", e.journal ? (e.journal.starts_utc
        ? `${e.journal.covered ? "covers this action" : "does not reach back to this action"} (${fmtTs(e.journal.starts_utc)} \u2013 ${fmtTs(e.journal.ends_utc)})`
        : "no $J for this volume; $MFT times only") : null],
      ["$J during the call", e.journal?.during?.length ? h("ul", { class: "files" }, e.journal.during.map(d =>
        h("li", null, `${fmtTs(d.time_utc, false)} ${d.kind} (${(d.reasons || []).join(", ")})`))) : null],
      ["Created ($FILE_NAME)", e.file_times_exact?.fn_crtime ? fmtTs(e.file_times_exact.fn_crtime) : null],
      ["Timestamp warnings", (e.timestamp_flags || []).length ? e.timestamp_flags.map(x => ({ si_before_fn: "$STANDARD_INFORMATION created before $FILE_NAME created (possible timestomping)", usec_zeros: "zero sub-second timestamps" })[x] || x).join("; ") : null],
      ["Deleted $MFT entry", e.mft_deleted_entry ? `created ${fmtTs(e.mft_deleted_entry.crtime)}, last modified ${fmtTs(e.mft_deleted_entry.mtime)}` : null],
      ["Files in this group", e.group_count ? h("ul", { class: "files" }, (e.group_sample || []).map(p => h("li", null, p)),
        e.group_count > (e.group_sample || []).length ? h("li", { class: "faint" }, `\u2026 and ${fmtN(e.group_count - e.group_sample.length)} more`) : null) : null],
      ["Note", r.notes || null],
    ])));
  } else if ((r.artifact_type === "execution" || r.artifact_type === "deletion_indicator") && (r.app === "windows" || r.app === "linux") && r.extra?.source) {
    parts.push(sec("Execution evidence", ...execDetail(r)));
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
