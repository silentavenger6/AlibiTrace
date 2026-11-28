"use strict";
/* AlibiTrace UI / Disk check: tool-call file claims set against the bodyfile. Loaded as a classic script after core.js; shares its globals. */

// ---------------------------------------------------------------- files on disk
/* Disk check: what the agent's tool call claims about a file, set against the bodyfile (what was on
   disk at collection). Verdicts come from the parser (extra.disk_verdict, see filecheck.py). Cases that
   need explaining get a panel; everything else is one compact row. */
const DISK_VERDICT = {
  confirmed:     ["✓", "Confirmed", "ok"],
  exists:        ["✓", "On disk", "ok"],
  group:         ["✓", "Files changed", "ok"],
  changed_later: ["↻", "Changed after this action", "warn"],
  not_changed:   ["!", "Not changed by this action", "warn"],
  still_present: ["!", "Still on disk after delete", "warn"],
  missing:       ["✗", "Missing at collection", "danger"],
  deleted:       ["✓", "Deleted, consistent with this action", "neutral"],
  recycled:      ["♻", "In the Recycle Bin", "warn"],
  not_checked:   ["?", "Not checked", "neutral"],
};
const DISK_PANEL = new Set(["changed_later", "not_changed", "still_present", "recycled"]);
const READ_LIKE = new Set(["read", "list", "search", "access"]);
const DETECTION = {
  command: ["from command", "Parsed from the command or code the agent ran; not confirmed by file times"],
  time_window: ["changed while it ran", "The bodyfile shows this created or modified between the call and its result. The command does not name it, so another process may have changed it"],
  index_words: ["from index words", "This call was rebuilt from the full-text search index, which keeps only the words of its arguments. The path was found by matching those words against the paths on disk"],
};
function detectionBadge(f) {
  const d = f.extra?.detection || [];
  if (d.includes("command") && d.includes("time_window"))
    return h("span", { class: "badge tiny-badge", title: "Named in the command and changed on disk while it ran" }, "command + disk");
  const one = DETECTION[d.includes("index_words") ? "index_words" : d[0]];
  const amb = f.extra?.ambiguous_words ? h("span", { class: "badge warn tiny-badge", title: "Other paths have the same words: the index cannot tell which one the call named" }, "ambiguous") : null;
  return one ? h("span", null, h("span", { class: "badge tiny-badge", title: one[1] }, one[0]), amb ? " " : null, amb) : null;
}
/* Where a file in the Recycle Bin is now, and when it was deleted (from its $I file). */
function recycleLine(f) {
  const rv = f.extra?.recycled;
  if (!rv) return [];
  const folder = rv.recycled_item && rv.recycled_item.toLowerCase() !== String(f.extra.resolved_path || f.content || "").toLowerCase()
    ? ` with its folder ${rv.recycled_item}` : "";
  return [h("div", { class: "dc-event" }, h("span", { class: "badge tiny-badge", title: `Original path and deletion time from ${rv.i_file || "the $I file"}` }, "$I"),
    ` Deleted to the Recycle Bin${folder}${rv.deleted_utc ? ` at ${fmtTs(rv.deleted_utc)}` : ""}; now at `,
    h("span", { class: "mono" }, rv.recycle_path))];
}
function diskVerdict(f) {
  const e = f.extra || {};
  if (e.disk_verdict) return e.disk_verdict;
  if (e.on_disk === "present") return e.changed_during_call ? "confirmed" : "exists";
  if (e.on_disk === "not_found") return e.operation === "delete" ? "deleted" : "missing";
  return "not_checked";
}
function verdictPill(f) {
  const v = diskVerdict(f);
  const [icon, label, tone] = DISK_VERDICT[v] || DISK_VERDICT.not_checked;
  const text = v === "group" ? `${fmtN(f.extra.group_count)} files changed` : label;
  const j = f.extra?.journal;
  const title = f.extra?.on_disk_reason || (j?.confirms ? "Confirmed by the NTFS change journal ($J): the file was written while this action ran"
    : v === "confirmed" ? "The file's times on disk fall inside this action's run" : "");
  return h("span", { class: `verdict ${tone}`, title }, h("span", { "aria-hidden": "true" }, icon), text);
}
const bytes = n => n == null ? "—" : `${fmtN(n)} byte${n === 1 ? "" : "s"}`;
function timeNear(iso, ref) {
  if (!iso) return "—";
  const a = tsMs(iso), b = tsMs(ref);
  return a != null && b != null && Math.abs(a - b) < 20 * 3600e3 ? fmtTs(iso, false) : fmtTs(iso);
}
function jumpToRecord(r) {
  const el = document.getElementById("rec-" + r.record_id);
  if (!el) return openDrawer(r, true);
  el.closest("details")?.setAttribute("open", "");
  el.scrollIntoView({ block: "center" });
  el.classList.remove("flash"); void el.offsetWidth; el.classList.add("flash");
}
function actionLink(by) {
  const idx = state.cur?.idx;
  const call = by.tool_call_id ? idx?.callByKey.get(key(by.session_id, by.tool_call_id))
    : by.call_record_id ? idx?.byId.get(by.call_record_id) : null;
  const label = `${by.tool_name || "action"}${call?._n != null ? ` #${call._n}` : ""}`;
  const pill = h("span", { class: "badge tool" }, label);
  return call ? h("button", { class: "linkish", type: "button", title: "Go to that action", onclick: () => jumpToRecord(call) }, pill, " Go to action") : pill;
}
const OUTSIDE = "A user, another program, or an action whose record was not recovered";
/* One line per later change: "Replaced 7 min 34 s later by terminal #72 (20:01:34)". */
function laterEventLines(f, wrote) {
  return (f.extra?.later_events || []).map(ev => {
    const gap = tsMs(ev.time_utc) != null && tsMs(wrote) != null ? fmtDuration((tsMs(ev.time_utc) - tsMs(wrote)) / 1000) : null;
    const verb = LATER_VERB[ev.kind] || "Changed";
    return h("div", { class: "dc-event" }, h("span", { "aria-hidden": "true" }, "→ "),
      `${verb}${gap ? ` ${gap} later` : " later"} by `,
      ev.by ? actionLink(ev.by) : h("span", { class: "dc-outside", title: OUTSIDE }, "something outside the recorded actions"),
      h("span", { class: "faint" }, ` (${timeNear(ev.time_utc, wrote)})`));
  }).concat(f.extra?.later_events_more ? [h("div", { class: "dc-event faint" }, `… and ${fmtN(f.extra.later_events_more)} more change${f.extra.later_events_more === 1 ? "" : "s"} in the journal`)] : []);
}
const LATER_VERB = { replaced: "Replaced", modified: "Modified", deleted: "Deleted", renamed: "Renamed or moved away", moved_in: "Overwritten by a renamed file", recycled: "Deleted to the Recycle Bin" };
/* What the action itself did, for a file now in the Recycle Bin (the verdict before the deletion). */
const BEFORE_RECYCLE = {
  confirmed: "Written during this action, then deleted to the Recycle Bin.",
  changed_later: "On disk after this action, changed again later, then deleted to the Recycle Bin.",
  not_changed: "Not changed by this action on disk; later deleted to the Recycle Bin.",
  exists: "Present after this action; later deleted to the Recycle Bin.",
};

/* Windows only: what the NTFS change journal ($J) and $MFT add to the check. */
function journalLine(f) {
  const e = f.extra || {}, j = e.journal;
  const out = [];
  if (j?.confirms && j.during?.length) {
    const d = j.during[0];
    out.push(h("div", { class: "dc-event" }, h("span", { class: "badge tiny-badge", title: "NTFS change journal" }, "$J"),
      ` ${d.kind === "replaced" ? "created" : d.kind} at ${fmtTs(d.time_utc, false)}`,
      h("span", { class: "faint" }, ` (${(d.reasons || []).join(", ")})`)));
  } else if (j && !j.covered && j.starts_utc) {
    out.push(h("div", { class: "dc-event faint" }, h("span", { class: "badge tiny-badge" }, "$J"),
      ` starts ${fmtTs(j.starts_utc)}, after this action: its history is gone, so only the file's latest times were checked`));
  } else if (j && j.covered && j.confirms === false) {
    out.push(h("div", { class: "dc-event faint" }, h("span", { class: "badge tiny-badge" }, "$J"),
      " shows no deletion while this action ran: the file was already gone or never existed"));
  }
  if (e.journal_disagrees)
    out.push(h("div", { class: "dc-warn" }, "The file's times fall inside this action, but the $J journal records no write then: the times may have been set by a program."));
  if ((e.timestamp_flags || []).includes("si_before_fn"))
    out.push(h("div", { class: "dc-warn", title: "$STANDARD_INFORMATION created time is earlier than $FILE_NAME created time" },
      "Created time earlier than the $FILE_NAME time: possible timestomping."));
  if ((e.timestamp_flags || []).includes("usec_zeros"))
    out.push(h("div", { class: "dc-warn" }, "Timestamps have zero sub-seconds: possibly set by a tool."));
  return out;
}

function diskPanel(f, showPath) {
  const e = f.extra || {};
  const v = diskVerdict(f);
  const [icon, label, tone] = DISK_VERDICT[v];
  const ft = e.file_times || {};
  const wrote = e.call_window_utc?.[0] || f.timestamp_utc;
  const inWindow = iso => {
    const t = tsMs(iso), w = e.call_window_utc;
    return t != null && w && t >= tsMs(w[0]) - 1500 && t <= tsMs(w[1]) + 2500;
  };
  const cell = (val, diff, title) => h("div", { class: `val${diff ? " diff" : ""}`, title: title || null }, val);
  /* The agent column shows only what this action claims to have done: a creation time only when it
     created the file (the operation says so, the $J logged a FileCreate, or the creation time falls in
     its run), a modification time only when it wrote. */
  const op = e.operation || "";
  const perms = op === "permissions", del = op === "delete" || v === "still_present";
  const created = ["create", "mkdir"].includes(op) || (e.journal?.during || []).some(d => (d.reasons || []).includes("FileCreate"))
    || (!!ft.crtime && inWindow(ft.crtime));
  const notByAction = "Not done by this action";
  const grid = h("div", { class: "dc-grid" },
    h("div", { class: "k" }), h("div", { class: "k" }, del ? "Agent deleted" : perms ? "Agent changed permissions" : "Agent wrote"), h("div", { class: "k" }, "On disk at collection"),
    h("div", { class: "k" }, "Size"), cell(bytes(e.expected_size)), cell(bytes(e.file_size), e.expected_size != null && e.file_size !== e.expected_size),
    h("div", { class: "k" }, "Created"), created && !del ? cell(timeNear(wrote, wrote)) : cell("—", false, notByAction), cell(timeNear(ft.crtime, wrote), created && ft.crtime && !inWindow(ft.crtime)),
    h("div", { class: "k" }, "Modified"), perms || del ? cell("—", false, notByAction) : cell(timeNear(wrote, wrote)), cell(timeNear(ft.mtime, wrote), !perms && !del && ft.mtime && !inWindow(ft.mtime)),
    ...(perms ? [h("div", { class: "k" }, "Metadata changed"), cell(timeNear(wrote, wrote)), cell(timeNear(ft.ctime, wrote), ft.ctime && !inWindow(ft.ctime))] : []),
    ...(del ? [h("div", { class: "k" }, "Deleted"), cell(timeNear(wrote, wrote)), cell("still on disk", true)] : []));
  let foot;
  if (v === "recycled") {
    foot = [h("div", null, BEFORE_RECYCLE[e.verdict_before_recycle] || "Deleted to the Recycle Bin after this action."),
      ...laterEventLines(f, wrote), ...recycleLine(f)];
  } else if (v === "changed_later") {
    foot = laterEventLines(f, wrote);
    if (!foot.length) foot = ["Changed after this action."];
  } else if (v === "not_changed") {
    foot = e.journal?.covered && !e.last_change_utc
      ? [`The NTFS change journal covers this action and records no ${perms ? "permission change" : "write"} to this file while it ran, so this action did not change it on disk. It may have failed.`, ...laterEventLines(f, wrote)]
      : [`The file's last change (${timeNear(e.last_change_utc || ft.mtime, wrote)}) was before this action ran, so this action did not change it on disk. The ${perms ? "permission change" : "write"} may have failed or been reverted.`];
  } else {
    foot = [h("div", null, `The agent deleted this file, but it was on disk at collection (last modified ${timeNear(ft.mtime, wrote)}). The deletion may have failed, or the file was recreated.`),
      ...laterEventLines(f, wrote)];
  }
  return h("div", { class: `disk-check ${tone}` },
    h("div", { class: "dc-head" }, h("span", { "aria-hidden": "true" }, icon), `Disk check: ${label.toLowerCase()}`,
      showPath ? h("span", { class: "dc-path" }, e.resolved_path || f.content) : null, detectionBadge(f)),
    grid, h("div", { class: "dc-foot" }, ...foot, ...journalLine(f)));
}
function diskRow(f, showPath, link) {
  const e = f.extra || {};
  const v = diskVerdict(f);
  const path = e.resolved_path || f.content;
  let detail = null, extra = null;
  if (v === "confirmed") {
    const did = e.operation === "permissions" ? "permissions changed during this action" : "written during this action";
    detail = e.on_disk === "present" ? `${bytes(e.file_size)} · ${did}` : did;
    if (e.size_mismatch) extra = h("span", { class: "dc-warn" }, `size differs: the agent wrote ${bytes(e.expected_size)}`);
    if (e.later_events?.length) extra = h("div", { class: "dc-later" }, laterEventLines(f, e.call_window_utc?.[0] || f.timestamp_utc));
  } else if (v === "exists") detail = e.no_file_times ? `${bytes(e.file_size)} · no file times on disk, so this action cannot be confirmed`
    : `${bytes(e.file_size)} · last modified ${e.file_times?.mtime ? fmtTs(e.file_times.mtime) : "unknown"}`;
  else if (v === "missing") detail = e.mft_deleted_entry ? "deleted: the $MFT still holds its entry" : "deleted, moved or never written";
  else if (v === "deleted") detail = e.recycled ? "deleted to the Recycle Bin" : "not on disk at collection";
  else if (v === "recycled") detail = `${e.file_size != null ? bytes(e.file_size) + " · " : ""}still in the Recycle Bin`;
  if (e.recycled) extra = h("div", { class: "dc-later" }, recycleLine(f));
  else if (v === "not_checked") detail = e.on_disk_reason || "";
  else if (v === "group") {
    const sample = e.group_sample || [];
    extra = h("details", { class: "dc-files" }, h("summary", null, "Show files"),
      h("ul", { class: "files" }, sample.map(p => h("li", null, p)),
        e.group_count > sample.length ? h("li", { class: "faint" }, `… and ${fmtN(e.group_count - sample.length)} more`) : null));
  }
  const pathEl = showPath || v === "group" ? h("span", { class: "dc-path" }, link ? link(f.record_id, path) : path) : null;
  const jl = journalLine(f);
  return h("div", { class: "dc-row" }, verdictPill(f), pathEl,
    detail ? h("span", { class: "faint" }, detail) : null, detectionBadge(f),
    !showPath && link ? link(f.record_id, "details") : null, extra,
    jl.length ? h("div", { class: "dc-later" }, jl) : null);
}
/* All file checks for one tool call. The path is left out when it is the call's only file and
   it came from the tool's own arguments, because the arguments box above already shows it. */
function diskChecks(ops, link) {
  if (!ops?.length) return null;
  const solo = ops.length === 1 && (ops[0].extra?.detection || ["tool_arguments"]).join() === "tool_arguments";
  const order = { changed_later: 0, not_changed: 0, still_present: 0, recycled: 0, missing: 1, confirmed: 2, group: 3, exists: 4, deleted: 5, not_checked: 6 };
  const sorted = [...ops].sort((a, b) => (order[diskVerdict(a)] ?? 9) - (order[diskVerdict(b)] ?? 9));
  /* a file the action only read or listed gets a row: the panel compares what it wrote */
  const isPanel = f => DISK_PANEL.has(diskVerdict(f)) && !(diskVerdict(f) === "recycled" && READ_LIKE.has(f.extra?.operation || "access"));
  const panels = sorted.filter(isPanel).map(f => diskPanel(f, !solo));
  const rows = sorted.filter(f => !isPanel(f)).map(f => diskRow(f, !solo, link));
  return h("div", { class: "dc-wrap" }, ...panels, rows.length ? h("div", { class: "dc-rows" }, ...rows) : null);
}

