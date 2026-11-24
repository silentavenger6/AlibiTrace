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
  not_checked:   ["?", "Not checked", "neutral"],
};
const DISK_PANEL = new Set(["changed_later", "not_changed", "still_present"]);
const DETECTION = {
  command: ["from command", "Parsed from the command or code the agent ran; not confirmed by file times"],
  time_window: ["changed while it ran", "The bodyfile shows this created or modified between the call and its result. The command does not name it, so another process may have changed it"],
};
function detectionBadge(f) {
  const d = f.extra?.detection || [];
  if (d.includes("command") && d.includes("time_window"))
    return h("span", { class: "badge tiny-badge", title: "Named in the command and changed on disk while it ran" }, "command + disk");
  const one = DETECTION[d[0]];
  return one ? h("span", { class: "badge tiny-badge", title: one[1] }, one[0]) : null;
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
  return h("span", { class: `verdict ${tone}`, title: f.extra?.on_disk_reason || "" }, h("span", { "aria-hidden": "true" }, icon), text);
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
  const call = state.cur?.idx.callByKey.get(key(by.session_id, by.tool_call_id));
  const label = `${by.tool_name || "action"}${call?._n != null ? ` #${call._n}` : ""}`;
  const pill = h("span", { class: "badge tool" }, label);
  return call ? h("button", { class: "linkish", type: "button", title: "Go to that action", onclick: () => jumpToRecord(call) }, pill, " Go to action") : pill;
}
const OUTSIDE = "A user, another program, or an action whose record was not recovered";
/* One line per later change: "Replaced 7 min 34 s later by terminal #72 (20:01:34)". */
function laterEventLines(f, wrote) {
  return (f.extra?.later_events || []).map(ev => {
    const gap = tsMs(ev.time_utc) != null && tsMs(wrote) != null ? fmtDuration((tsMs(ev.time_utc) - tsMs(wrote)) / 1000) : null;
    const verb = ev.kind === "replaced" ? "Replaced" : "Modified";
    return h("div", { class: "dc-event" }, h("span", { "aria-hidden": "true" }, "→ "),
      `${verb}${gap ? ` ${gap} later` : " later"} by `,
      ev.by ? actionLink(ev.by) : h("span", { class: "dc-outside", title: OUTSIDE }, "something outside the recorded actions"),
      h("span", { class: "faint" }, ` (${timeNear(ev.time_utc, wrote)})`));
  });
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
  const cell = (val, diff) => h("div", { class: `val${diff ? " diff" : ""}` }, val);
  const grid = h("div", { class: "dc-grid" },
    h("div", { class: "k" }), h("div", { class: "k" }, v === "still_present" ? "Agent deleted" : "Agent wrote"), h("div", { class: "k" }, "On disk at collection"),
    h("div", { class: "k" }, "Size"), cell(bytes(e.expected_size)), cell(bytes(e.file_size), e.expected_size != null && e.file_size !== e.expected_size),
    h("div", { class: "k" }, "Created"), cell(timeNear(wrote, wrote)), cell(timeNear(ft.crtime, wrote), ft.crtime && !inWindow(ft.crtime)),
    h("div", { class: "k" }, "Modified"), cell(timeNear(wrote, wrote)), cell(timeNear(ft.mtime, wrote), ft.mtime && !inWindow(ft.mtime)));
  let foot;
  if (v === "changed_later") {
    foot = laterEventLines(f, wrote);
    if (!foot.length) foot = ["Changed after this action."];
  } else if (v === "not_changed") {
    foot = [`The file's last change (${timeNear(e.last_change_utc || ft.mtime, wrote)}) was before this action ran, so this action did not change it on disk. The write may have failed or been reverted.`];
  } else {
    foot = [h("div", null, `The agent deleted this file, but it was on disk at collection (last modified ${timeNear(ft.mtime, wrote)}). The deletion may have failed, or the file was recreated.`),
      ...laterEventLines(f, wrote)];
  }
  return h("div", { class: `disk-check ${tone}` },
    h("div", { class: "dc-head" }, h("span", { "aria-hidden": "true" }, icon), `Disk check: ${label.toLowerCase()}`,
      showPath ? h("span", { class: "dc-path" }, e.resolved_path || f.content) : null, detectionBadge(f)),
    grid, h("div", { class: "dc-foot" }, ...foot));
}
function diskRow(f, showPath, link) {
  const e = f.extra || {};
  const v = diskVerdict(f);
  const path = e.resolved_path || f.content;
  let detail = null, extra = null;
  if (v === "confirmed") {
    detail = `${bytes(e.file_size)} · written during this action`;
    if (e.size_mismatch) extra = h("span", { class: "dc-warn" }, `size differs: the agent wrote ${bytes(e.expected_size)}`);
    if (e.later_events?.length) extra = h("div", { class: "dc-later" }, laterEventLines(f, e.call_window_utc?.[0] || f.timestamp_utc));
  } else if (v === "exists") detail = `${bytes(e.file_size)} · last modified ${e.file_times?.mtime ? fmtTs(e.file_times.mtime) : "unknown"}`;
  else if (v === "missing") detail = "deleted, moved or never written";
  else if (v === "deleted") detail = "not on disk at collection";
  else if (v === "not_checked") detail = e.on_disk_reason || "";
  else if (v === "group") {
    const sample = e.group_sample || [];
    extra = h("details", { class: "dc-files" }, h("summary", null, "Show files"),
      h("ul", { class: "files" }, sample.map(p => h("li", null, p)),
        e.group_count > sample.length ? h("li", { class: "faint" }, `… and ${fmtN(e.group_count - sample.length)} more`) : null));
  }
  const pathEl = showPath || v === "group" ? h("span", { class: "dc-path" }, link ? link(f.record_id, path) : path) : null;
  return h("div", { class: "dc-row" }, verdictPill(f), pathEl,
    detail ? h("span", { class: "faint" }, detail) : null, detectionBadge(f),
    !showPath && link ? link(f.record_id, "details") : null, extra);
}
/* All file checks for one tool call. The path is left out when it is the call's only file and
   it came from the tool's own arguments, because the arguments box above already shows it. */
function diskChecks(ops, link) {
  if (!ops?.length) return null;
  const solo = ops.length === 1 && (ops[0].extra?.detection || ["tool_arguments"]).join() === "tool_arguments";
  const order = { changed_later: 0, not_changed: 0, still_present: 0, missing: 1, confirmed: 2, group: 3, exists: 4, deleted: 5, not_checked: 6 };
  const sorted = [...ops].sort((a, b) => (order[diskVerdict(a)] ?? 9) - (order[diskVerdict(b)] ?? 9));
  const panels = sorted.filter(f => DISK_PANEL.has(diskVerdict(f))).map(f => diskPanel(f, !solo));
  const rows = sorted.filter(f => !DISK_PANEL.has(diskVerdict(f))).map(f => diskRow(f, !solo, link));
  return h("div", { class: "dc-wrap" }, ...panels, rows.length ? h("div", { class: "dc-rows" }, ...rows) : null);
}

