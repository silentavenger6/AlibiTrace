"use strict";
/* AlibiTrace UI / Timeline tab. Loaded as a classic script; shares globals with the other files (see index.html for order). */

// ---------------------------------------------------------------- timeline
function renderTimeline(body) {
  const cur = state.cur, idx = cur.idx, f = state.tl;
  const types = Object.keys(idx.typeCounts).sort((a, b) => idx.typeCounts[b] - idx.typeCounts[a]);
  if (!f.types) f.types = new Set(types);
  const routineCount = cur.records.filter(r => r.artifact_type === "log_event" && r.extra?.log_kind === "other").length;
  const chips = h("div", { class: "chips", role: "group", "aria-label": "Record types" }, types.map(t => {
    const b = h("button", { class: "chip", type: "button", "aria-pressed": String(f.types.has(t)), title: help("artifact_type", t) },
      TYPE_LABEL[t] || t, h("span", { class: "n" }, fmtN(idx.typeCounts[t])));
    b.addEventListener("click", () => {
      if (f.types.has(t)) f.types.delete(t); else f.types.add(t);
      b.setAttribute("aria-pressed", String(f.types.has(t)));
      f.limit = 400; draw();
    });
    return b;
  }), h("button", { class: "chip", type: "button", onclick: () => { f.types = new Set(types); render(); } }, "All"),
  h("button", { class: "chip", type: "button", onclick: () => { f.types = new Set(["session", "message", "tool_call", "tool_result", "file_operation", "deletion_indicator"]); render(); } }, "Agent activity only"));
  const q = h("input", { class: "input", type: "search", placeholder: "Search all records", value: f.q, "aria-label": "Search records" });
  let timer;
  q.addEventListener("input", () => { clearTimeout(timer); timer = setTimeout(() => { f.q = q.value; f.limit = 400; draw(); }, 200); });
  const sid = h("select", { class: "input", "aria-label": "Session" }, [["", "All sessions"], ["-", "Outside any session"], ...idx.sessionList.map(s => [s.sid, `${s.n}. ${clip(sessionTitle(s), 40)}`])]
    .map(([v, t]) => h("option", { value: v, selected: f.sid === v || null }, t)));
  sid.addEventListener("change", () => { f.sid = sid.value; f.limit = 400; draw(); });
  const prov = h("select", { class: "input", "aria-label": "Source" }, [["", "Any source"], ["intact", "Intact"], ["recovered", "Deleted, recovered"], ["log_only", "Log only"], ["carved", "Carved"]]
    .map(([v, t]) => h("option", { value: v, selected: f.prov === v || null }, t)));
  prov.addEventListener("change", () => { f.prov = prov.value; f.limit = 400; draw(); });
  const routine = h("input", { type: "checkbox", checked: f.routine || null });
  routine.addEventListener("change", () => { f.routine = routine.checked; draw(); });
  body.append(h("div", { class: "card filters" },
    h("label", { class: "field grow" }, h("span", null, "Search"), q),
    h("label", { class: "field" }, h("span", null, "Session"), sid),
    h("label", { class: "field" }, h("span", null, "Source"), prov),
    h("label", { class: "check" }, routine, `Include routine log lines (${fmtN(routineCount)})`)), chips);
  const count = h("p", { class: "result-count" });
  const list = h("div", { class: "card tl" });
  body.append(count, list);

  function draw() {
    const ql = f.q.toLowerCase();
    const rows = idx.timeline.filter(r =>
      f.types.has(r.artifact_type) &&
      (f.routine || !(r.artifact_type === "log_event" && r.extra?.log_kind === "other")) &&
      (!f.sid || (f.sid === "-" ? !r.session_id : r.session_id === f.sid)) &&
      (!f.prov || r.provenance.startsWith(f.prov)) &&
      (!ql || [r.content, r.tool_name, r.tool_args, r.tool_result, r.extra?.reasoning, r.source_original_path]
        .some(v => v && String(v).toLowerCase().includes(ql))));
    count.textContent = `${fmtN(rows.length)} of ${fmtN(cur.records.length)} records · times in ${tzLabel()} · click a row for full details`;
    if (!rows.length) { list.replaceChildren(h("div", { class: "empty" }, "No records match these filters.")); return; }
    const out = [];
    let day = null;
    for (const r of rows.slice(0, f.limit)) {
      const ms = tsMs(r.timestamp_utc);
      const d = ms == null ? "No timestamp" : tsParts(ms).date;
      if (d !== day) { day = d; out.push(h("div", { class: "day" }, d)); }
      const s = r.session_id ? idx.sessions.get(r.session_id) : null;
      out.push(h("button", { class: "tl-row", type: "button", onclick: () => openDrawer(r) },
        h("span", { class: "time" }, ms == null ? "–" : tsParts(ms).time),
        h("span", { class: `type-label type-${r.artifact_type}` }, TYPE_LABEL[r.artifact_type] || r.artifact_type),
        h("span", { class: "sum" }, s ? h("span", { class: "sess" }, `S${s.n ?? "?"}`) : null, summarize(r, 400)),
        h("span", { class: "tags" }, attrBadge(r), provBadge(r))));
    }
    if (rows.length > f.limit) {
      out.push(h("div", { class: "empty" }, h("button", { class: "btn", type: "button", onclick: () => { f.limit += 1000; draw(); } },
        `Show ${fmtN(Math.min(1000, rows.length - f.limit))} more`)));
    }
    list.replaceChildren(...out);
  }
  draw();
}
