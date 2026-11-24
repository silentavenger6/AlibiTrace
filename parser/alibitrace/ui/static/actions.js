"use strict";
/* AlibiTrace UI / Actions tab. Loaded as a classic script; shares globals with the other files (see index.html for order). */

// ---------------------------------------------------------------- actions
function renderActions(body) {
  const cur = state.cur, idx = cur.idx, f = state.act;
  const tools = {};
  const agents = {};
  for (const r of idx.actions) {
    tools[r.tool_name || "?"] = (tools[r.tool_name || "?"] || 0) + 1;
    const a = agentLabel(r, idx.sessions.get(r.session_id));
    agents[a] = (agents[a] || 0) + 1;
  }
  const sel = (k, label, opts) => {
    const s = h("select", { class: "input", "aria-label": label }, opts.map(([v, t]) => h("option", { value: v, selected: f[k] === v || null }, t)));
    s.addEventListener("change", () => { f[k] = s.value; f.limit = 300; draw(); });
    return h("label", { class: "field" }, h("span", null, label), s);
  };
  const q = h("input", { class: "input", type: "search", placeholder: "Command, code, path, output…", value: f.q, "aria-label": "Search actions" });
  let timer;
  q.addEventListener("input", () => { clearTimeout(timer); timer = setTimeout(() => { f.q = q.value; f.limit = 300; draw(); }, 200); });
  const ext = h("input", { type: "checkbox", checked: f.ext || null });
  ext.addEventListener("change", () => { f.ext = ext.checked; draw(); });
  const csv = h("button", { class: "btn small", type: "button" }, "Export CSV");
  body.append(h("div", { class: "card filters" },
    h("label", { class: "field grow" }, h("span", null, "Search"), q),
    sel("agent", "Agent", [["", "All agents"], ...Object.entries(agents).sort((a, b) => b[1] - a[1]).map(([a, n]) => [a, `${a || "?"} (${n})`])]),
    sel("tool", "Tool", [["", "All tools"], ...Object.entries(tools).sort((a, b) => b[1] - a[1]).map(([t, n]) => [t, `${t} (${n})`])]),
    sel("attr", "Why", [["", "Any reason"], ...Object.keys(ATTR).map(k => [k, ATTR[k][0]])]),
    sel("sid", "Session", [["", "All sessions"], ...idx.sessionList.map(s => [s.sid, `${s.n}. ${clip(sessionTitle(s), 40)}`])]),
    sel("prov", "Source", [["", "Any source"], ["intact", "Intact"], ["recovered", "Deleted, recovered"], ["log_only", "Log only"], ["carved", "Carved"]]),
    h("label", { class: "check" }, ext, "Only after external content"),
    h("span", { class: "spacer" }), csv));
  const count = h("p", { class: "result-count" });
  const tableCard = h("div", { class: "card" });
  body.append(count, tableCard);

  function filtered() {
    const ql = f.q.toLowerCase();
    return idx.actions.filter(r =>
      (!f.agent || agentLabel(r, idx.sessions.get(r.session_id)) === f.agent) &&
      (!f.tool || (r.tool_name || "?") === f.tool) &&
      (!f.attr || (r.attribution || "unattributed") === f.attr) &&
      (!f.sid || r.session_id === f.sid) &&
      (!f.prov || r.provenance.startsWith(f.prov)) &&
      (!f.ext || r.trigger_is_external_content) &&
      (!ql || [r.tool_name, r.tool_args, idx.results.get(key(r.session_id, r.tool_call_id))?.tool_result]
        .some(v => v && String(v).toLowerCase().includes(ql))));
  }
  function draw() {
    const rows = filtered();
    count.textContent = `${fmtN(rows.length)} of ${fmtN(idx.actions.length)} actions · times in ${tzLabel()} · click a row for full details`;
    if (!rows.length) { tableCard.replaceChildren(h("div", { class: "empty" }, "No actions match these filters.")); return; }
    const body = rows.slice(0, f.limit).map(r => {
      const res = r.tool_call_id ? idx.results.get(key(r.session_id, r.tool_call_id)) : null;
      const s = idx.sessions.get(r.session_id);
      const status = res?.tool_status || r.tool_status;
      return h("tr", { class: "click", onclick: () => openDrawer(r) },
        h("td", { class: "num" }, r._n),
        h("td", { class: "time" }, fmtTs(r.timestamp_utc)),
        h("td", { class: "nowrap" }, badge("accent", agentLabel(r, s))),
        h("td", null, h("span", { class: "badge tool" }, r.tool_name || "?")),
        h("td", { class: "what" }, clip(actionSummary(r), 240),
          r.originating_instruction_text ? h("div", { class: "sub" }, "For: ", h("q", null, clip(oneLine(r.originating_instruction_text), 120))) : null),
        h("td", null, h("div", { class: "row" }, attrBadge(r), extBadge(r))),
        h("td", null, status ? h("span", { class: `badge ${status === "error" || status === "failed" ? "danger" : "ok"}` }, status) : h("span", { class: "faint" }, "–"),
          res ? h("div", { class: "faint" }, `${fmtN((res.tool_result || "").length)} chars`) : null),
        h("td", { class: "nowrap" }, h("button", {
          class: "linkish", type: "button", title: `${sessionTitle(s)}: show this action in the conversation`,
          onclick: e => { e.stopPropagation(); showInConversation(r); },
        }, `S${s?.n ?? "?"} · ${clip(sessionTitle(s), 18)}`)),
        h("td", null, provBadge(r, true)));
    });
    const more = rows.length > f.limit
      ? h("div", { class: "empty" }, h("button", { class: "btn", type: "button", onclick: () => { f.limit += 500; draw(); } }, `Show ${fmtN(Math.min(500, rows.length - f.limit))} more`))
      : null;
    tableCard.replaceChildren(h("div", { class: "table-wrap" }, h("table", { class: "table actions-table" },
      h("thead", null, h("tr", null, ["#", `Time (${tzLabel()})`, "Agent", "Tool", "What it did", "Why", "Result", "Session", "Source"].map(t => h("th", null, t)))),
      h("tbody", null, body))), ...(more ? [more] : []));
  }
  csv.addEventListener("click", () => exportActions(filtered()));
  draw();
}

function exportActions(rows) {
  const idx = state.cur.idx;
  const cols = ["n", "timestamp_utc", "local_time", "session_id", "session_title", "app", "agent", "tool_name", "tool_args", "attribution", "attribution_basis",
    "trigger_is_external_content", "originating_instruction_text", "tool_status", "tool_result", "provenance", "source_original_path", "sqlite_rowid", "record_id"];
  const esc = v => {
    const s = v == null ? "" : String(v);
    return /[",\n\r]/.test(s) || /^[=+\-@]/.test(s) ? `"${(/^[=+\-@]/.test(s) ? "'" : "") + s.replace(/"/g, '""')}"` : s;
  };
  const lines = [cols.join(",")];
  for (const r of rows) {
    const res = r.tool_call_id ? idx.results.get(key(r.session_id, r.tool_call_id)) : null;
    const s = idx.sessions.get(r.session_id);
    const v = {
      ...r, n: r._n, local_time: fmtTs(r.timestamp_utc), session_title: s?.rec?.content || "", agent: agentLabel(r, s),
      tool_status: res?.tool_status || r.tool_status, tool_result: res?.tool_result,
    };
    lines.push(cols.map(c => esc(v[c])).join(","));
  }
  const blob = new Blob(["﻿" + lines.join("\r\n")], { type: "text/csv" });
  const a = h("a", { href: URL.createObjectURL(blob), download: `${state.cur.id}-actions.csv` });
  document.body.append(a);
  a.click();
  setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
}

function showInConversation(r) {
  state.pendingScroll = r.record_id;
  closeDrawer();
  const h2 = caseHash(state.cur.id, "conversations", r.session_id);
  if (location.hash === h2) render(); else location.hash = h2;
}
