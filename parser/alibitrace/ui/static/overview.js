"use strict";
/* AlibiTrace UI / Overview tab. Loaded as a classic script; shares globals with the other files (see index.html for order). */

// ---------------------------------------------------------------- overview
function renderOverview(body) {
  const cur = state.cur, sm = cur.summary || {}, idx = cur.idx, c = cur.case;
  const counts = sm.counts || {};
  const msgs = cur.records.filter(r => r.artifact_type === "message");
  const prompts = msgs.filter(r => r.role === "user" && !r.extra?.synthetic).length;
  const replies = msgs.filter(r => r.role === "assistant" && r.content).length;
  const thoughts = msgs.filter(r => r.extra?.reasoning).length;
  const auto = idx.actions.filter(r => r.attribution === "autonomous").length;
  const notIntact = cur.records.filter(r => r.provenance !== "intact").length;
  const deleted = cur.records.filter(r => r.provenance.startsWith("recovered") || r.provenance.startsWith("carved")).length;
  const warnings = sm.warnings || [];
  const tile = (num, label, sub, cls = "") => h("div", { class: `card tile ${cls}` }, h("div", { class: "num" }, fmtN(num)), h("div", { class: "label" }, label), sub ? h("div", { class: "sub" }, sub) : null);

  body.append(h("div", { class: "tiles" },
    tile(idx.sessionList.length, "Sessions", "conversations with the agent"),
    tile(prompts, "Prompts", "typed by a person"),
    tile(replies, "Replies", `${fmtN(thoughts)} with recorded thinking`),
    tile(idx.actions.length, "Actions", "tool calls the agent made"),
    tile(auto, "Autonomous actions", "chosen by the agent itself", auto ? "warn" : ""),
    tile(deleted, "Deleted, recovered", `${fmtN(notIntact)} records not intact`, deleted ? "alert" : ""),
    tile(warnings.length, "Warnings", "from the parser", warnings.length ? "warn" : "")));

  // attribution
  const byAttr = {};
  for (const r of idx.actions) byAttr[r.attribution || "unattributed"] = (byAttr[r.attribution || "unattributed"] || 0) + 1;
  const total = idx.actions.length || 1;
  const attrCard = h("div", { class: "card card-pad" },
    h("div", { class: "section-title" }, h("h2", null, "Why the agent acted"), h("span", { class: "muted" }, "attribution of every tool call")),
    h("div", { class: "bar", role: "img", "aria-label": Object.entries(byAttr).map(([k, v]) => `${(ATTR[k] || [k])[0]} ${v}`).join(", ") },
      Object.keys(ATTR).filter(k => byAttr[k]).map(k => h("span", { class: ATTR[k][1], style: null, title: `${ATTR[k][0]}: ${byAttr[k]}`, "data-w": byAttr[k] / total }))),
    h("div", { class: "legend" }, Object.keys(ATTR).filter(k => byAttr[k]).map(k =>
      h("span", { title: help("attribution", k) }, h("i", { class: ATTR[k][1] }), `${ATTR[k][0]} `, h("strong", null, fmtN(byAttr[k]))))),
    idx.actions.some(r => r.trigger_is_external_content)
      ? h("p", { class: "help" }, h("span", { class: "badge danger" }, `${fmtN(idx.actions.filter(r => r.trigger_is_external_content).length)} after external content`), " actions chosen right after the agent read web, browser or file content, which is where prompt injection enters.")
      : null);
  attrCard.querySelectorAll(".bar > span").forEach(s => { s.style.width = `${Number(s.dataset.w) * 100}%`; });

  // tools used
  const byTool = {};
  for (const r of idx.actions) byTool[r.tool_name || "?"] = (byTool[r.tool_name || "?"] || 0) + 1;
  const tools = Object.entries(byTool).sort((a, b) => b[1] - a[1]);
  const max = tools[0]?.[1] || 1;
  const toolCard = h("div", { class: "card card-pad" },
    h("div", { class: "section-title" }, h("h2", null, "Tools used")),
    tools.length ? h("div", { class: "hbar" }, tools.slice(0, 12).flatMap(([t, n]) => {
      const fill = h("span");
      fill.style.width = `${(n / max) * 100}%`;
      return [h("button", { class: "linkish mono", type: "button", onclick: () => { state.act = { ...state.act, tool: t }; location.hash = caseHash(cur.id, "actions"); } }, t), h("div", { class: "track" }, fill), h("span", { class: "n" }, fmtN(n))];
    })) : h("p", { class: "muted" }, "No tool calls found."));
  body.append(h("div", { class: "grid-2 section" }, attrCard, toolCard));

  // sessions
  const sessRows = idx.sessionList.map(s => h("tr", { class: "click", onclick: () => { location.hash = caseHash(cur.id, "conversations", s.sid); } },
    h("td", { class: "faint" }, s.n),
    h("td", null, sessionTitleEl(s), h("div", { class: "faint mono" }, s.sid)),
    h("td", { class: "nowrap" }, badge("accent", sessionAgent(s))),
    h("td", null, badge("outline", channelLabel(s.rec?.channel || s.items[0]?.channel))),
    h("td", { class: "nowrap muted" }, s.start != null ? fmtTs(new Date(s.start).toISOString()) : "–"),
    h("td", { class: "nowrap" }, fmtN(s.prompts)),
    h("td", { class: "nowrap" }, fmtN(s.msgs)),
    h("td", { class: "nowrap" }, fmtN(s.calls), s.autonomous ? h("span", { class: "faint" }, ` (${fmtN(s.autonomous)} autonomous)`) : null),
    h("td", null, s.notIntact ? h("span", { class: "badge rec" }, `${fmtN(s.notIntact)} not intact`) : h("span", { class: "faint" }, "–"))));
  body.append(h("div", { class: "section" },
    h("div", { class: "section-title" }, h("h2", null, "Sessions"), h("span", { class: "muted" }, `times in ${tzLabel()}`)),
    h("div", { class: "card" }, sessRows.length ? h("div", { class: "table-wrap" }, h("table", { class: "table" },
      h("thead", null, h("tr", null, ["#", "Session", "Agent", "Channel", "Started", "Prompts", "Messages", "Actions", "Recovery"].map(t => h("th", null, t)))),
      h("tbody", null, sessRows))) : h("div", { class: "empty" }, "No agent sessions were found in this collection."))));

  // evidence + recovery
  const hermes = sm.hermes || [];
  const evidence = h("div", { class: "card card-pad" },
    h("div", { class: "section-title" }, h("h2", null, "Evidence")),
    h("dl", { class: "kv" },
      h("dt", null, "Uploaded file"), h("dd", { class: "mono" }, c.file),
      h("dt", null, "Size"), h("dd", null, fmtBytes(c.size)),
      h("dt", null, "SHA-256"), h("dd", { class: "mono" }, c.sha256, " ", h("button", { class: "btn tiny ghost", type: "button", onclick: () => copy(c.sha256) }, "Copy")),
      h("dt", null, "Host"), h("dd", null, `${sm.input?.host || "unknown"} (${sm.input?.os || "?"}, ${sm.input?.kind || "?"} input)`),
      h("dt", null, "Time zone"), h("dd", null, `${sm.timezone?.used || "UTC"}`, h("span", { class: "faint" }, sm.timezone?.method ? ` · ${sm.timezone.method}` : "")),
      h("dt", null, "Credentials"), h("dd", null, sm.secrets_redacted ? `redacted (${Object.entries(sm.redactions || {}).map(([k, v]) => `${v} ${k}`).join(", ") || "none found"})` : h("span", { class: "badge danger" }, "shown in full")),
      h("dt", null, "Parser"), h("dd", null, `AlibiTrace ${sm.version || ""}, schema ${sm.schema_version || ""}, ${sm.started_utc || ""}`)),
    h("div", { class: "row section" }, ["records.csv", "records.jsonl", "summary.json", "README.md", "parser.log"].map(f =>
      h("a", { class: "btn small", href: `/api/cases/${encodeURIComponent(cur.id)}/files/${f}`, download: f }, f))),
    reparseForm(cur));
  const integ = sm.integrity || {};
  const recovery = h("div", { class: "card card-pad" },
    h("div", { class: "section-title" }, h("h2", null, "Recovery and integrity")),
    hermes.map(hm => {
      const wal = hm.wal || {};
      const rec = hm.recovery?.recovered || {};
      return h("dl", { class: "kv" },
        h("dt", null, "Agent home"), h("dd", { class: "mono" }, hm.home),
        h("dt", null, "Live rows"), h("dd", null, `${fmtN(hm.sessions)} sessions, ${fmtN(hm.messages_live)} messages`),
        h("dt", null, "Write-ahead log"), h("dd", null, wal.present ? `${fmtN(wal.frames)} frames, ${fmtN(wal.stale_frames)} stale` : "none"),
        h("dt", null, "Recovered rows"), h("dd", null, Object.keys(rec).length
          ? Object.entries(rec).map(([table, v]) => `${table}: ${Object.entries(v).map(([k, n]) => `${fmtN(n)} ${k.replace(":", " in ")}`).join(", ")}`).join("; ")
          : "nothing deleted was found"));
    }),
    (sm.carving || []).map(cv => h("div", { class: "section" }, h("dl", { class: "kv" },
      h("dt", null, "Carved"), h("dd", { class: "mono" }, cv.file),
      h("dt", null, "Result"), h("dd", null, `${fmtBytes(cv.bytes)} scanned, ${fmtN(cv.new_records)} new records`)))),
    integ.checked != null ? h("div", { class: "section" }, h("dl", { class: "kv" },
      h("dt", null, "Hash check"), h("dd", null, `${fmtN(integ.matched)} of ${fmtN(integ.checked)} files match the hashes UAC took`,
        (integ.mismatched || []).length ? h("div", { class: "help" }, "Changed between UAC hashing and copying them (the agent was still running): ",
          integ.mismatched.map(m => m.path).join(", ")) : null))) : null,
    warnings.length ? h("div", { class: "section" }, h("h3", null, "Warnings"), h("ul", { class: "warnings" }, warnings.map(w => h("li", null, w)))) : null);
  body.append(h("div", { class: "grid-2 section" }, evidence, recovery));

  // glossary
  const gl = (title, kind, labels) => h("div", { class: "card card-pad" }, h("h2", null, title),
    h("div", { class: "glossary section" }, Object.keys(state.info?.help?.[kind] || {}).flatMap(k => [
      labels ? h("span", null, h("span", { class: `badge ${(labels[k] || [])[1] || ""}` }, (labels[k] || [k])[0])) : h("span", { class: "mono" }, k),
      h("span", { class: "muted" }, help(kind, k))])));
  body.append(h("div", { class: "grid-2 section" }, gl("Provenance: how a record was obtained", "provenance", PROV), gl("Attribution: why an action happened", "attribution", ATTR)));
}
