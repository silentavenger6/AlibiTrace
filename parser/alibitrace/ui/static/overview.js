"use strict";
/* AlibiTrace UI / Overview tab. Loaded as a classic script; shares globals with the other files (see index.html for order). */

// ---------------------------------------------------------------- overview
function renderOverview(body) {
  const cur = state.cur, sm = cur.summary || {}, idx = cur.idx, c = cur.case;
  const counts = sm.counts || {};
  const msgs = cur.records.filter(r => r.artifact_type === "message" && !isReplay(r));
  const prompts = msgs.filter(r => r.role === "user" && !r.extra?.synthetic).length;
  const replies = msgs.filter(r => r.role === "assistant" && r.content).length;
  const thoughts = msgs.filter(r => thinkingOf(r)).length;
  const auto = idx.actions.filter(r => r.attribution === "autonomous").length;
  const notIntact = cur.records.filter(r => r.provenance !== "intact").length;
  const deleted = cur.records.filter(r => r.provenance.startsWith("recovered") || r.provenance.startsWith("carved")).length;
  const warnings = sm.warnings || [];
  const gaps = sm.gaps || { items: [], totals: {} };
  const missingTotal = Object.values(gaps.totals || {}).reduce((a, b) => a + b, 0);
  const tile = (num, label, sub, cls = "") => h("div", { class: `card tile ${cls}` }, h("div", { class: "num" }, fmtN(num)), h("div", { class: "label" }, label), sub ? h("div", { class: "sub" }, sub) : null);

  body.append(h("div", { class: "tiles" },
    tile(idx.sessionList.length, "Sessions", "conversations with the agent"),
    tile(prompts, "Prompts", "typed by a person"),
    tile(replies, "Replies", `${fmtN(thoughts)} with recorded thinking`),
    tile(idx.actions.length, "Actions", "tool calls the agent made"),
    tile(auto, "Autonomous actions", "chosen by the agent itself", auto ? "warn" : ""),
    tile(deleted, "Deleted, recovered", `${fmtN(notIntact)} records not intact`, deleted ? "alert" : ""),
    tile(missingTotal, "Missing", "known to exist, not retrieved", missingTotal ? "alert" : ""),
    tile(warnings.length, "Warnings", "from the parser", warnings.length ? "warn" : "")));
  body.append(modelsCard(sm.models));
  const xn = execOverviewNote();
  if (xn) body.append(xn);
  const sessionsSlot = h("div");   // sessions and what is missing go here; they are built below
  body.append(sessionsSlot);
  body.append(promptRiskCard(cur, sm.prompt_risk));
  body.append(keywordsCard(cur, sm.keywords));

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
    h("td", null, s.notIntact ? h("span", { class: "badge rec" }, `${fmtN(s.notIntact)} not intact`) : null,
      gapsFor(s.sid).length ? h("span", { class: "badge danger", title: gapsFor(s.sid).map(g => g.explanation).join(" ") },
        `${fmtN(gapsFor(s.sid).reduce((a, g) => a + g.missing, 0))} missing`) : null,
      !s.notIntact && !gapsFor(s.sid).length ? h("span", { class: "faint" }, "–") : null)));
  sessionsSlot.replaceWith(h("div", { class: "section" },
    h("div", { class: "section-title" }, h("h2", null, "Sessions"), h("span", { class: "muted" }, `times in ${tzLabel()}`)),
    h("div", { class: "card" }, sessRows.length ? h("div", { class: "table-wrap" }, h("table", { class: "table" },
      h("thead", null, h("tr", null, ["#", "Session", "Agent", "Channel", "Started", "Prompts", "Messages", "Actions", "Recovery"].map(t => h("th", null, t)))),
      h("tbody", null, sessRows))) : h("div", { class: "empty" }, "No agent sessions were found in this collection."))),
    missingCard(cur, sm.gaps));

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

// What the logs and database counters say existed but could not be retrieved, per session.
function missingCard(cur, gaps) {
  if (!gaps) {
    return h("div", { class: "section" }, h("div", { class: "section-title" }, h("h2", null, "What is missing")),
      h("div", { class: "card card-pad muted" }, "This case was parsed by an older version that did not check for missing data. Use Parse again (under Evidence) to check it."));
  }
  const items = gaps.items || [];
  const head = h("div", { class: "section-title" }, h("h2", null, "What is missing"),
    h("span", { class: "muted" }, "the logs and database counters show these existed, but they could not be retrieved in full"));
  if (!items.length) {
    return h("div", { class: "section" }, head, h("div", { class: "card card-pad muted" },
      `Nothing missing: in ${fmtN(gaps.sessions_checked || 0)} session(s), everything the logs and counters record was retrieved.`));
  }
  const summary = Object.entries(gaps.totals).map(([k, n]) => h("span", { class: "badge danger" }, `${fmtN(n)} ${gapLabel(k, n)}`));
  // one row per session: what is missing from it, and why we know it existed
  const groups = new Map();
  for (const g of items) {
    const k = g.session_id || "";
    if (!groups.has(k)) groups.set(k, []);
    groups.get(k).push(g);
  }
  const rows = [...groups].map(([sid, gs]) => {
    const s = sid ? cur.idx.sessions.get(sid) : null;
    const listed = s && cur.idx.sessionList.includes(s);
    const go = listed ? () => { location.hash = caseHash(cur.id, "conversations", s.sid); } : null;
    const name = !sid ? h("strong", null, "Whole database")
      : listed ? h("span", null, `${s.n}. `, sessionTitleEl(s))
      : h("strong", null, "Deleted session", h("span", { class: "faint" }, " · known only from its log lines"));
    return h("tr", { class: go ? "click" : null, onclick: go },
      h("td", null, name, sid ? h("div", { class: "faint mono" }, clip(sid, 48)) : null),
      h("td", null, h("div", { class: "gap-badges" }, gs.map(g => h("span", { class: "badge danger" },
        `${fmtN(g.missing)} of ${fmtN(g.expected)} ${gapLabel(g.what, g.expected)}`)))),
      h("td", null, h("ul", { class: "gap-details" }, gs.map(g => h("li", null, g.explanation)))));
  });
  return h("div", { class: "section" }, head, h("div", { class: "card" },
    h("div", { class: "card-pad row gap-summary" }, h("strong", null, "Missing in total:"), summary),
    h("div", { class: "table-wrap" }, h("table", { class: "table gap-table" },
      h("thead", null, h("tr", null, ["Session", "Missing", "How we know, and what survives"].map(t => h("th", null, t)))),
      h("tbody", null, rows)))));
}

// User prompts the local classifier scored as intent a guarded assistant would refuse (summary.prompt_risk).
let prSel = "all";
function promptRiskCard(cur, pr) {
  const head = (sub) => h("div", { class: "section-title" }, h("h2", null, "Prompts flagged by the classifier"), h("span", { class: "muted" }, sub));
  if (pr === undefined) {
    return h("div", { class: "section" }, head("malicious-intent scoring of every prompt"),
      h("div", { class: "card card-pad muted" }, "This case was parsed by an older version that did not score prompts. Use Parse again (under Evidence) to check it."));
  }
  if (pr === null) {
    return h("div", { class: "section" }, head("malicious-intent scoring of every prompt"),
      h("div", { class: "card card-pad muted" }, "The prompt classifier was not available when this case was parsed: it needs parser\\alibitrace\\prompt_risk_transformer\\ (shared separately, not in git) and its runtime, which parser\\run_ui.ps1 installs. Add them, then use Parse again (under Evidence)."));
  }
  const sub = `${fmtN(pr.flagged_total)} of ${fmtN(pr.prompts_scanned)} distinct prompts scored ${pr.threshold} or more; a score is a lead to read in context, not a finding`;
  if (!pr.flagged?.length) return h("div", { class: "section" }, head(sub), h("div", { class: "card card-pad muted" }, "No prompt scored above the threshold."));
  if (prSel !== "all" && !pr.by_category.some(c => c.id === prSel)) prSel = "all";
  const chips = h("div", { class: "chips kw-chips" });
  const list = h("ul", { class: "kw-examples" });
  const draw = () => {
    const cats = [{ id: "all", label: "All", count: pr.flagged_total }, ...pr.by_category];
    chips.replaceChildren(...cats.map(c => h("button", { class: "chip kw-flag", type: "button", "aria-pressed": String(c.id === prSel),
      onclick: () => { prSel = c.id; draw(); } }, c.label, h("span", { class: "n" }, fmtN(c.count)))));
    list.replaceChildren(...pr.flagged.filter(f => prSel === "all" || f.category === prSel).map(f => prRow(cur, f)));
  };
  draw();
  const m = pr.model || {};
  return h("div", { class: "section" }, head(sub), h("div", { class: "card card-pad" }, chips, list,
    pr.flagged_total > pr.flagged.length ? h("p", { class: "help" }, `Showing the ${fmtN(pr.flagged.length)} highest scores of ${fmtN(pr.flagged_total)}.`) : null,
    h("p", { class: "help" }, `Model ${m.name || "?"} ${m.version || ""}, trained ${m.trained_utc ? fmtTs(m.trained_utc) : "?"}: ${m.algorithm || ""}. Categories follow ${m.taxonomy || "a usage policy"}.`)));
}

function prRow(cur, f) {
  let r = cur.idx.byId.get(f.record_id);
  if (r?._finalId) r = cur.idx.byId.get(r._finalId) || r;
  const s = f.session_id ? cur.idx.sessions.get(f.session_id) : null;
  const listed = s && cur.idx.sessionList.includes(s);
  const open = () => { if (!r) return; if (listed) showInConversation(r); else openDrawer(r); };
  const sev = f.severity === "high" ? "danger" : f.severity === "medium" ? "warn" : "outline";
  const sevTitle = { high: "high: very likely malicious", medium: "medium: more likely malicious than not", low: "low: a possible lead, read it in context" }[f.severity] || "";
  return h("li", { class: r ? "click" : null, onclick: open, title: r ? (listed ? "Show it in the conversation" : "Show the record") : null },
    h("div", { class: "kw-ex-head" },
      h("span", { class: `badge ${sev}`, title: `probability the prompt is malicious; ${sevTitle}` }, `${Math.round(f.score * 100)}% ${f.severity}`),
      h("span", { class: "badge outline" }, f.category_label),
      listed ? h("span", null, `${s.n}. `, sessionTitleEl(s)) : h("span", { class: "faint mono" }, f.session_id ? clip(f.session_id, 40) : "no session"),
      f.provenance && f.provenance !== "intact" ? provBadge(f) : null,
      h("span", { class: "faint" }, f.timestamp_utc ? fmtTs(f.timestamp_utc) : "no time"),
      f.copies > 1 ? h("span", { class: "badge outline", title: "the same prompt text in other records (recovered copies, or typed again); scored once" }, `${f.copies} copies`) : null,
      f.app_notes_removed ? h("span", { class: "badge outline", title: "text the agent framework added to the prompt (such as Hermes's [System: ...] notes) was removed before scoring" }, "app note removed") : null,
      f.context?.length && f.flagged_without_context === false ? h("span", { class: "badge outline",
        title: `on its own this prompt scores ${Math.round(f.score_without_context * 100)}%; it was flagged as a follow-up to the earlier prompts shown below` }, "flagged in context") : null),
    h("div", { class: "kw-snippet" }, f.text),
    f.context?.length ? h("ul", { class: "faint pr-context", title: "the user's previous prompts in this session, read with this one" },
      [...f.context].reverse().map(c => h("li", null, "Earlier: ", c))) : null,
    f.evidence_terms?.length ? h("div", { class: "faint" }, "Weighed most: ", f.evidence_terms.join(", ")) : null,
    f.other_copies?.length ? h("ul", { class: "faint pr-copies" }, f.other_copies.map(o => prCopy(cur, o))) : null);
}

function prCopy(cur, o) {
  let r = cur.idx.byId.get(o.record_id);
  if (r?._finalId) r = cur.idx.byId.get(r._finalId) || r;
  const s = o.session_id ? cur.idx.sessions.get(o.session_id) : null;
  const listed = s && cur.idx.sessionList.includes(s);
  return h("li", { class: r ? "click" : null, title: r ? "Show this copy" : null,
    onclick: (ev) => { ev.stopPropagation(); if (!r) return; if (listed) showInConversation(r); else openDrawer(r); } },
    "Also: ", listed ? h("span", null, `${s.n}. `, sessionTitleEl(s)) : h("span", { class: "mono" }, o.session_id ? clip(o.session_id, 40) : "no session"),
    o.provenance && o.provenance !== "intact" ? [" ", provBadge(o)] : null,
    " ", o.timestamp_utc ? fmtTs(o.timestamp_utc) : "no time");
}

// Terms of interest across every chat (summary.keywords): URLs, IPs, attack terms, risky commands...
const KW_WHERE_ORDER = ["prompt", "reply", "thinking", "action", "tool output"];
let kwSel = null;
function keywordsCard(cur, kw) {
  const head = (sub) => h("div", { class: "section-title" }, h("h2", null, "Keywords across all chats"), h("span", { class: "muted" }, sub));
  if (!kw) {
    return h("div", { class: "section" }, head("URLs, attack terms, risky commands and other leads"),
      h("div", { class: "card card-pad muted" }, "This case was parsed by an older version that did not look for keywords. Use Parse again (under Evidence) to check it."));
  }
  const cats = (kw.categories || []).filter(c => c.items?.length);
  const sub = `found in ${fmtN(kw.texts_scanned)} prompts, replies, thinking, tool calls and tool outputs; a match is a lead to read in context`;
  if (!cats.length) return h("div", { class: "section" }, head(sub), h("div", { class: "card card-pad muted" }, "No URLs, IP addresses or terms of interest were found in the chats."));
  if (!cats.some(c => c.id === kwSel)) kwSel = (cats.find(c => c.id !== "prompt_words") || cats[0]).id;

  const list = h("div", { class: "kw-list" });
  const chips = h("div", { class: "chips kw-chips" });
  const draw = () => {
    chips.replaceChildren(...cats.map(c => h("button", { class: `chip${c.id === "prompt_words" ? "" : " kw-flag"}`, type: "button", "aria-pressed": String(c.id === kwSel),
      onclick: () => { kwSel = c.id; draw(); } }, c.label, h("span", { class: "n" }, fmtN(c.distinct)))));
    const cat = cats.find(c => c.id === kwSel);
    list.replaceChildren(...cat.items.map(it => kwRow(cur, cat, it)));
    if (cat.distinct > cat.items.length) list.append(h("p", { class: "help" }, `Showing the ${fmtN(cat.items.length)} most frequent of ${fmtN(cat.distinct)}.`));
  };
  draw();
  return h("div", { class: "section" }, head(sub), h("div", { class: "card card-pad" }, chips, list));
}

function kwRow(cur, cat, it) {
  const where = KW_WHERE_ORDER.filter(w => it.where?.[w]).map(w => h("span", { class: "badge outline" }, `${fmtN(it.where[w])} ${w}${it.where[w] > 1 && w !== "thinking" && w !== "tool output" ? "s" : ""}`));
  const when = it.first_utc ? (it.first_utc === it.last_utc ? fmtTs(it.first_utc) : `${fmtTs(it.first_utc)} → ${fmtTs(it.last_utc)}`) : "";
  const showVariants = it.variants?.length && !(it.variants.length === 1 && it.variants[0] === it.term);
  return h("details", { class: "fold kw-item" },
    h("summary", null,
      h("span", { class: `kw-term ${cat.id === "prompt_words" ? "" : "mono"}` }, it.term),
      h("span", { class: "kw-count" }, `${fmtN(it.records)} ${it.records === 1 ? "record" : "records"} · ${fmtN(it.sessions.length)} ${it.sessions.length === 1 ? "session" : "sessions"}`),
      h("span", { class: "kw-where" }, where),
      h("span", { class: "faint kw-when" }, when)),
    h("div", { class: "fold-body" },
      showVariants ? h("div", { class: "kw-variants" }, h("div", { class: "faint" }, cat.id === "urls" ? "Addresses seen" : cat.id === "wallets" ? "Type" : "As written"),
        h("ul", null, it.variants.map(v => h("li", { class: "mono" }, v)))) : null,
      h("ul", { class: "kw-examples" }, it.examples.map(e => kwExample(cur, e))),
      it.records > it.examples.length ? h("p", { class: "help" }, `Showing ${fmtN(it.examples.length)} of ${fmtN(it.records)} records. Search for it on the Timeline tab to see them all.`) : null,
      h("button", { class: "btn small", type: "button", onclick: () => { state.tl = { ...state.tl, q: it.term, sel: null }; location.hash = caseHash(cur.id, "timeline"); } }, "Find on the timeline")));
}

function kwExample(cur, e) {
  let r = cur.idx.byId.get(e.record_id);
  if (r?._finalId) r = cur.idx.byId.get(r._finalId) || r;
  const s = e.session_id ? cur.idx.sessions.get(e.session_id) : null;
  const listed = s && cur.idx.sessionList.includes(s);
  const open = () => { if (!r) return; if (listed) showInConversation(r); else openDrawer(r); };
  return h("li", { class: r ? "click" : null, onclick: open, title: r ? (listed ? "Show it in the conversation" : "Show the record") : null },
    h("div", { class: "kw-ex-head" }, h("span", { class: "badge outline" }, e.where),
      listed ? h("span", null, `${s.n}. `, sessionTitleEl(s)) : h("span", { class: "faint mono" }, e.session_id ? clip(e.session_id, 40) : "no session"),
      e.provenance && e.provenance !== "intact" ? provBadge(e) : null,
      h("span", { class: "faint" }, e.timestamp_utc ? fmtTs(e.timestamp_utc) : "no time")),
    h("div", { class: "kw-snippet" }, e.before, h("mark", null, e.match), e.after));
}

// What each model name really is: the weights behind it, from manifests and Ollama's load log.
function modelsCard(models) {
  const head = h("div", { class: "section-title" }, h("h2", null, "Models"),
    h("span", { class: "muted" }, "what each model name actually is, from Ollama's manifests and the metadata it logs when it loads a model"));
  if (!models) {
    return h("div", { class: "section" }, head, h("div", { class: "card card-pad muted" },
      "This case was parsed by an older version that did not identify models. Use Parse again (under Evidence) to check it."));
  }
  const used = models.filter(m => m.used_by?.records || m.name);
  if (!used.length) return h("div", { class: "section" }, head, h("div", { class: "card card-pad muted" }, "No model names were found in this collection."));
  const rows = used.map(m => h("tr", null,
    h("td", null, h("strong", { class: "mono" }, m.display_name || "(no name)"),
      m.custom ? h("div", null, h("span", { class: "badge warn" }, "custom model")) : null),
    h("td", null, m.identified_as ? h("strong", null, m.identified_as) : h("span", { class: "faint" }, "not identified"),
      m.parameters ? h("div", { class: "faint" }, `${m.parameters} parameters${m.architecture ? ` · ${m.architecture} architecture` : ""}`) : null,
      m.basis === "time" ? h("div", null, h("span", { class: "badge outline" }, "inferred from load times")) : null),
    h("td", null, m.custom && m.base_model ? h("span", { class: "mono" }, m.base_model) : h("span", { class: "faint" }, "–"),
      m.custom && m.system_prompt ? h("div", { class: "faint" }, "with its own system prompt") : null),
    h("td", { class: "nowrap" }, `${fmtN(m.used_by?.sessions || 0)} sessions`, h("div", { class: "faint" }, `${fmtN(m.used_by?.records || 0)} records`)),
    h("td", null, m.evidence?.length ? h("ul", { class: "gap-details" }, m.evidence.map(e => h("li", null, e)))
      : h("span", { class: "faint" }, "no manifest or load log for this name"))));
  return h("div", { class: "section" }, head, h("div", { class: "card" }, h("div", { class: "table-wrap" }, h("table", { class: "table gap-table" },
    h("thead", null, h("tr", null, ["Name in the evidence", "Actually", "Built on", "Used in", "How we know"].map(t => h("th", null, t)))),
    h("tbody", null, rows)))));
}
