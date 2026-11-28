"use strict";
/* AlibiTrace UI / Sessions tab. Loaded as a classic script; shares globals with the other files (see index.html for order). */

// ---------------------------------------------------------------- sessions
function renderSessions(body, sid) {
  const idx = state.cur.idx;
  if (!idx.sessionList.length) {
    body.append(h("div", { class: "card empty" }, "No agent sessions were found in this collection."));
    return;
  }
  const sess = idx.sessions.get(sid) || idx.sessionList[0];
  const list = h("nav", { class: "card session-list", "aria-label": "Sessions" }, idx.sessionList.map(s =>
    h("button", {
      class: "session-item", type: "button", "aria-current": String(s === sess),
      onclick: () => { location.hash = caseHash(state.cur.id, "sessions", s.sid); },
    },
      h("div", { class: "t" }, sessionTitleEl(s, "span")),
      h("div", { class: "s" },
        h("span", null, s.start != null ? fmtTs(new Date(s.start).toISOString()) : "no time"),
        badge("accent", sessionAgent(s)),
        badge("outline", channelLabel(s.rec?.channel || s.items[0]?.channel)),
        h("span", null, `${fmtN(s.msgs)} msgs · ${fmtN(s.calls)} actions`),
        s.rec?.extra?.session_kind === "sub-session" ? badge("outline", "sub-session") : null,
        s.notIntact ? h("span", { class: "badge rec" }, "recovered") : null))));
  const main = h("div");
  body.append(h("div", { class: "sessions-view" }, list, main));
  renderTranscript(main, sess);
}

// The page is rebuilt on every session click: put the list back where it was, and if the selected
// session is out of view (opened from the overview or a link), bring it into view.
function restoreSessionList(body) {
  const list = $(".session-list", body);
  if (!list) return;
  list.scrollTop = state.sess.listTop || 0;
  const item = $('.session-item[aria-current="true"]', list);
  if (!item) return;
  const a = item.getBoundingClientRect(), b = list.getBoundingClientRect();
  if (a.top < b.top || a.bottom > b.bottom) list.scrollTop += a.top - b.top - (b.height - a.height) / 2;
}

function renderTranscript(main, s) {
  const o = state.sess;
  const target = state.pendingScroll && state.cur.idx.byId.get(state.pendingScroll);
  if (target && !["message", "tool_call", "tool_result", "file_operation"].includes(target.artifact_type)) o.logs = true;
  if (target) o.q = "";
  const toolbar = h("div", { class: "card sessions-tools" });
  const search = h("input", { class: "input", type: "search", placeholder: "Find in this session", value: o.q, "aria-label": "Find in this session" });
  // how many records each option acts on; an option with none is disabled and says so
  const idx = state.cur.idx;
  const live = s.items.filter(r => o.replays || !isReplay(r));
  const counts = {
    thinking: live.filter(r => r.artifact_type === "message" && thinkingOf(r)).length,
    outputs: live.filter(r => r.artifact_type === "tool_call" && r.tool_call_id && idx.results.get(key(r.session_id, r.tool_call_id))).length,
    logs: live.filter(r => !["message", "tool_call", "tool_result", "file_operation"].includes(r.artifact_type)).length,
  };
  const opt = (k, label) => {
    const n = counts[k];
    const cb = h("input", { type: "checkbox", checked: (n && o[k]) || null, disabled: n === 0 || null });
    cb.addEventListener("change", () => { o[k] = cb.checked; draw(); });
    return h("label", { class: "check" + (n === 0 ? " disabled" : ""), title: n === 0 ? `No ${label.toLowerCase().replace(/^(expand|show) /, "")} in this session` : null },
      cb, n === 0 ? `${label} (none in this session)` : `${label} (${fmtN(n)})`);
  };
  toolbar.append(search, opt("thinking", "Expand thinking"), opt("outputs", "Expand outputs"), opt("logs", "Show log and system events"),
    s.replays ? opt("replays", `Show ${fmtN(s.replays)} compaction copies`) : "",
    h("span", { class: "spacer" }), h("span", { class: "faint" }, `Times in ${tzLabel()}`));
  const content = h("div");
  main.append(sessionCard(s), toolbar, content);
  let timer;
  search.addEventListener("input", () => { clearTimeout(timer); timer = setTimeout(() => { o.q = search.value; draw(); }, 200); });

  function draw() {
    const target = state.pendingScroll;
    content.replaceChildren(transcript(s));
    if (target) {
      state.pendingScroll = null;
      requestAnimationFrame(() => {
        const el = document.getElementById("rec-" + target);
        if (!el) return;
        el.closest("details")?.setAttribute("open", "");
        const item = el.classList.contains("item") ? el : el.closest(".item") || el;
        item.scrollIntoView({ block: "center" });
        item.classList.add("flash");
      });
    }
  }
  draw();
}

// ---------------------------------------------------------------- what is lost: counts and field values, no prose
// the session card's fields that come from the app's own session row
const ROW_FIELDS = [
  ["Ended", x => x.ended_utc || x.end_reason], ["Model", (x, r) => r.model], ["Model server", x => x.billing_base_url],
  ["Tokens", x => x.input_tokens != null], ["Working directory", x => x.cwd], ["Profile", x => x.profile_name],
  ["Project", x => x.project_name], ["Reasoning level", x => x.reasoning_level], ["System prompt", x => x.system_prompt_hash],
];
// The fields this app is known to store: those on any of its session rows in this case.
function storedFields(app) {
  const rows = state.cur.idx.sessionList.map(s => s.rec).filter(r => r?.app === app);
  return ROW_FIELDS.filter(([, has]) => rows.some(r => has(r.extra || {}, r))).map(([name]) => name);
}
const lostValue = () => h("span", { class: "lost" }, "not recovered");

const SURVIVAL = [
  ["intact", "intact", p => p === "intact"],
  ["rec", "recovered", p => p.startsWith("recovered")],
  ["carved", "carved", p => p.startsWith("carved")],
  ["log", "log only", p => p === "log_only"],
];
// where in the evidence a record was read from
function recordPlace(r) {
  return [(r.source_original_path || r.source_file || "").split(/[\\/]/).pop(),
    r.sqlite_table ? `${r.sqlite_table}${r.sqlite_rowid != null ? ` row ${r.sqlite_rowid}` : ""}` : null,
    r.sqlite_page != null ? `page ${r.sqlite_page}` : null,
    r.wal_frame != null ? `WAL frame ${r.wal_frame}` : null,
    r.source_offset != null ? `offset ${r.source_offset}` : null].filter(Boolean).join(" · ");
}
function recordRows(records, limit = 200) {
  const list = h("ul", { class: "ev-records" });
  const draw = n => list.replaceChildren(...records.slice(0, n).map(r => h("li", null,
    h("span", { class: "time" }, fmtTs(r.timestamp_utc)),
    h("button", { class: "linkish", type: "button", onclick: () => openDrawer(r) }, summarize(r, 90)),
    provBadge(r, true),
    h("span", { class: "faint" }, recordPlace(r)))),
    ...(records.length > n ? [h("li", null, h("button", { class: "btn tiny", type: "button", onclick: () => draw(records.length) }, `Show all ${fmtN(records.length)}`))] : []));
  draw(limit);
  return list;
}

/* How much of the session survived (one bar), what is missing (found of expected) and, on click, the records
   behind either. Every button opens the one panel below; button() also serves the badge in the card's heading. */
function sessionEvidence(s, gaps) {
  const counts = SURVIVAL.map(([cls, label, is]) => ({ cls, label, n: s.items.filter(r => is(r.provenance || "")).length }));
  const panel = h("div", { class: "ev-panel", hidden: true });
  const buttons = [];
  let openKey = null;
  const show = (k, build) => {
    openKey = openKey === k ? null : k;
    panel.hidden = !openKey;
    panel.replaceChildren(...(openKey ? build() : []));
    for (const [key, b] of buttons) b.setAttribute("aria-expanded", String(key === openKey));
  };
  const button = (k, attrs, build, ...kids) => {
    const b = h("button", { type: "button", "aria-expanded": "false", ...attrs }, ...kids);
    b.addEventListener("click", () => show(k, build));
    buttons.push([k, b]);
    return b;
  };
  const allRecords = () => [
    h("div", { class: "faint" }, `${fmtN(s.items.length)} records name this session`,
      // LM Studio: entries tied to each other that no session row, current or recovered, points to
      s.items.some(r => r.extra?.chain_status === "unlinked_chain") ? " · linked by previous-entry pointers; no session row points to them" : ""),
    recordRows(s.items),
  ];
  const bar = h("span", { class: "ev-bar", "aria-hidden": "true" }, counts.filter(c => c.n).map(c => {
    const part = h("i", { class: c.cls });
    part.style.flexGrow = c.n;
    return part;
  }));
  const summary = counts.filter(c => c.n || c.cls === "intact").map(c => `${fmtN(c.n)} ${c.label}`).join(" · ");
  const rows = [h("dt", null, "Evidence"),
    h("dd", null, button("all", { class: "ev-line", title: "Show these records" }, allRecords, bar, h("span", null, summary)))];
  if (gaps.length) {
    rows.push(h("dt", null, "Missing"), h("dd", { class: "ev-missing" }, gaps.map((g, i) => {
      const name = gapLabel(g.what, g.expected);
      const text = [h("b", null, name.charAt(0).toUpperCase() + name.slice(1)), ` ${fmtN(g.found)} of ${fmtN(g.expected)} found`,
        g.partial ? h("span", { class: "faint" }, ` · ${fmtN(g.partial)} partly in the log`) : null];
      const behind = (g.record_ids || []).map(id => state.cur.idx.byId.get(id)).filter(Boolean);
      if (!behind.length) return h("span", { class: "ev-gap", title: `Counted from ${g.expected_from}` }, text);
      return button(`gap${i}`, { class: "ev-gap", title: `Counted from ${g.expected_from}. Show the records behind this count.` },
        // the parser keeps at most 50 record ids per count
        () => [h("div", { class: "faint" }, `Counted from ${g.expected_from}`, g.record_ids.length === 50 ? " · first 50 records" : ""), recordRows(behind)], text);
    })));
  }
  return { el: h("div", { class: "ev" }, h("dl", { class: "kv" }, rows), panel),
    badge: (attrs, text) => button("all", attrs, allRecords, text) };
}

function sessionCard(s) {
  const r = s.rec;
  const x = r?.extra || {};
  const idx = state.cur.idx;
  const card = h("div", { class: "card session-card" });
  const gaps = gapsFor(s.sid);
  const ev = !r || gaps.length ? sessionEvidence(s, gaps) : null;
  card.append(h("div", { class: "row" },
    sessionTitleEl(s, "h2"),
    r ? provBadge(r) : ev.badge({ class: "badge rec ev-badge", title: "Show the records this session was rebuilt from" }, "No session row ▸"),
    h("span", { class: "spacer" }), r ? inspectBtn(r) : null));
  const kv = [];
  // without a session row, a field the app stores there and nothing else supplies is marked as lost
  const stored = r ? [] : storedFields(s.items[0]?.app);
  const pair = (k, v) => {
    if (v == null || v === "") v = stored.includes(k) ? lostValue() : null;
    if (v != null) kv.push(h("dt", null, k), h("dd", null, v));
  };
  pair("Agent", sessionAgent(s));
  pair("Session ID", h("span", { class: "mono" }, s.sid));
  pair("Channel", [channelLabel(r?.channel || s.items[0]?.channel), x.display_name ? ` · ${x.display_name}` : "", x.user_id ? ` (user ${x.user_id})` : ""].join(""));
  pair("Started", r?.timestamp_utc ? fmtTs(r.timestamp_utc)
    : s.first != null ? [fmtTs(new Date(s.first).toISOString()), h("span", { class: "faint" }, " from first record")]
    : r ? null : lostValue());
  pair("Ended", x.ended_utc ? `${fmtTs(x.ended_utc)}${x.end_reason ? ` (${x.end_reason})` : ""}` : x.end_reason || null);
  pair("Model", modelEl(r?.model || s.items.find(i => i.model)?.model));
  pair("Model server", x.billing_base_url ? h("span", { class: "mono" }, x.billing_base_url) : null);
  const firstPrompt = s.items.find(i => i.artifact_type === "message" && i.role === "user" && i.content && !i.extra?.synthetic)
    || s.items.find(i => i.artifact_type === "message" && i.role === "user" && i.content);
  pair("First prompt", firstPrompt ? h("button", { class: "linkish", type: "button", onclick: () => showInSession(firstPrompt) }, clip(oneLine(firstPrompt.content), 200)) : null);
  pair("Activity", `${fmtN(s.prompts)} prompts, ${fmtN(s.msgs)} messages, ${fmtN(s.calls)} actions${x.api_call_count != null ? `, ${fmtN(x.api_call_count)} model calls` : ""}`);
  pair("Tokens", x.input_tokens != null ? `${fmtN(x.input_tokens)} in, ${fmtN(x.output_tokens)} out` : null);
  pair("Working directory", x.cwd ? h("span", { class: "mono" }, x.cwd) : null);
  pair("Profile", x.profile_name);
  pair("Project", x.project_name);
  pair("Reasoning level", x.reasoning_level);
  if (x.parent_session_id) pair("Parent session", sessionLink(x.parent_session_id));
  if (x.sub_session_ids?.length) pair("Sub-sessions", h("span", { class: "links" }, x.sub_session_ids.map(sessionLink)));
  if (stored.includes("System prompt")) pair("System prompt", null);     // shown below the card when there is one
  // no session row of this app anywhere in the case, so which fields it stores is not known
  if (!r && !stored.length) pair("Session details", lostValue());
  if (s.replays) pair("Compaction copies", `${fmtN(s.replays)} entries ${appName(r?.app)} re-inserted when it compacted the chat (hidden unless "Show compaction copies" is ticked)`);
  card.append(h("dl", { class: "kv" }, kv));
  if (ev) card.append(ev.el);
  const sp = x.system_prompt_hash ? idx.prompts.get(x.system_prompt_hash) : null;
  if (sp) {
    card.append(h("div", { class: "sysprompt" }, fold(
      [h("span", null, "System prompt"), h("span", { class: "faint" }, `${fmtN(sp.content?.length)} chars · the standing instructions the agent ran under in this session`)],
      [longText(sp.content, "out", 20000), h("div", { class: "row more" }, inspectBtn(sp))])));
  } else if (x.system_prompt_hash) {
    card.append(h("p", { class: "help" }, `System prompt ${x.system_prompt_hash.slice(0, 12)}… is referenced but was not found in the collection.`));
  }
  return card;
}

// Open the Sessions tab at one record (from the overview, the record drawer or a session card).
function showInSession(r) {
  state.pendingScroll = r.record_id;
  closeDrawer();
  const h2 = caseHash(state.cur.id, "sessions", r.session_id);
  if (location.hash === h2) render(); else location.hash = h2;
}

// A button that opens another session of this case (parent or sub-session).
function sessionLink(sid) {
  const t = state.cur.idx.sessions.get(sid);
  if (!t) return h("span", { class: "mono faint" }, sid);
  return h("button", { class: "linkish", type: "button", onclick: () => { location.hash = caseHash(state.cur.id, "sessions", sid); } },
    `${t.n ?? "?"}. ${clip(sessionTitle(t), 60)}`);
}

function matches(r, q) {
  if (!q) return true;
  q = q.toLowerCase();
  return [r.content, r.tool_name, r.tool_args, r.tool_result, thinkingOf(r)]
    .some(v => v && String(v).toLowerCase().includes(q));
}

function transcript(s) {
  const o = state.sess, idx = state.cur.idx;
  const frag = h("div");
  const paired = new Set();
  for (const r of s.items) {
    if (r.artifact_type === "tool_call" && r.tool_call_id) {
      const res = idx.results.get(key(r.session_id, r.tool_call_id));
      if (res) paired.add(res.record_id);
    }
  }
  let turn = null, n = 0, shown = 0;
  const startTurn = (r, label) => {
    n++;
    turn = h("section", { class: "turn" });
    const agent = r && (r.extra?.synthetic || (r.channel || "").startsWith("fork:"));
    turn.append(h("div", { class: "turn-head" },
      h("span", null, label || (agent ? `Turn ${n} · started by the agent` : `Turn ${n}`)),
      r?.timestamp_utc ? h("span", null, fmtTs(r.timestamp_utc)) : null));
    frag.append(turn);
  };
  for (const r of s.items) {
    const t = r.artifact_type;
    if (isReplay(r) && !o.replays) continue;
    if (t === "message" && r.role === "user") startTurn(r);
    if (paired.has(r.record_id) || t === "file_operation") continue;
    const isChat = t === "message" || t === "tool_call" || t === "tool_result";
    if (!isChat && !o.logs) continue;
    if (t === "message" && !r.content && !thinkingOf(r) && !o.logs) continue;
    if (o.q && !matches(r, o.q) && !(t === "tool_call" && matches(idx.results.get(key(r.session_id, r.tool_call_id)) || {}, o.q))) continue;
    if (!turn) startTurn(null, "Before the first prompt");
    turn.append(t === "message" ? messageItem(r) : t === "tool_call" ? callItem(r) : t === "tool_result" ? orphanResult(r) : eventItem(r));
    shown++;
  }
  frag.querySelectorAll(".turn").forEach(sec => { if (sec.children.length === 1) sec.remove(); });
  if (!shown) frag.append(h("div", { class: "card empty" }, o.q ? `Nothing in this session matches “${o.q}”.` : "No messages were recovered for this session."));
  return frag;
}

function thinkingBlock(text) {
  const first = oneLine(text).slice(0, 220);
  return h("details", { class: "fold thinking", open: state.sess.thinking },
    h("summary", null, h("span", null, "Thinking"), h("span", { class: "think-preview" }, first), h("span", { class: "faint" }, `${fmtN(text.length)} chars`)),
    h("div", { class: "fold-body" }, text));
}

function messageItem(r) {
  const role = r.role || "unknown";
  const who = { user: "User", assistant: "Assistant", system: "System", session_meta: "Session marker" }[role] || role;
  const el = h("article", { class: `item msg role-${role}${r.provenance !== "intact" ? " not-intact" : ""}`, id: "rec-" + r.record_id });
  el.append(h("div", { class: "item-head" },
    h("span", { class: "who" }, who),
    h("span", { class: "time" }, fmtTs(r.timestamp_utc, false)),
    isReplay(r) ? h("span", { class: "badge outline", title: "Copy re-inserted by LM Studio when it compacted the chat" }, "compaction copy") : null,
    r.extra?.synthetic && !isReplay(r) ? h("span", { class: "badge warn", title: r.extra.synthetic_reason || String(r.extra.synthetic) }, `Injected by ${appName(r.app)}, not typed`) : null,
    (r.channel || "").startsWith("fork:") ? h("span", { class: "badge outline" }, r.channel.slice(5)) : null,
    provBadge(r),
    r._versions?.length ? (growsOverVersions(r)
      ? h("span", { class: "badge outline", title: "Saved repeatedly while being written; earlier copies are in the replay below" }, `final of ${fmtN(r._versions.length + 1)} saved versions`)
      : h("span", { class: "badge outline", title: r._versions.map(v => (PROV[v.provenance] || [v.provenance])[0] + (v.sqlite_rowid != null ? ` (row ${v.sqlite_rowid})` : "")).join(", ") },
        `also found as ${fmtN(r._versions.length)} ${r._versions.every(v => v.provenance !== "intact") ? "deleted " : ""}cop${r._versions.length === 1 ? "y" : "ies"}`)) : null,
    r.content_truncated ? h("span", { class: "badge", title: r.notes || "Only part of the text survives" }, "Truncated") : null,
    h("span", { class: "actions" }, inspectBtn(r))));
  if (thinkingOf(r)) el.append(thinkingBlock(thinkingOf(r)));
  if (r._versions?.length && growsOverVersions(r)) el.append(replayBlock(r));
  if (r.content) {
    if (role === "assistant") {
      const rendered = markdown(r.content);
      const raw = h("div", { class: "text", hidden: true }, r.content);
      const toggle = h("button", { class: "btn tiny ghost", type: "button" }, "Raw text");
      toggle.addEventListener("click", () => {
        raw.hidden = !raw.hidden; rendered.hidden = !raw.hidden;
        toggle.textContent = raw.hidden ? "Raw text" : "Formatted";
      });
      el.querySelector(".actions").prepend(toggle);
      el.append(rendered, raw);
    } else {
      el.append(h("div", { class: "text" }, r.content));
    }
  } else if (!thinkingOf(r)) {
    el.append(h("div", { class: "faint" }, "(no text)"));
  }
  return el;
}

const PAYLOAD_ARGS = new Set(["content", "contents", "file_text", "text", "new_string", "old_string",
  "new_str", "old_str", "new_text", "old_text", "patch", "diff", "body", "code", "script", "input", "data"]);

function argsView(r) {
  const p = argPrimary(r.tool_name, r.tool_args);
  const out = [];
  if (!p.a) {
    if (p.text) out.push(longText(p.text, "code"));
    return out;
  }
  if (p.key) {
    out.push(h("div", { class: "arg-label" }, p.key));
    out.push(longText(p.text, p.key === "command" ? "code cmd" : "code", 8000));
  }
  const others = Object.entries(p.a).filter(([k]) => k !== p.key);
  // Text the tool writes or substitutes gets its own block, so it is not lost
  // among short options.
  const payload = others.filter(([k, v]) => typeof v === "string" && v && PAYLOAD_ARGS.has(k));
  for (const [k, v] of payload) {
    out.push(h("div", { class: "arg-label" }, k));
    out.push(longText(v, "code payload", 8000));
  }
  const rest = others.filter(e => !payload.includes(e));
  if (rest.length) {
    out.push(h("dl", { class: "arg-list" }, rest.flatMap(([k, v]) => [
      h("dt", null, k), h("dd", null, clip(typeof v === "string" ? v : JSON.stringify(v), 600))])));
  }
  return out;
}

function resultView(text) {
  const j = parseJSON(text);
  if (j && typeof j === "object" && !Array.isArray(j)) {
    const k = ["output", "stdout", "content", "result", "text", "error"].find(x => typeof j[x] === "string" && j[x]);
    if (k) {
      const meta = Object.entries(j).filter(([x, v]) => x !== k && v != null && typeof v !== "object");
      return [
        meta.length ? h("dl", { class: "arg-list" }, meta.flatMap(([x, v]) => [h("dt", null, x), h("dd", null, clip(String(v), 300))])) : null,
        longText(j[k]),
      ];
    }
    return [longText(JSON.stringify(j, null, 2))];
  }
  return [longText(text)];
}

function callItem(r) {
  const idx = state.cur.idx;
  const res = r.tool_call_id ? idx.results.get(key(r.session_id, r.tool_call_id)) : null;
  const ops = idx.fileOps.get(r.tool_call_id ? key(r.session_id, r.tool_call_id) : "record:" + r.record_id) || [];
  const status = res?.tool_status || r.tool_status;
  const el = h("article", { class: `item call${r.provenance !== "intact" ? " not-intact" : ""}`, id: "rec-" + r.record_id });
  el.append(h("div", { class: "item-head" },
    h("span", { class: "who" }, "Action"),
    h("span", { class: "badge tool" }, r.tool_name || "unknown tool"),
    h("span", { class: "time" }, fmtTs(r.timestamp_utc, false)),
    attrBadge(r), extBadge(r), provBadge(r),
    r.extra?.duration_s != null ? h("span", { class: "faint" }, fmtDuration(r.extra.duration_s)) : null,
    r._n != null ? h("span", { class: "faint" }, `#${r._n}`) : h("span", { class: "badge outline" }, "compaction copy"),
    h("span", { class: "actions" }, inspectBtn(r))));
  el.append(...argsView(r));
  if (ops.length) el.append(diskChecks(ops, recordLink));
  const xc = execChecks(r);
  if (xc) el.append(xc);
  if (r.attribution === "autonomous" && r.proximate_trigger_id) {
    const trig = idx.byId.get(r.proximate_trigger_id);
    el.append(h("div", { class: "why" }, "Chosen after reading:", recordLink(r.proximate_trigger_id, trig ? summarize(trig, 100) : null)));
  }
  if (res) {
    el.append(fold([
      h("span", null, "Output"),
      status ? h("span", { class: `badge ${status === "error" || status === "failed" ? "danger" : "ok"}` }, status) : null,
      h("span", { class: "faint" }, `${fmtN((res.tool_result || "").length)} chars · ${fmtTs(res.timestamp_utc, false)}`),
      provBadge(res),
    ], [h("div", { id: "rec-" + res.record_id }), ...resultView(res.tool_result), h("div", { class: "row more" }, inspectBtn(res))], { open: state.sess.outputs, cls: "result" }));
  } else {
    el.append(h("div", { class: "help" }, r.provenance === "log_only"
      ? "Known only from the agent log: the arguments and output were not stored."
      : "No stored output for this call."));
  }
  return el;
}

function orphanResult(r) {
  const el = h("article", { class: "item orphan-result", id: "rec-" + r.record_id });
  el.append(h("div", { class: "item-head" },
    h("span", { class: "who" }, "Tool output"), h("span", { class: "badge tool" }, r.tool_name || "?"),
    h("span", { class: "time" }, fmtTs(r.timestamp_utc, false)), provBadge(r),
    h("span", { class: "faint" }, "the call that produced it was not found"),
    h("span", { class: "actions" }, inspectBtn(r))));
  el.append(...resultView(r.tool_result));
  return el;
}

function eventItem(r) {
  return h("div", { class: "item event", id: "rec-" + r.record_id },
    h("div", { class: "item-head" },
      h("span", { class: "time" }, fmtTs(r.timestamp_utc, false)),
      h("span", { class: `type-label type-${r.artifact_type}` }, TYPE_LABEL[r.artifact_type] || r.artifact_type),
      provBadge(r),
      h("span", { class: "txt" }, clip(oneLine(r.content), 300)),
      h("span", { class: "actions" }, inspectBtn(r))));
}

// A reply recovered as many saved copies while the model was still writing: the final text is shown above;
// this folds out a replay of the copies, step by step, with each step's new words highlighted.
function replayBlock(r) {
  const steps = [...r._versions, r];
  const view = h("div", { class: "replay-view" });
  const slider = h("input", { type: "range", class: "replay-slider", min: 0, max: steps.length - 1, value: 0, "aria-label": "Saved version" });
  const label = h("span", { class: "faint replay-label" });
  const play = h("button", { class: "btn tiny", type: "button" }, "▶ Play");
  let timer = null, built = false;
  const piece = (now, before, cls) => {
    const kept = before && now.startsWith(before) ? before : "";
    return h("div", { class: `replay-text ${cls}` }, kept, h("mark", { class: "replay-new" }, now.slice(kept.length)));
  };
  const show = i => {
    const cur = steps[i], prev = steps[i - 1];
    const parts = [];
    if (thinkingOf(cur)) parts.push(h("div", { class: "arg-label" }, "Thinking"), piece(thinkingOf(cur), prev ? thinkingOf(prev) : "", "think"));
    if (cur.content) parts.push(h("div", { class: "arg-label" }, "Reply"), piece(cur.content, prev?.content || "", ""));
    view.replaceChildren(...(parts.length ? parts : [h("div", { class: "faint" }, "(nothing written yet at this point)")]));
    label.textContent = `Version ${i + 1} of ${steps.length}`
      + (cur.wal_frame != null ? ` · WAL frame ${cur.wal_frame}` : "")
      + ` · ${(PROV[cur.provenance] || [cur.provenance])[0]}` + (i === steps.length - 1 ? " · final" : "");
  };
  const stop = () => { clearInterval(timer); timer = null; play.textContent = "▶ Play"; };
  play.addEventListener("click", () => {
    if (timer) return stop();
    if (Number(slider.value) >= steps.length - 1) slider.value = 0;
    play.textContent = "❚❚ Pause";
    const delay = Math.max(30, Math.min(250, 6000 / steps.length));   // a long replay still finishes in a few seconds
    timer = setInterval(() => {
      if (!slider.isConnected) return stop();
      const next = Number(slider.value) + 1;
      if (next >= steps.length) return stop();
      slider.value = next;
      show(next);
      view.scrollTop = view.scrollHeight;   // keep the words being written in sight
    }, delay);
  });
  slider.addEventListener("input", () => { stop(); show(Number(slider.value)); });
  const body = h("div", { class: "fold-body replay" },
    h("p", { class: "help" }, "The database saved this message repeatedly while the model was still writing it, and each saved copy was recovered. ",
      "The final text is shown above; play or drag to see it being written. New words at each step are highlighted."),
    h("div", { class: "row replay-controls" }, play, slider, label), view);
  const details = h("details", { class: "fold replay-fold" },
    h("summary", null, h("span", null, "How this was written"),
      h("span", { class: "faint" }, `${fmtN(steps.length)} saved versions`)),
    body);
  details.addEventListener("toggle", () => {
    if (details.open && !built) { built = true; show(0); }
    if (!details.open) stop();
  });
  return details;
}
