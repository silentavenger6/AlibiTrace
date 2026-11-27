"use strict";
/* AlibiTrace UI / Routing, home page (upload and cases) and the case shell. Loaded as a classic script; shares globals with the other files (see index.html for order). */

// ---------------------------------------------------------------- routing
function route() {
  const parts = location.hash.replace(/^#\/?/, "").split("/").filter(Boolean).map(decodeURIComponent);
  if (parts[0] === "case" && parts[1]) return { view: "case", id: parts[1], tab: parts[2] || "overview", sub: parts[3] || null };
  return { view: "home" };
}
const caseHash = (id, tab, sub) => `#/case/${encodeURIComponent(id)}/${tab}${sub ? "/" + encodeURIComponent(sub) : ""}`;
function stopPolling() { clearTimeout(state.poll); state.poll = null; }

async function render() {
  stopPolling();
  closeDrawer();
  const r = route();
  const app = $("#app");
  // a different page or session starts at the top; re-drawing the same one (polling, filters) keeps the place,
  // and a link to one record scrolls to that record instead
  const moved = location.hash !== state.shownHash;
  state.shownHash = location.hash;
  try {
    let top = 0;
    if (r.view === "home") await renderHome(app);
    else top = await renderCase(app, r) || 0;
    if (moved && !state.pendingScroll && r.tab !== "record") window.scrollTo(0, top);
  } catch (err) {
    app.replaceChildren(h("div", { class: "page" }, h("div", { class: "card status-card" },
      h("h2", null, "Something went wrong"), h("p", { class: "muted" }, String(err.message || err)),
      h("a", { class: "btn", href: "#/" }, "All cases"))));
  }
}

const firstLine = s => String(s || "").split(/\r?\n/).find(l => l.trim()) || "";

// ---------------------------------------------------------------- home: upload + cases
function statusBadge(c) {
  switch (c.status) {
    case "ready": return h("span", { class: "badge ok" }, "Ready");
    case "parsing": return h("span", { class: "badge accent" }, h("span", { class: "spinner" }), "Parsing");
    case "queued": return h("span", { class: "badge accent" }, "Queued");
    case "failed": return h("span", { class: "badge danger" }, "Failed");
    case "unsupported": return h("span", { class: "badge warn", title: "Parsed, but no supported agent data was found" }, "No agent data");
    case "interrupted": return h("span", { class: "badge warn" }, "Interrupted");
    default: return h("span", { class: "badge" }, c.status);
  }
}

async function renderHome(app) {
  state.cur = null;
  $("#topbar-case").textContent = "";
  document.title = "AlibiTrace";
  state.cases = await getJSON("/api/cases");
  const page = h("div", { class: "page" });
  page.append(
    h("div", { class: "home-intro" },
      h("div", null,
        h("h1", null, "Cases"),
        h("p", null, "Upload a UAC collection from the machine that ran the agent. AlibiTrace parses it here, recovers deleted conversation data, and shows every prompt, thought, action and output in order.")),
    ),
    uploadPanel(),
    h("div", { class: "section" }, casesTable()),
  );
  if (state.info) page.append(h("p", { class: "faint", style: null }, `Cases are stored in ${state.info.cases_dir}`));
  app.replaceChildren(page);
  if (state.cases.some(c => c.status === "queued" || c.status === "parsing")) {
    state.poll = setTimeout(() => { if (route().view === "home") refreshCases(); }, 2000);
  }
}
async function refreshCases() {
  const wrap = $("#cases-table");
  if (!wrap) return;
  state.cases = await getJSON("/api/cases");
  wrap.replaceWith(casesTable());
  if (state.cases.some(c => c.status === "queued" || c.status === "parsing")) {
    state.poll = setTimeout(() => { if (route().view === "home") refreshCases(); }, 2000);
  }
}
function casesTable() {
  const card = h("div", { class: "card", id: "cases-table" });
  if (!state.cases.length) {
    card.append(h("div", { class: "empty" }, "No cases yet. Upload a collection above to start."));
    return card;
  }
  const rows = state.cases.map(c => {
    const res = c.result || {};
    const open = () => { location.hash = caseHash(c.id, "overview"); };
    return h("tr", { class: "click", onclick: open },
      h("td", null, h("div", { style: null }, h("strong", null, c.name)), h("div", { class: "faint mono" }, c.file)),
      h("td", null, statusBadge(c), c.status === "parsing" && c.progress ? h("div", { class: "faint", title: c.progress }, clip(c.progress, 70)) : null,
        c.status === "failed" || c.status === "unsupported" ? h("div", { class: "faint", title: c.error }, clip(firstLine(c.error), 90)) : null),
      h("td", null, res.host || h("span", { class: "faint" }, "–")),
      h("td", { class: "nowrap" }, res.sessions != null ? fmtN(res.sessions) : "–"),
      h("td", { class: "nowrap" }, res.tool_calls != null ? fmtN(res.tool_calls) : "–"),
      h("td", { class: "nowrap" }, res.records != null ? fmtN(res.records) : "–"),
      h("td", { class: "nowrap muted" }, fmtBytes(c.size)),
      h("td", { class: "nowrap muted" }, new Date(c.created_utc).toLocaleString()),
      h("td", { class: "nowrap" }, h("button", {
        class: "btn tiny danger", type: "button", disabled: c.status === "parsing" || c.status === "queued",
        onclick: e => { e.stopPropagation(); deleteCase(c); },
      }, "Delete")));
  });
  card.append(h("div", { class: "table-wrap" }, h("table", { class: "table" },
    h("thead", null, h("tr", null, ["Case", "Status", "Host", "Sessions", "Actions", "Records", "Size", "Uploaded", ""].map(t => h("th", null, t)))),
    h("tbody", null, rows))));
  return card;
}
async function deleteCase(c) {
  if (!confirm(`Delete case "${c.name}"?\n\nThis removes the uploaded evidence and the parser output from ${state.info?.cases_dir || "the cases folder"}. It cannot be undone.`)) return;
  try {
    await api(`/api/cases/${encodeURIComponent(c.id)}`, { method: "DELETE" });
    toast("Case deleted");
    if (route().view === "home") render(); else location.hash = "#/";
  } catch (err) { toast(err.message); }
}

function uploadPanel() {
  const input = h("input", { type: "file", accept: ".gz,.tgz,.tar,.zip", hidden: true });
  const zone = h("div", { class: "dropzone" },
    h("div", { class: "upload-icon", "aria-hidden": "true" }, "↑"),
    h("div", { class: "big" }, "Drop a collection here"),
    h("div", { class: "hint" }, "A UAC archive (uac-<host>-linux-<time>.tar.gz) or a zip of a collection. Keep the file name UAC gave it: AlibiTrace reads the host and collection time from it."),
    h("button", { class: "btn primary", type: "button", onclick: () => input.click() }, "Upload collection"),
    input);
  const form = h("div", { hidden: true });
  const panel = h("div", { class: "card card-pad" }, zone, form);

  const choose = file => {
    if (!file) return;
    const ok = /\.(tar\.gz|tgz|tar|zip)$/i.test(file.name);
    if (!ok) { toast("Choose a .tar.gz, .tgz, .tar or .zip collection"); return; }
    const name = h("input", { class: "input", type: "text", value: file.name.replace(/\.(tar\.gz|tgz|tar|zip)$/i, ""), "aria-label": "Case name" });
    const tz = h("input", { class: "input", type: "text", placeholder: "from the collection", "aria-label": "Time zone override" });
    const secrets = h("input", { type: "checkbox" });
    const bar = h("div");
    const go = h("button", { class: "btn primary", type: "button" }, "Upload and parse");
    const cancel = h("button", { class: "btn ghost", type: "button", onclick: () => { form.hidden = true; zone.hidden = false; input.value = ""; } }, "Cancel");
    form.replaceChildren(
      h("div", { class: "upload-file" }, h("strong", { class: "mono" }, file.name), h("span", { class: "muted" }, fmtBytes(file.size))),
      h("div", { class: "upload-form" },
        h("label", { class: "field" }, h("span", null, "Case name"), name),
        h("label", { class: "field" }, h("span", null, "Time zone (optional, e.g. Asia/Singapore or +08:00)"), tz),
        h("div", { class: "row" }, cancel, go)),
      h("div", { class: "row more" }, h("label", { class: "check" }, secrets, "Keep credentials (do not redact bot tokens and API keys)")),
      h("div", { class: "progress", hidden: true }, bar),
      h("div", { class: "muted", id: "upload-status" }));
    zone.hidden = true;
    form.hidden = false;
    go.addEventListener("click", async () => {
      go.disabled = cancel.disabled = true;
      const prog = form.querySelector(".progress");
      prog.hidden = false;
      const status = $("#upload-status", form);
      status.textContent = "Uploading…";
      try {
        const c = await uploadFile(file, { name: name.value, tz: tz.value, showSecrets: secrets.checked }, f => {
          bar.style.width = `${Math.round(f * 100)}%`;
          status.textContent = `Uploading… ${Math.round(f * 100)}%`;
        });
        status.textContent = "Uploaded. Parsing…";
        location.hash = caseHash(c.id, "overview");
      } catch (err) {
        status.textContent = "";
        toast(err.message);
        go.disabled = cancel.disabled = false;
        prog.hidden = true;
      }
    });
  };
  input.addEventListener("change", () => choose(input.files[0]));
  zone.addEventListener("dragover", e => { e.preventDefault(); zone.classList.add("over"); });
  zone.addEventListener("dragleave", () => zone.classList.remove("over"));
  zone.addEventListener("drop", e => { e.preventDefault(); zone.classList.remove("over"); choose(e.dataTransfer.files[0]); });
  return panel;
}

// ---------------------------------------------------------------- case shell
async function loadCase(id) {
  if (state.cur?.id !== id) {
    state.ov = null;
    state.conv.q = "";
    state.conv.listTop = 0;
  }
  const data = await getJSON(`/api/cases/${encodeURIComponent(id)}`);
  const cur = state.cur && state.cur.id === id ? state.cur : { id };
  cur.case = data.case;
  cur.summary = data.summary;
  if (data.case.status === "ready" && !cur.records) {
    const text = await (await api(`/api/cases/${encodeURIComponent(id)}/records`)).text();
    cur.records = text.split("\n").filter(Boolean).map(l => JSON.parse(l));
    cur.idx = buildIndex(cur.records);
  }
  if (data.case.status !== "ready") { cur.records = null; cur.idx = null; }
  state.cur = cur;
  setTz(cur.summary?.timezone?.used);
  return cur;
}

async function renderCase(app, r) {
  const cur = state.cur?.id === r.id && state.cur.records ? state.cur : await loadCase(r.id);
  const c = cur.case;
  document.title = `${c.name} · AlibiTrace`;
  $("#topbar-case").textContent = c.name;
  const page = h("div", { class: "page" });
  page.append(h("a", { class: "back", href: "#/" }, "← All cases"));

  if (c.status !== "ready") {
    page.append(caseStatus(cur));
    app.replaceChildren(page);
    if (c.status === "queued" || c.status === "parsing") {
      state.poll = setTimeout(async () => {
        const rr = route();
        if (rr.view === "case" && rr.id === r.id) { await loadCase(r.id); render(); }
      }, 1500);
    }
    return;
  }

  const sm = cur.summary || {};
  const idx = cur.idx;
  const head = h("div", { class: "case-head" },
    h("div", null,
      h("h1", null, c.name),
      h("div", { class: "meta" },
        h("span", null, `Host ${sm.input?.host || "unknown"}`),
        h("span", { class: "mono" }, c.file),
        h("span", null, `${fmtN(sm.records)} records`),
        h("span", null, `Parsed ${new Date(c.parse_finished_utc || c.created_utc).toLocaleString()}`))),
    h("div", { class: "row" },
      h("span", { class: "muted", style: null }, "Times in"),
      h("div", { class: "seg", role: "group", "aria-label": "Time zone" },
        h("button", { type: "button", "aria-pressed": String(!state.utc), onclick: () => { state.utc = false; render(); } }, `Local (${TZ.label})`),
        h("button", { type: "button", "aria-pressed": String(state.utc), onclick: () => { state.utc = true; render(); } }, "UTC"))));
  const tabs = [
    ["overview", "Overview", null],
    ["conversations", "Conversations", idx.sessionList.length],
  ];
  if (sm.execution) tabs.push(["execution", "Execution", cur.records.filter(x => x.artifact_type === "execution" && x.app === "windows").length]);
  else if (sm.linux_logs && !sm.linux_logs.error) tabs.push(["execution", "Execution (Linux logs)", cur.records.filter(x => x.app === "linux").length]);
  // an old link to a tab that no longer exists (Actions, Timeline) opens the overview
  if (r.tab !== "record" && !tabs.some(([t]) => t === r.tab)) r = { ...r, tab: "overview" };
  const tabBar = h("nav", { class: "tabs", role: "tablist" }, tabs.map(([t, label, n]) =>
    h("a", { class: "tab", role: "tab", href: caseHash(r.id, t), "aria-selected": String(r.tab === t) }, label, n != null ? h("span", { class: "count" }, fmtN(n)) : null)));
  // #/case/<id>/record/<record id>: a link to one record, opened where it happened
  let linked = null;
  if (r.tab === "record") {
    linked = idx.byId.get(r.sub);
    if (linked?._finalId) linked = idx.byId.get(linked._finalId);   // an earlier saved copy: open its final message
    if (linked && idx.sessions.has(linked.session_id) && idx.sessionList.includes(idx.sessions.get(linked.session_id))) {
      state.pendingScroll = linked.record_id;
      r = { ...r, tab: "conversations", sub: linked.session_id };
    } else {
      r = { ...r, tab: "overview" };   // not part of a listed session: show its details over the overview
      if (!linked) toast("That record is not in this case");
    }
    tabBar.querySelectorAll(".tab").forEach(t => t.setAttribute("aria-selected", String(t.getAttribute("href") === caseHash(cur.id, r.tab))));
  }
  page.append(head, tabBar);
  const body = h("div");
  page.append(body);
  // read the scroll positions before the old page is replaced
  const oldList = $(".session-list", app), y = window.scrollY;
  if (oldList) state.conv.listTop = oldList.scrollTop;
  app.replaceChildren(page);
  if (linked) requestAnimationFrame(() => openDrawer(linked));
  if (r.tab === "conversations") {
    page.classList.add("wide");
    renderConversations(body, r.sub);
    restoreSessionList(body);
    // switching sessions: start the new one at its top, without moving the session list on screen
    const conv = $(".conv", body);
    if (oldList && conv) return Math.max(0, Math.min(y, conv.getBoundingClientRect().top + window.scrollY - 68));
  } else if (r.tab === "execution") renderExecution(body);
  else renderOverview(body);
}

function caseStatus(cur) {
  const c = cur.case;
  const card = h("div", { class: "card status-card" });
  card.append(h("h1", null, c.name), h("p", { class: "muted mono" }, `${c.file} · ${fmtBytes(c.size)}`));
  if (c.status === "queued" || c.status === "parsing") {
    add(card, [h("div", { class: "row" }, h("span", { class: "spinner" }), h("strong", null, c.status === "queued" ? "Waiting to parse…" : "Parsing the collection…")),
      h("p", { class: "muted" }, "Extracting the archive, reading databases and logs, recovering deleted rows, carving swap and attributing actions. Large collections can take a few minutes."),
      c.progress ? h("div", { class: "progress-line" }, c.progress) : null]);
  } else {
    const lead = {
      failed: "The parser could not finish this upload:",
      unsupported: "This upload was parsed, but there is nothing to show:",
    }[c.status] || "Parsing was interrupted.";
    add(card, [h("p", null, statusBadge(c)),
      h("p", { class: "muted" }, lead),
      c.error ? h("div", { class: c.status === "unsupported" ? "error-box notice" : "error-box" }, c.error) : null,
      c.status === "unsupported" ? h("p", { class: "muted" }, "Upload a supported collection as a new case, or delete this one.") : null,
      reparseForm(cur)]);
  }
  return card;
}
function reparseForm(cur) {
  const tz = h("input", { class: "input", type: "text", value: cur.case.options?.tz || "", placeholder: "from the collection", "aria-label": "Time zone override" });
  const secrets = h("input", { type: "checkbox", checked: cur.case.options?.show_secrets || null });
  const go = h("button", { class: "btn", type: "button" }, "Parse again");
  go.addEventListener("click", async () => {
    go.disabled = true;
    try {
      await api(`/api/cases/${encodeURIComponent(cur.id)}/reparse`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ tz: tz.value, show_secrets: secrets.checked }) });
      state.cur = null;
      render();
    } catch (err) { toast(err.message); go.disabled = false; }
  });
  return h("div", { class: "stack section" },
    h("div", { class: "row" },
      h("label", { class: "field" }, h("span", null, "Time zone override"), tz),
      h("label", { class: "check" }, secrets, "Keep credentials"),
      go,
      h("button", { class: "btn danger", type: "button", onclick: () => deleteCase(cur.case) }, "Delete case")));
}
