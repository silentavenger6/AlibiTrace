"use strict";
/* AlibiTrace UI / Timeline tab: a zoomable swimlane chart of what happened when, one lane per kind of
   activity. Loaded as a classic script; shares globals with the other files (see index.html for order). */

const SVG_NS = "http://www.w3.org/2000/svg";
function svg(tag, attrs, ...kids) {
  const el = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs || {})) if (v != null && v !== false) el.setAttribute(k, v);
  for (const k of kids.flat(Infinity)) if (k != null && k !== false) el.append(k instanceof Node ? k : document.createTextNode(String(k)));
  return el;
}

const TL_SYSTEM = new Set(["install", "execution", "config", "config_snapshot", "memory", "maintenance"]);
const TL_LANES = [
  { id: "sessions", label: "Sessions", help: "Each session from its first to its last record. Click one to zoom to it." },
  { id: "prompts", label: "User prompts", help: "Prompts sent to the agent, and lines typed at its prompt (prompt history).",
    test: r => (r.artifact_type === "message" && r.role === "user" && !r.extra?.synthetic) || r.artifact_type === "prompt_history" },
  { id: "replies", label: "Agent replies", help: "The model's replies.", test: r => r.artifact_type === "message" && r.role === "assistant" },
  { id: "actions", label: "Agent actions", help: "Tool calls, coloured by why the agent made them.", test: r => r.artifact_type === "tool_call" },
  { id: "files", label: "File changes", help: "Files the agent's tool calls read, wrote or changed.", test: r => r.artifact_type === "file_operation" },
  { id: "system", label: "Install & config", help: "Installs, executions, config changes, memories and maintenance.", test: r => TL_SYSTEM.has(r.artifact_type) },
  { id: "deleted", label: "Deleted / recovered", help: "Records that were deleted and recovered, carved, rebuilt from logs, or that show a deletion.",
    test: r => r.artifact_type !== "log_event" && (r.provenance !== "intact" || r.artifact_type === "deletion_indicator") },
  { id: "logs", label: "Log volume", help: "How many log lines were written, as bars. Click a bar to list its lines.", test: r => r.artifact_type === "log_event" },
];
const TL_AGENT_LANES = ["sessions", "prompts", "replies", "actions", "files", "deleted"];
const TL_ATTR_ORDER = ["autonomous", "unattributed", "scheduled", "user_requested"];
const TL_STEPS = [1, 2, 5, 10, 15, 30, 60, 120, 300, 600, 900, 1800, 3600, 7200, 10800, 21600, 43200, 86400, 172800, 604800]
  .map(s => s * 1000);
const TL_MIN_SPAN = 2000;

function tlPoints(idx) {
  if (!idx.tlPoints) {
    idx.tlPoints = idx.timeline.filter(r => (r._ms = tsMs(r.timestamp_utc)) != null);
    idx.tlUntimed = idx.timeline.length - idx.tlPoints.length;
  }
  return idx.tlPoints;
}
// Milliseconds the displayed clock is ahead of UTC at MS, so ticks land on whole local hours and days.
function tlOffset(ms) {
  if (state.utc) return 0;
  if (TZ.fmt) {
    const p = tsParts(ms);
    return Date.parse(`${p.date}T${p.time}Z`) - Math.floor(ms / 1000) * 1000;
  }
  return (TZ.offset || 0) * 60000;
}

// ---------------------------------------------------------------- timeline
function renderTimeline(body) {
  const cur = state.cur, idx = cur.idx, f = state.tl;
  const points = tlPoints(idx);
  if (f.caseId !== cur.id) Object.assign(f, { caseId: cur.id, view: null, lanes: null, sel: null });
  if (!f.lanes) f.lanes = new Set(TL_LANES.map(l => l.id));

  // filters
  const q = h("input", { class: "input", type: "search", placeholder: "Search all records", value: f.q, "aria-label": "Search records" });
  let timer;
  q.addEventListener("input", () => { clearTimeout(timer); timer = setTimeout(() => { f.q = q.value; f.sel = null; draw(); }, 200); });
  const sid = h("select", { class: "input", "aria-label": "Session" }, [["", "All sessions"], ["-", "Outside any session"], ...idx.sessionList.map(s => [s.sid, `${s.n}. ${clip(sessionTitle(s), 40)}`])]
    .map(([v, t]) => h("option", { value: v, selected: f.sid === v || null }, t)));
  sid.addEventListener("change", () => { f.sid = sid.value; f.view = null; f.sel = null; draw(); });
  const prov = h("select", { class: "input", "aria-label": "Source" }, [["", "Any source"], ["intact", "Intact"], ["recovered", "Deleted, recovered"], ["log_only", "Log only"], ["carved", "Carved"]]
    .map(([v, t]) => h("option", { value: v, selected: f.prov === v || null }, t)));
  prov.addEventListener("change", () => { f.prov = prov.value; f.sel = null; draw(); });
  const routineCount = points.filter(r => r.artifact_type === "log_event" && r.extra?.log_kind === "other").length;
  const routine = h("input", { type: "checkbox", checked: f.routine || null });
  routine.addEventListener("change", () => { f.routine = routine.checked; f.sel = null; draw(); });
  body.append(h("div", { class: "card filters" },
    h("label", { class: "field grow" }, h("span", null, "Search"), q),
    h("label", { class: "field" }, h("span", null, "Session"), sid),
    h("label", { class: "field" }, h("span", null, "Source"), prov),
    h("label", { class: "check" }, routine, `Include routine log lines (${fmtN(routineCount)})`)));

  // lane switches
  const chipEls = new Map();
  const chips = h("div", { class: "chips", role: "group", "aria-label": "Lanes" }, TL_LANES.map(l => {
    const b = h("button", { class: "chip", type: "button", "aria-pressed": String(f.lanes.has(l.id)), title: l.help }, l.label, h("span", { class: "n" }));
    b.addEventListener("click", () => {
      if (f.lanes.has(l.id)) f.lanes.delete(l.id); else f.lanes.add(l.id);
      b.setAttribute("aria-pressed", String(f.lanes.has(l.id)));
      draw();
    });
    chipEls.set(l.id, b);
    return b;
  }), h("button", { class: "chip", type: "button", onclick: () => setLanes(TL_LANES.map(l => l.id)) }, "All lanes"),
  h("button", { class: "chip", type: "button", onclick: () => setLanes(TL_AGENT_LANES) }, "Agent activity only"));
  function setLanes(ids) {
    f.lanes = new Set(ids);
    for (const [id, b] of chipEls) b.setAttribute("aria-pressed", String(f.lanes.has(id)));
    draw();
  }

  // toolbar, chart, overview, legend, details
  const rangeLabel = h("span", { class: "tlc-range" });
  const zoomBy = k => { const [a, b] = f.view || ext; const c = (a + b) / 2; setView(c - (b - a) * k / 2, c + (b - a) * k / 2); };
  const panBy = k => { const [a, b] = f.view || ext; setView(a + (b - a) * k, b + (b - a) * k); };
  const toolbar = h("div", { class: "tlc-toolbar" },
    h("div", { class: "seg" },
      h("button", { type: "button", title: "Earlier", "aria-label": "Earlier", onclick: () => panBy(-0.5) }, "◀"),
      h("button", { type: "button", title: "Zoom in", "aria-label": "Zoom in", onclick: () => zoomBy(0.5) }, "+"),
      h("button", { type: "button", title: "Zoom out", "aria-label": "Zoom out", onclick: () => zoomBy(2) }, "−"),
      h("button", { type: "button", title: "Later", "aria-label": "Later", onclick: () => panBy(0.5) }, "▶"),
      h("button", { type: "button", onclick: () => { f.view = null; f.sel = null; draw(); } }, "Fit all")),
    rangeLabel,
    h("span", { class: "tlc-hint" }, "Drag across the chart to zoom · Ctrl + scroll to zoom · double-click to fit"));
  const tip = h("div", { class: "tlc-tip", hidden: true, role: "tooltip" });
  const wrap = h("div", { class: "card tlc-wrap" }, tip);
  const overview = h("div", { class: "card tlc-overview" });
  const legend = h("div", { class: "tlc-legend" },
    ...TL_ATTR_ORDER.slice().reverse().map(a => h("span", null, h("i", { class: `sw tlc-act-${a}` }), ATTR[a][0])),
    h("span", null, h("i", { class: "sw ring" }), "After external content (possible prompt injection)"),
    h("span", null, h("i", { class: "sw tlc-prompt" }), "Prompt"),
    h("span", null, h("i", { class: "sw tlc-deleted" }), "Deleted / recovered"),
    h("span", null, "Bigger dots group several records; click one to list them"));
  const details = h("div", { class: "card tlc-details" });
  body.append(toolbar, wrap, overview, legend, details);

  let ext = [0, 1], hits = [], geo = null, dragFrom = null, selRect = null, laneData = null;

  function match(r) {
    if (r.artifact_type === "log_event" && !f.routine && r.extra?.log_kind === "other") return false;
    if (f.sid && (f.sid === "-" ? r.session_id : r.session_id !== f.sid)) return false;
    if (f.prov && !r.provenance.startsWith(f.prov)) return false;
    if (f.ql && ![r.content, r.tool_name, r.tool_args, r.tool_result, thinkingOf(r), r.source_original_path]
      .some(v => v && String(v).toLowerCase().includes(f.ql))) return false;
    return true;
  }
  function setView(a, b) {
    let span = Math.max(TL_MIN_SPAN, b - a);
    const full = ext[1] - ext[0];
    if (span >= full * 1.5) { f.view = null; drawChart(); if (!f.sel) drawDetails(); return; }
    const c = (a + b) / 2;
    f.view = [c - span / 2, c + span / 2];
    drawChart();
    if (!f.sel) drawDetails();
  }

  // filter, count and lay out the lanes; drawChart() only redraws the picture for the current view
  function draw() {
    f.ql = (f.q || "").toLowerCase();
    const recs = points.filter(match);
    laneData = {};
    for (const l of TL_LANES) if (l.test) laneData[l.id] = recs.filter(l.test);
    const bySid = new Map();
    for (const r of recs) {
      if (!r.session_id) continue;
      const g = bySid.get(r.session_id);
      if (g) { g.a = Math.min(g.a, r._ms); g.b = Math.max(g.b, r._ms); g.n++; } else bySid.set(r.session_id, { a: r._ms, b: r._ms, n: 1 });
    }
    laneData.sessions = idx.sessionList.filter(s => bySid.has(s.sid)).map(s => {
      const g = bySid.get(s.sid);
      return { s, a: Math.min(g.a, s.start ?? g.a), b: g.b, n: g.n };
    });
    for (const l of TL_LANES) chipEls.get(l.id).querySelector(".n").textContent = fmtN(laneData[l.id].length);
    const times = recs.map(r => r._ms);
    if (times.length) {
      let a = Math.min(...laneData.sessions.map(x => x.a), times[0]), b = Math.max(...laneData.sessions.map(x => x.b), times[times.length - 1]);
      if (b - a < 60000) { a -= 30 * 60000; b += 30 * 60000; }
      const pad = (b - a) * 0.02;
      ext = [a - pad, b + pad];
    }
    drawOverview(recs.length ? recs : null);
    drawChart(recs.length);
    drawDetails();
  }

  function drawChart(any = true) {
    tip.hidden = true;
    const width = Math.max(320, wrap.clientWidth || 900);
    const LABEL_W = width < 640 ? 92 : 150, PAD_R = 16, AXIS_H = 42, ROW_H = 34, SESS_ROW = 20, LOG_H = 46;
    const plotW = width - LABEL_W - PAD_R;
    const [v0, v1] = f.view || ext;
    const x = ms => LABEL_W + (ms - v0) / (v1 - v0) * plotW;
    const span = v1 - v0;
    const lanes = TL_LANES.filter(l => f.lanes.has(l.id));
    const fmtRange = ms => { const p = tsParts(ms); return `${p.date} ${p.time.slice(0, span < 600000 ? 8 : 5)}`; };
    const days = Math.floor(span / 86400000), hrs = Math.round((span % 86400000) / 3600000);
    const spanText = days >= 2 ? `${days} days${hrs ? ` ${hrs} h` : ""}` : fmtDuration(span / 1000);
    rangeLabel.textContent = `${fmtRange(v0)} → ${fmtRange(v1)} · ${spanText} shown · times in ${tzLabel()}`;
    hits = [];
    if (!any || !lanes.length) {
      wrap.replaceChildren(tip, h("div", { class: "empty" }, any ? "Switch a lane on to see the chart." : "No records match these filters."));
      return;
    }

    // session bars, packed into as few rows as possible
    const sess = laneData.sessions.filter(x => x.b >= v0 && x.a <= v1).sort((p, q) => p.a - q.a);
    const rowsEnd = [];
    for (const sv of sess) {
      const x1 = x(Math.max(sv.a, v0));
      let row = rowsEnd.findIndex(e => e + 6 < x1);
      if (row < 0) { row = rowsEnd.length; rowsEnd.push(0); }
      rowsEnd[row] = Math.max(x1 + 3, x(Math.min(sv.b, v1)));
      sv.row = row;
    }
    const heights = { sessions: Math.max(1, rowsEnd.length) * SESS_ROW + 12, logs: LOG_H };
    let y = AXIS_H;
    const laneY = {};
    for (const l of lanes) { laneY[l.id] = y; y += heights[l.id] || ROW_H; }
    const H = y + 6;
    const root = svg("svg", { class: "tlc", width, height: H, viewBox: `0 0 ${width} ${H}`, role: "img", "aria-label": "Timeline chart" });

    // lane backgrounds and labels
    lanes.forEach((l, i) => {
      const lh = heights[l.id] || ROW_H;
      root.append(svg("rect", { class: i % 2 ? "tlc-band alt" : "tlc-band", x: 0, y: laneY[l.id], width, height: lh }),
        svg("text", { class: "tlc-lane", x: 10, y: laneY[l.id] + Math.min(lh, ROW_H) / 2 + 4 }, l.label, svg("title", null, l.help)));
    });
    root.append(svg("line", { class: "tlc-axisline", x1: LABEL_W, x2: LABEL_W, y1: AXIS_H - 6, y2: H }));

    // time axis: ticks on whole local units, with the date wherever it changes
    const step = TL_STEPS.find(s => s >= span / Math.max(2, plotW / 110)) || TL_STEPS[TL_STEPS.length - 1];
    const off = tlOffset(v0);
    let lastDate = null;
    for (let t = Math.ceil((v0 + off) / step) * step - off; t <= v1; t += step) {
      const px = x(t), p = tsParts(t);
      const newDay = p.date !== lastDate;
      root.append(svg("line", { class: newDay && lastDate !== null ? "tlc-grid day" : "tlc-grid", x1: px, x2: px, y1: AXIS_H - 6, y2: H }),
        svg("text", { class: "tlc-tick", x: px + 3, y: AXIS_H - 12 }, step >= 86400000 ? p.date.slice(5) : p.time.slice(0, step < 60000 ? 8 : 5)));
      if (newDay && step < 86400000) root.append(svg("text", { class: "tlc-date", x: px + 3, y: 13 }, p.date));
      lastDate = p.date;
    }
    if (step < 86400000 && !root.querySelector(".tlc-date")) root.append(svg("text", { class: "tlc-date", x: LABEL_W + 3, y: 13 }, tsParts(v0).date));

    const clipEl = svg("clipPath", { id: "tlc-clip" }, svg("rect", { x: LABEL_W, y: 0, width: plotW + PAD_R / 2, height: H }));
    const plot = svg("g", { "clip-path": "url(#tlc-clip)" });
    root.append(svg("defs", null, clipEl), plot);
    const hit = (el, info) => { el.setAttribute("data-h", hits.length); hits.push(info); return el; };

    for (const l of lanes) {
      const ly = laneY[l.id];
      if (l.id === "sessions") {
        for (const sv of sess) {
          const a = x(Math.max(sv.a, v0)), b = Math.max(a + 3, x(Math.min(sv.b, v1)));
          const yy = ly + 6 + sv.row * SESS_ROW;
          const g = hit(svg("g", { class: "tlc-hit" }), { kind: "session", x: sv });
          g.append(svg("rect", { class: "tlc-session", x: a, y: yy, width: b - a, height: SESS_ROW - 5, rx: 3 }));
          if (b - a > 26) g.append(svg("text", { class: "tlc-session-label", x: a + 5, y: yy + SESS_ROW - 9 }, clipText(`S${sv.s.n} ${sessionTitle(sv.s)}`, (b - a - 8) / 6.4)));
          plot.append(g);
        }
        continue;
      }
      const recs = laneData[l.id].filter(r => r._ms >= v0 && r._ms <= v1);
      if (l.id === "logs") {
        const BIN = 4, bins = new Map();
        for (const r of recs) { const k = Math.floor((x(r._ms) - LABEL_W) / BIN); (bins.get(k) || bins.set(k, []).get(k)).push(r); }
        const max = Math.max(1, ...[...bins.values()].map(v => v.length));
        for (const [k, rs] of bins) {
          const bh = Math.max(2, Math.sqrt(rs.length / max) * (LOG_H - 10));
          plot.append(hit(svg("rect", { class: "tlc-logbar tlc-hit", x: LABEL_W + k * BIN, y: ly + LOG_H - 4 - bh, width: BIN - 1, height: bh }),
            { kind: "group", lane: l, recs: rs }));
        }
        continue;
      }
      // dots: records closer than a few pixels are drawn as one bigger dot
      const cy = ly + ROW_H / 2, groups = [];
      let g = null;
      for (const r of recs) {
        const px = x(r._ms);
        if (g && px - g.x0 < 7) { g.recs.push(r); g.sum += px; } else { g = { x0: px, sum: px, recs: [r] }; groups.push(g); }
      }
      for (const gr of groups) {
        const n = gr.recs.length, cx = gr.sum / n, rad = n === 1 ? 4.5 : Math.min(11, 5 + Math.log2(n) * 1.6);
        const cls = ["tlc-dot", "tlc-hit", dotClass(l.id, gr.recs)];
        if (gr.recs.some(r => r.trigger_is_external_content)) cls.push("ext");
        const el = hit(svg("g", { class: cls.join(" ") }), { kind: "group", lane: l, recs: gr.recs });
        el.append(svg("circle", { cx, cy, r: rad }));
        if (n > 1 && rad >= 8) el.append(svg("text", { class: "tlc-count", x: cx, y: cy + 3.5 }, n > 99 ? "99+" : n));
        plot.append(el);
      }
    }
    selRect = svg("rect", { class: "tlc-brush", x: 0, y: AXIS_H - 6, width: 0, height: H - AXIS_H + 6, display: "none" });
    root.append(selRect);
    geo = { LABEL_W, plotW, v0, v1, x };
    wrap.replaceChildren(root, tip);
    drawOverviewWindow();
  }

  function dotClass(lane, recs) {
    if (lane === "actions") {
      const a = TL_ATTR_ORDER.find(k => recs.some(r => r.attribution === k)) || "unattributed";
      return `tlc-act-${a}`;
    }
    return { prompts: "tlc-prompt", replies: "tlc-reply", files: "tlc-file", system: "tlc-system", deleted: "tlc-deleted" }[lane] || "";
  }
  function clipText(s, n) { n = Math.max(1, Math.floor(n)); return s.length > n ? s.slice(0, Math.max(1, n - 1)) + "…" : s; }

  // the whole case in a strip under the chart: the box is the part shown above. Drag the box to move it,
  // drag its edges to resize it, drag anywhere else to pick a new stretch, or click to jump there.
  let ov = null, ovCleanup = null;
  function drawOverview(recs) {
    ovCleanup?.();
    ovCleanup = null;
    if (!recs) { overview.replaceChildren(); ov = null; return; }
    const W = Math.max(320, (overview.clientWidth || wrap.clientWidth || 900) - 24), H = 58, BAR_H = 34, TOP = 8;
    const xo = ms => (ms - ext[0]) / (ext[1] - ext[0]) * W;
    const root = svg("svg", { class: "tlc-ov", width: W, height: H, viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": "Whole case overview" });
    root.append(svg("rect", { class: "tlc-ov-bg", x: 0, y: TOP, width: W, height: BAR_H }));

    // date ticks along the bottom
    const span = ext[1] - ext[0];
    const step = TL_STEPS.find(st => st >= span / Math.max(2, W / 90)) || TL_STEPS[TL_STEPS.length - 1];
    const off = tlOffset(ext[0]);
    for (let t = Math.ceil((ext[0] + off) / step) * step - off; t <= ext[1]; t += step) {
      const px = xo(t), p = tsParts(t);
      root.append(svg("line", { class: "tlc-ov-tick", x1: px, x2: px, y1: TOP, y2: TOP + BAR_H + 3 }),
        svg("text", { class: "tlc-ov-label", x: px + 3, y: H - 4 },
          step >= 86400000 ? p.date.slice(5) : step >= 3600000 && p.time.startsWith("00:") ? p.date.slice(5) : p.time.slice(0, 5)));
    }

    // activity: grey bars for all records, coloured marks along the top for the agent's actions
    const bins = new Map();
    for (const r of recs) { const k = Math.floor(xo(r._ms) / 3); bins.set(k, (bins.get(k) || 0) + 1); }
    const max = Math.max(1, ...bins.values());
    for (const [k, n] of bins) {
      const bh = Math.max(1.5, Math.sqrt(n / max) * (BAR_H - 10));
      root.append(svg("rect", { class: "tlc-ov-bar", x: k * 3, y: TOP + BAR_H - 1 - bh, width: 2, height: bh }));
    }
    for (const r of laneData.actions || []) {
      root.append(svg("rect", { class: `tlc-ov-act tlc-act-${r.attribution || "unattributed"}`, x: xo(r._ms) - 1, y: TOP + 2, width: 2, height: 6 }));
    }

    // everything outside the box is dimmed; the box has grab handles on both edges
    const shadeL = svg("rect", { class: "tlc-ov-shade", x: 0, y: TOP, width: 0, height: BAR_H });
    const shadeR = svg("rect", { class: "tlc-ov-shade", x: W, y: TOP, width: 0, height: BAR_H });
    const win = svg("rect", { class: "tlc-ov-win", x: 0, y: TOP, width: W, height: BAR_H, rx: 3 });
    const hl = svg("rect", { class: "tlc-ov-handle", x: -3, y: TOP + BAR_H / 2 - 9, width: 6, height: 18, rx: 2 });
    const hr = svg("rect", { class: "tlc-ov-handle", x: W - 3, y: TOP + BAR_H / 2 - 9, width: 6, height: 18, rx: 2 });
    const cursorLine = svg("line", { class: "tlc-ov-cursor", x1: 0, x2: 0, y1: TOP, y2: TOP + BAR_H, display: "none" });
    root.append(shadeL, shadeR, win, hl, hr, cursorLine);

    const toMs = px => ext[0] + px / W * span;
    const pxOf = e => { const box = root.getBoundingClientRect(); return Math.max(0, Math.min(W, (e.clientX - box.left) / box.width * W)); };
    const zone = px => {
      const [a, b] = f.view || ext, x1 = xo(a), x2 = xo(b);
      if (Math.abs(px - x1) <= 6) return "left";
      if (Math.abs(px - x2) <= 6) return "right";
      if (px > x1 && px < x2 && f.view) return "move";
      return "new";
    };
    const CURSORS = { left: "ew-resize", right: "ew-resize", move: "grab", new: "crosshair" };
    let drag = null;
    root.addEventListener("mousedown", e => {
      if (e.button !== 0) return;
      const px = pxOf(e);
      drag = { mode: zone(px), from: px, view: (f.view || ext).slice(), moved: false };
      root.style.cursor = drag.mode === "move" ? "grabbing" : CURSORS[drag.mode];
      e.preventDefault();
    });
    root.addEventListener("mousemove", e => {
      const px = pxOf(e);
      ovTip.textContent = fmtTs(new Date(toMs(px)).toISOString());
      ovTip.hidden = false;
      ovTip.style.left = `${Math.min(Math.max(0, px - 50), W - 140)}px`;
      cursorLine.removeAttribute("display");
      cursorLine.setAttribute("x1", px); cursorLine.setAttribute("x2", px);
      if (!drag) root.style.cursor = CURSORS[zone(px)];
    });
    root.addEventListener("mouseleave", () => { if (!drag) { ovTip.hidden = true; cursorLine.setAttribute("display", "none"); } });
    const onMove = e => {
      if (!drag || !root.isConnected) return;
      const px = pxOf(e), d = toMs(px) - toMs(drag.from);
      if (Math.abs(px - drag.from) > 3) drag.moved = true;
      if (!drag.moved) return;
      let [a, b] = drag.view;
      if (drag.mode === "move") { a += d; b += d; }
      else if (drag.mode === "left") a = Math.min(a + d, b - TL_MIN_SPAN);
      else if (drag.mode === "right") b = Math.max(b + d, a + TL_MIN_SPAN);
      else { a = toMs(Math.min(drag.from, px)); b = toMs(Math.max(drag.from, px)); }
      placeWindow(a, b);
      drag.pending = [a, b];
    };
    const onUp = e => {
      if (!root.isConnected) { window.removeEventListener("mousemove", onMove); window.removeEventListener("mouseup", onUp); return; }
      if (!drag) return;
      const d = drag;
      drag = null;
      root.style.cursor = "";
      if (d.moved && d.pending) setView(...d.pending);
      else if (!d.moved) {
        const ms = toMs(pxOf(e)), [a, b] = f.view || ext;
        const half = f.view ? (b - a) / 2 : span / 20;     // from the whole case, a click zooms in around that point
        setView(ms - half, ms + half);
      }
    };
    window.addEventListener("mousemove", onMove);
    window.addEventListener("mouseup", onUp);
    ovCleanup = () => { window.removeEventListener("mousemove", onMove); window.removeEventListener("mouseup", onUp); };

    function placeWindow(a, b) {
      const x1 = Math.max(0, xo(a)), x2 = Math.min(W, Math.max(x1 + 2, xo(b)));
      win.setAttribute("x", x1); win.setAttribute("width", x2 - x1);
      shadeL.setAttribute("width", x1);
      shadeR.setAttribute("x", x2); shadeR.setAttribute("width", W - x2);
      hl.setAttribute("x", x1 - 3); hr.setAttribute("x", x2 - 3);
      const full = x1 <= 0.5 && x2 >= W - 0.5;
      win.classList.toggle("full", full);
      for (const el of [hl, hr]) el.setAttribute("display", full ? "none" : "inline");
    }
    const ovTip = h("div", { class: "tlc-ov-tip", hidden: true });
    overview.replaceChildren(h("div", { class: "tlc-ov-head" },
      h("strong", null, "Whole case"),
      h("span", null, "The box is the part shown above. Drag it to move, drag its edges to resize, drag elsewhere to pick a stretch, or click to jump."),
      h("button", { class: "btn ghost small", type: "button", onclick: () => { f.view = null; drawChart(); if (!f.sel) drawDetails(); } }, "Show all")),
      h("div", { class: "tlc-ov-body" }, root, ovTip));
    ov = { placeWindow };
  }
  function drawOverviewWindow() {
    if (!ov) return;
    const [a, b] = f.view || ext;
    ov.placeWindow(a, b);
  }

  // what the selected dot or bar holds, or a summary of the view
  function drawDetails() {
    if (f.sel?.length) {
      const rs = f.sel, a = rs[0]._ms, b = rs[rs.length - 1]._ms;
      const items = rs.slice(0, 300).map(r => {
        const s = r.session_id ? idx.sessions.get(r.session_id) : null;
        return h("button", { class: "tl-row", type: "button", onclick: () => openDrawer(r) },
          h("span", { class: "time" }, tsParts(r._ms).time),
          h("span", { class: `type-label type-${r.artifact_type}` }, TYPE_LABEL[r.artifact_type] || r.artifact_type),
          h("span", { class: "sum" }, s ? h("span", { class: "sess" }, `S${s.n ?? "?"}`) : null, summarize(r, 400)),
          h("span", { class: "tags" }, attrBadge(r), extBadge(r), provBadge(r)));
      });
      details.replaceChildren(h("div", { class: "card-head" },
        h("strong", null, `${fmtN(rs.length)} record${rs.length === 1 ? "" : "s"} · ${fmtTs(rs[0].timestamp_utc)}${b > a ? ` → ${tsParts(b).time}` : ""}`),
        h("span", { class: "tlc-detail-btns" },
          b > a ? h("button", { class: "btn small", type: "button", onclick: () => setView(a - (b - a) * 0.15 - 1000, b + (b - a) * 0.15 + 1000) }, "Zoom to these") : null,
          h("button", { class: "btn ghost small", type: "button", onclick: () => { f.sel = null; drawDetails(); } }, "Close"))),
        h("div", { class: "tl" }, items, rs.length > 300 ? h("div", { class: "empty" }, `Showing the first 300. Zoom in to see the rest.`) : null));
      return;
    }
    const [v0, v1] = f.view || ext;
    const inView = id => (laneData[id] || []).filter(r => r._ms >= v0 && r._ms <= v1);
    const acts = inView("actions");
    const parts = [
      [inView("prompts").length, "prompts"], [inView("replies").length, "replies"],
      [acts.length, `agent actions (${fmtN(acts.filter(r => r.attribution === "autonomous").length)} autonomous, ${fmtN(acts.filter(r => r.trigger_is_external_content).length)} after external content)`],
      [inView("files").length, "file changes"], [inView("deleted").length, "deleted or recovered"], [inView("logs").length, "log lines"]];
    details.replaceChildren(h("div", { class: "card-pad tlc-summary" },
      h("strong", null, "In view: "), parts.map(([n, t]) => h("span", null, `${fmtN(n)} ${t}`)),
      h("p", { class: "muted" }, "Click a dot, bar or session to list its records here, then click a record for its full details.",
        idx.tlUntimed ? ` ${fmtN(idx.tlUntimed)} records have no timestamp and are not on the chart.` : "")));
  }

  // interaction: hover, click, drag to zoom, ctrl+wheel, double-click to fit
  function infoAt(e) { const el = e.target.closest?.("[data-h]"); return el ? hits[Number(el.getAttribute("data-h"))] : null; }
  function showTip(e, info) {
    let content;
    if (info.kind === "session") {
      const { s, a, b } = info.x;
      content = [h("strong", null, `Session ${s.n}: ${clip(sessionTitle(s), 70)}`),
        h("div", null, `${sessionAgent(s) || ""}${channelLabel(s.rec?.channel) ? " · " + channelLabel(s.rec?.channel) : ""}`),
        h("div", null, `${fmtTs(new Date(a).toISOString())} → ${fmtTs(new Date(b).toISOString())}`),
        h("div", null, `${fmtN(s.prompts)} prompts · ${fmtN(s.calls)} actions · ${fmtN(s.autonomous)} autonomous`),
        h("div", { class: "muted" }, "Click to zoom to this session")];
    } else {
      const rs = info.recs;
      content = [h("strong", null, `${info.lane.label}: ${fmtN(rs.length)} · ${tsParts(rs[0]._ms).time}${rs.length > 1 ? ` → ${tsParts(rs[rs.length - 1]._ms).time}` : ""}`),
        ...rs.slice(0, 5).map(r => h("div", { class: "tlc-tip-row" }, summarize(r, 110))),
        rs.length > 5 ? h("div", { class: "muted" }, `+${fmtN(rs.length - 5)} more · click to list them`) : h("div", { class: "muted" }, rs.length > 1 ? "Click to list them" : "Click for details")];
    }
    tip.replaceChildren(...content);
    tip.hidden = false;
    const box = wrap.getBoundingClientRect();
    let left = e.clientX - box.left + 14;
    if (left + tip.offsetWidth > box.width - 8) left = Math.max(8, e.clientX - box.left - tip.offsetWidth - 14);
    tip.style.left = `${left}px`;
    tip.style.top = `${e.clientY - box.top + 14}px`;
  }
  const msAt = clientX => { const box = wrap.querySelector("svg").getBoundingClientRect(); return geo.v0 + (clientX - box.left - geo.LABEL_W) / geo.plotW * (geo.v1 - geo.v0); };
  const pxAt = clientX => clientX - wrap.querySelector("svg").getBoundingClientRect().left;

  wrap.addEventListener("mousemove", e => {
    if (!geo) return;
    if (dragFrom != null) {
      const a = Math.max(geo.LABEL_W, Math.min(dragFrom, pxAt(e.clientX))), b = Math.min(geo.LABEL_W + geo.plotW, Math.max(dragFrom, pxAt(e.clientX)));
      selRect.removeAttribute("display"); selRect.setAttribute("x", a); selRect.setAttribute("width", b - a);
      tip.hidden = true;
      return;
    }
    const info = infoAt(e);
    if (info) showTip(e, info); else tip.hidden = true;
  });
  wrap.addEventListener("mouseleave", () => { tip.hidden = true; });
  wrap.addEventListener("mousedown", e => {
    if (!geo || e.button !== 0 || infoAt(e) || pxAt(e.clientX) < geo.LABEL_W) return;
    dragFrom = pxAt(e.clientX);
    e.preventDefault();
  });
  window.addEventListener("mouseup", function up(e) {
    if (!wrap.isConnected) { window.removeEventListener("mouseup", up); return; }
    if (dragFrom == null) return;
    const from = dragFrom, to = pxAt(e.clientX);
    dragFrom = null;
    selRect?.setAttribute("display", "none");
    if (Math.abs(to - from) > 6) {
      const box = wrap.querySelector("svg").getBoundingClientRect();
      setView(msAt(box.left + Math.min(from, to)), msAt(box.left + Math.max(from, to)));
    }
  });
  wrap.addEventListener("click", e => {
    const info = infoAt(e);
    if (!info) return;
    if (info.kind === "session") {
      const { a, b } = info.x, pad = Math.max(30000, (b - a) * 0.05);
      setView(a - pad, b + pad);
      f.sel = null; drawDetails();
      return;
    }
    if (info.recs.length === 1 && info.lane.id !== "logs") { openDrawer(info.recs[0]); return; }
    f.sel = info.recs;
    drawDetails();
    details.scrollIntoView({ behavior: "smooth", block: "nearest" });
  });
  wrap.addEventListener("dblclick", e => { if (!infoAt(e)) { f.view = null; drawChart(); drawDetails(); } });
  wrap.addEventListener("wheel", e => {
    if (!geo || !(e.ctrlKey || e.metaKey)) return;
    e.preventDefault();
    const ms = msAt(e.clientX), k = e.deltaY > 0 ? 1.3 : 1 / 1.3;
    setView(ms - (ms - geo.v0) * k, ms + (geo.v1 - ms) * k);
  }, { passive: false });

  // redraw on resize; stop when the tab is left
  let lastW = 0, frame = 0;
  const ro = new ResizeObserver(() => {
    if (!wrap.isConnected) { ro.disconnect(); return; }
    const w = wrap.clientWidth;
    if (Math.abs(w - lastW) < 2) return;
    lastW = w;
    cancelAnimationFrame(frame);
    frame = requestAnimationFrame(() => { drawOverview(laneData && points.filter(match)); drawChart(); });
  });

  draw();
  ro.observe(wrap);
}
