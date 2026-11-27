"use strict";
/* AlibiTrace UI / Parse progress: a detective walking the evidence trail to the case file. Loaded as a classic script; shares globals with the other files (see index.html for order). */

// stage -> [short name, what is happening, light-hearted lines]
const PARSE_STAGES = {
  extract: ["Unpack", "Unpacking the evidence", ["Snipping the evidence tape…", "Emptying the evidence bag, carefully…"]],
  open: ["Open", "Opening the collection", ["Dusting off the case folder…", "Asking the machine what time zone it lives in…"]],
  kape: ["KAPE", "Running KAPE modules", ["Reading the file system's diary…", "KAPE is on the job. This is the long stretch, time for a coffee ☕", "Asking Prefetch who ran what…"]],
  read: ["Read", "Reading chats, databases and logs", ["Eavesdropping on old conversations (legally)…", "Interviewing every SQLite page…", "“Delete” is such a strong word…"]],
  carve: ["Carve", "Carving swap and unallocated space", ["Digging through the digital sofa cushions…", "One computer's trash is a detective's treasure…"]],
  link: ["Link", "Working out who asked for what", ["Pinning red string to the corkboard…", "Did the user ask for that, or did the agent improvise?"]],
  files: ["Files", "Checking file claims against the disk", ["The agent says it wrote a file. Let's check that alibi…", "Cross-examining the file system…"]],
  execution: ["Execution", "Looking for proof of what ran", ["Following the footprints in the logs…", "Checking the guest book for programs that dropped by…"]],
  scan: ["Scan", "Spotting gaps, models and keywords", ["Squinting at the gaps in the story…", "Taking down the names of every model in the room…"]],
  classify: ["Prompts", "Scoring the prompts", ["Raising an eyebrow at suspicious prompts…", "Reading every prompt with a very serious face…"]],
  write: ["File it", "Writing the case file", ["Stamping, stapling, filing…", "Dotting the i's and hashing the t's…"]],
};
const FOOTPRINTS = 30;

const SVG_NS = "http://www.w3.org/2000/svg";
function svgEl(tag, attrs, ...kids) {
  const el = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs || {})) el.setAttribute(k, v);
  el.append(...kids);
  return el;
}

function detectiveSvg() {
  const path = (cls, d) => svgEl("path", { class: cls, d });
  return svgEl("svg", { class: "pp-sleuth", viewBox: "0 0 64 76", "aria-hidden": "true" },
    svgEl("g", { class: "pp-leg back" }, path("pp-trousers", "M28 52 L26 70"), path("pp-shoe", "M25 71 h8")),
    svgEl("g", { class: "pp-leg front" }, path("pp-trousers", "M34 52 L36 70"), path("pp-shoe", "M35 71 h8")),
    svgEl("g", { class: "pp-body" },
      path("pp-coat", "M24 30 Q31 26 38 30 L43 57 Q31 61 19 57 Z"),
      path("pp-lapel", "M27 30 L31 40 L35 30 M31 40 V57"),
      svgEl("circle", { class: "pp-face", cx: 32, cy: 21, r: 9 }),
      svgEl("circle", { class: "pp-eye", cx: 36, cy: 20, r: 1.4 }),
      path("pp-smile", "M33 25 q3 2 5 -1"),
      path("pp-hat", "M24 15 Q24 4 32 6 Q40 4 41 15 Z"),
      path("pp-brim", "M17 15.5 Q32 11.5 49 15.5"),
      path("pp-band", "M24.6 12.5 Q32 10.5 40.4 12.5"),
      svgEl("g", { class: "pp-glass" },
        path("pp-arm", "M34 36 Q42 44 48 40"),
        path("pp-handle", "M47 41 L51 36"),
        svgEl("circle", { class: "pp-lens", cx: 55, cy: 31, r: 7.5 }),
        path("pp-glint", "M51.5 29 q1.5 -3 4.5 -3.5"))));
}

const mmss = s => `${Math.floor(s / 60)}:${String(Math.floor(s % 60)).padStart(2, "0")}`;
function timeLeft(s) {
  if (s == null) return "Sizing up the job…";
  if (s < 8) return "Almost there…";
  if (s < 90) return `About ${Math.ceil(s / 5) * 5} seconds left`;
  return `About ${Math.round(s / 60)} minutes left`;
}

/* The progress panel. update(case) takes each poll's answer; finish() runs the trail to its end.
   Between polls the bar creeps towards the end of the current stage and the clocks keep counting. */
function parseProgress() {
  const pct = h("div", { class: "pp-pct" }, "0%");
  const eta = h("div", { class: "pp-eta" });
  const elapsed = h("div", { class: "pp-elapsed faint" });
  const title = h("strong", null, "Waiting to parse…");
  const quip = h("div", { class: "pp-quip muted", "aria-hidden": "true" });
  const prints = Array.from({ length: FOOTPRINTS }, (_, i) => h("i", { class: i % 2 ? "pp-print odd" : "pp-print" }));
  prints.forEach((p, i) => p.style.setProperty("left", `${(i + .5) / FOOTPRINTS * 100}%`));
  const walker = h("div", { class: "pp-walker" }, detectiveSvg(), h("span", { class: "pp-zzz", "aria-hidden": "true" }, "z z z"));
  const trail = h("div", { class: "pp-trail" }, prints, walker);
  const folder = h("div", { class: "pp-folder", "aria-hidden": "true" },
    h("span", { class: "pp-stamp" }, "Cracked!"));
  const scene = h("div", { class: "pp-scene", role: "progressbar", "aria-label": "Parsing progress", "aria-valuemin": "0", "aria-valuemax": "100", "aria-valuenow": "0" }, trail, folder);
  const stops = h("ol", { class: "pp-stops" });
  const line = h("div", { class: "progress-line" });
  const el = h("div", { class: "pp queued" },
    h("div", { class: "pp-head" }, pct, h("div", { class: "pp-times" }, eta, elapsed)),
    scene,
    h("div", { class: "pp-now", role: "status" }, title), quip,
    stops, line);

  let shown = 0, floor = 0, until = 0, secs = 0, left = null, stage = null, quipAt = 0, quipN = 0, running = false, done = false;
  const draw = () => {
    el.style.setProperty("--p", shown.toFixed(2));
    pct.textContent = `${Math.floor(shown)}%`;
    scene.setAttribute("aria-valuenow", String(Math.floor(shown)));
    prints.forEach((p, i) => p.classList.toggle("on", (i + 1) / FOOTPRINTS * 100 <= shown));
    eta.textContent = done ? "Done!" : running ? timeLeft(left) : "In the queue";
    elapsed.textContent = running ? `${mmss(secs)} elapsed` : "";
  };
  const nextQuip = () => {
    const lines = PARSE_STAGES[stage]?.[2];
    if (lines) quip.textContent = lines[quipN++ % lines.length];
    quipAt = Date.now();
  };
  const drawStops = names => {
    const at = names.indexOf(stage);
    stops.replaceChildren(...names.filter(n => PARSE_STAGES[n]).map(n => {
      const i = names.indexOf(n), cls = done || i < at ? "done" : i === at ? "now" : "";
      return h("li", { class: cls, title: PARSE_STAGES[n][1], "aria-current": cls === "now" ? "step" : null }, PARSE_STAGES[n][0]);
    }));
  };

  let names = [], last = Date.now();
  const timer = setInterval(() => {
    if (!el.isConnected) { clearInterval(timer); return; }
    const now = Date.now(), dt = (now - last) / 1000;
    last = now;
    if (!running || done) return;
    secs += dt;
    if (left != null) left = Math.max(0, left - dt);
    // creep, but stop short of the next stage until the parser says it got there
    const cap = floor + .85 * Math.max(0, until - floor);
    if (cap > shown) shown += (cap - shown) * Math.min(1, dt / 30);
    if (now - quipAt > 4500) nextQuip();
    draw();
  }, 250);

  return {
    el,
    update(c) {
      const p = c.progress;
      running = c.status === "parsing" && !!p;
      el.classList.toggle("queued", !running);
      if (!running) {
        title.textContent = "Waiting to parse…";
        quip.textContent = "The detective is napping until the case ahead is closed.";
        line.textContent = "";
        draw();
        return;
      }
      floor = p.percent; until = p.until; secs = p.elapsed_seconds; left = p.eta_seconds;
      shown = Math.max(shown, floor);
      if (p.stage !== stage) { stage = p.stage; quipN = 0; nextQuip(); }
      names = p.stages || [];
      title.textContent = `${PARSE_STAGES[stage]?.[1] || "Parsing the collection"}…`;
      // only the parser's own log lines: a library's warning there reads like something went wrong
      if (/^\d{4}-\d\d-\d\d /.test(p.line || "")) line.textContent = p.line;
      drawStops(names);
      draw();
    },
    finish() {
      done = true; running = true; shown = 100;
      el.classList.remove("queued");
      el.classList.add("finished");
      title.textContent = "Case file ready";
      quip.textContent = "Every clue in its place.";
      line.textContent = "";
      drawStops(names);
      draw();
      return new Promise(resolve => setTimeout(resolve, 1600));
    },
  };
}
