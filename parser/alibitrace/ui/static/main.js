"use strict";
/* AlibiTrace UI / Theme and start-up. Loaded as a classic script; shares globals with the other files (see index.html for order). */

// ---------------------------------------------------------------- theme and start-up
function applyTheme(mode) {
  if (mode === "light" || mode === "dark") document.documentElement.dataset.theme = mode;
  else delete document.documentElement.dataset.theme;
  $("#theme-toggle").textContent = `Theme: ${mode}`;
}
function initTheme() {
  let mode = "auto";
  try { mode = localStorage.getItem("alibitrace-theme") || "auto"; } catch { /* storage unavailable */ }
  applyTheme(mode);
  $("#theme-toggle").addEventListener("click", () => {
    mode = mode === "auto" ? "light" : mode === "light" ? "dark" : "auto";
    try { localStorage.setItem("alibitrace-theme", mode); } catch { /* ignore */ }
    applyTheme(mode);
  });
}

document.addEventListener("keydown", e => {
  if (e.key === "Escape" && !$("#drawer").hidden) closeDrawer();
});
document.addEventListener("DOMContentLoaded", async () => {
  initTheme();
  $("#drawer-backdrop").addEventListener("click", closeDrawer);
  window.addEventListener("hashchange", render);
  try { state.info = await getJSON("/api/info"); } catch { state.info = null; }
  render();
});
