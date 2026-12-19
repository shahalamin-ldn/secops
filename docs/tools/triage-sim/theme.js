"use strict";
// Light or dark. Opened from the secops toolbox, this follows the toolbox's choice (dark unless
// you switched to light). Opened on its own, it follows your computer's setting.
(function () {
  let saved = null;
  try { saved = localStorage.getItem("secops-theme"); } catch { /* storage blocked: fall back */ }
  const inToolbox = location.pathname.startsWith("/tools/");
  const theme = saved || (inToolbox ? "dark" : null);
  if (theme === "dark" || theme === "light") document.documentElement.dataset.theme = theme;
})();
