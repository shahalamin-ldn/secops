"use strict";
// Dark by default. Your choice is remembered in this browser and shared with the tools opened from here.
(function () {
  let saved = null;
  try { saved = localStorage.getItem("secops-theme"); } catch { /* storage blocked: stay dark */ }
  document.documentElement.dataset.theme = saved === "light" ? "light" : "dark";
})();
