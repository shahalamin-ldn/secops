"use strict";
// Makes Warden feel alive on the website: eyes follow the pointer, types what he says,
// tips his hat when clicked, dozes off when nobody is around, and panics when a tool finds a threat.
// Builds on Warden.mount() from warden.js; nothing here changes what the tools do.
const WardenLife = (() => {
  const still = matchMedia("(prefers-reduced-motion: reduce)").matches;
  const all = [];

  // One pointer listener drives every Warden on the page.
  document.addEventListener("pointermove", (e) => {
    for (const w of all) {
      w.poke();
      const r = w.host.getBoundingClientRect();
      if (!r.width) continue;
      const cx = r.left + r.width / 2, cy = r.top + r.height * 0.4;
      const clamp = (v) => Math.max(-1, Math.min(1, v));
      w.host.style.setProperty("--look-x", `${clamp((e.clientX - cx) / 220)}px`);
      w.host.style.setProperty("--look-y", `${clamp((e.clientY - cy) / 220)}px`);
    }
  }, { passive: true });

  function attach({ host, bubble, owl, lines = [], sleepAfter = 30, mood = "calm", hello = "" }) {
    let timer = null, idle = 0, li = 0, base = mood, busy = false;
    host.classList.add("tracking");
    host.setAttribute("role", "button");
    host.setAttribute("tabindex", "0");

    function type(text) {
      clearInterval(timer);
      if (still) { bubble.textContent = text; return; }
      let i = 0;
      bubble.textContent = "";
      timer = setInterval(() => { bubble.textContent = text.slice(0, ++i); if (i >= text.length) clearInterval(timer); }, 22);
    }
    function say(text, m = base) { owl.set(m, text); type(text); idle = 0; }
    function tip() { host.classList.add("tipping"); setTimeout(() => host.classList.remove("tipping"), 700); }
    function talk() { tip(); if (lines.length) say(lines[li++ % lines.length]); }

    host.addEventListener("click", talk);
    host.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); talk(); } });

    const w = {
      host,
      say,
      tip,
      poke() {
        if (idle >= sleepAfter && !busy) say("Oh! You're back. I was only resting my eyes.");
        idle = 0;
      },
      alarm(text) { busy = true; say(text, "alarm"); },
      calm(text) { busy = false; tip(); say(text, base); },
    };
    all.push(w);
    setInterval(() => {
      if (++idle === sleepAfter && !busy) { owl.set("asleep", "Quiet shift. Wake me if anything happens."); type("Quiet shift. Wake me if anything happens."); }
    }, 1000);
    if (hello) say(hello);
    return w;
  }

  // First visit only: Warden walks on from the side of the screen.
  function walkOn(host) {
    if (still) return;
    let seen = false;
    try { seen = localStorage.getItem("warden-walked") === "1"; localStorage.setItem("warden-walked", "1"); } catch { /* storage off: walk every time */ }
    if (seen) return;
    host.classList.add("walk-on");
    host.addEventListener("animationend", () => host.classList.remove("walk-on"), { once: true });
  }

  return { attach, walkOn };
})();
