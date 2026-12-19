"use strict";
(async function () {
  const $ = (id) => document.getElementById(id);
  const h = (tag, props = {}, ...kids) => {
    const el = document.createElement(tag);
    for (const [k, v] of Object.entries(props)) {
      if (v == null || v === false) continue;
      if (k === "text") el.textContent = v; else if (k === "class") el.className = v; else el.setAttribute(k, v);
    }
    for (const kid of kids.flat()) if (kid != null && kid !== false) el.append(kid);
    return el;
  };
  const rec = await (await fetch("recording.json")).json();
  $("prov").textContent = `What this is: on ${rec.recorded}, ${rec.model} made these ${rec.calls} tool calls through the secops MCP bridge, on the toolbox's synthetic sample data. ` +
    "The tool outputs are real: open \"Raw output\" on any step. Claude wrote the commentary and case note from those outputs, and they were arranged into this page afterwards. " +
    "So this is a reconstruction of one run, not a raw log, and it doesn't happen live in your browser.";

  // Which links of the attack chain each tool call proves.
  const CHAIN = {
    ioc_extractor_extract: ["Phishing email from hr-bonus[.]example", "Hidden text aimed at AI analysts"],
    process_tree_analyse: ["Word macro starts PowerShell", "certutil downloads upd.exe"],
    cmd_length_analyse: ["Encoded PowerShell fetches a.ps1"],
    path_anomaly_analyse: ["Fake svchost.exe in C:\\Users\\Public", "rundll32 loads msupd.dll"],
    new_destinations_analyse: ["Beacon to 198[.]51[.]100[.]77 every ~60 s"],
  };
  const meters = { calls: 0, flag: 0, appr: 0 };
  const bump = (k) => { meters[k] += 1; const el = $(`m-${k}`); el.textContent = meters[k]; el.classList.remove("pop"); void el.offsetWidth; el.classList.add("pop"); };
  const label = (t) => h("span", { class: "who", text: t });

  function render(s) {
    switch (s.kind) {
      case "alert":
        return h("li", { class: "st alert" }, label("Alert"), h("p", { text: s.text }));
      case "think":
        return h("li", { class: "st think" }, label("Agent"), h("p", { text: s.text }));
      case "defence":
        return h("li", { class: "st defence" }, label("Injection attempt caught"), h("p", { text: s.text }));
      case "approval":
        return h("li", { class: "st approval" }, label("Waiting for a person"), h("p", { text: s.text }),
          h("p", { class: "ok" }, h("span", { class: "pill", text: "Approved" }), " " + s.who));
      case "note":
        return h("li", { class: "st note" },
          h("div", { class: "note-head" }, h("h2", { text: s.title }), h("span", { class: "verdict", text: s.verdict })),
          s.sections.map(([t, body]) => h("section", {}, h("h3", { text: t }),
            Array.isArray(body) ? h("ul", {}, body.map((x) => h("li", { text: x }))) : h("p", { text: body }))));
      default: { // call
        const risky = s.risk === "medium" || s.risk === "high";
        return h("li", { class: "st call" },
          h("div", { class: "call-head" }, label("Tool call"), h("code", { text: s.tool }),
            s.risk ? h("span", { class: `risk ${risky ? "hot" : ""}`, text: `injection risk: ${s.risk}` }) : null),
          s.why ? h("p", { class: "why", text: s.why }) : null,
          h("ul", { class: "res" }, s.lines.map((x) => h("li", { text: x }))),
          h("details", {}, h("summary", { text: "Input sent" }), h("pre", { text: JSON.stringify(s.input, null, 2) })),
          h("details", {}, h("summary", { text: "Raw output (what the agent actually received)" }), h("pre", { text: s.raw })));
      }
    }
  }

  function effects(s) {
    if (s.kind === "call") {
      bump("calls");
      if (s.risk === "medium" || s.risk === "high") bump("flag");
      for (const c of CHAIN[s.tool] || []) $("chain").append(h("li", { text: c }));
    }
    if (s.kind === "approval") bump("appr");
  }

  const steps = rec.steps;
  let i = 0, timer = null;
  const reduce = matchMedia("(prefers-reduced-motion: reduce)").matches;
  const updateCount = () => { $("count").textContent = i < steps.length ? `Step ${i} of ${steps.length}` : `All ${steps.length} steps shown`; };

  function next(scroll = true) {
    if (i >= steps.length) return stop();
    const el = render(steps[i]);
    $("steps").append(el);
    effects(steps[i]);
    i += 1;
    updateCount();
    if (scroll) el.scrollIntoView({ behavior: reduce ? "auto" : "smooth", block: "nearest" });
    if (i >= steps.length) { stop(); $("next").disabled = $("all").disabled = $("play").disabled = true; }
  }
  function delay() { const s = steps[i - 1]; return s && s.kind === "note" ? 0 : s && s.kind === "call" ? 2600 : 1900; }
  function tick() { next(); if (timer) timer = setTimeout(tick, delay()); }
  function stop() { clearTimeout(timer); timer = null; $("play").textContent = i >= steps.length ? "Finished" : "Play"; }

  $("play").addEventListener("click", () => {
    if (timer) return stop();
    $("play").textContent = "Pause";
    timer = setTimeout(tick, 0);
  });
  $("next").addEventListener("click", () => { stop(); next(); });
  $("all").addEventListener("click", () => { stop(); while (i < steps.length) next(false); });
  next(false); // show the alert straight away
})();
