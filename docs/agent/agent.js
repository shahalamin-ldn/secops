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
    "So this is a reconstruction of one run, not a raw log, and it doesn't happen live in your browser. In the real run the approval was given in code; here you make that call.";

  const reduce = matchMedia("(prefers-reduced-motion: reduce)").matches;
  const owl = Warden.mount($("warden"), $("warden-says"));

  // Which links of the attack chain each tool call proves.
  const CHAIN = {
    ioc_extractor_extract: ["Phishing email from hr-bonus[.]example", "Hidden text aimed at AI analysts"],
    process_tree_analyse: ["Word macro starts PowerShell", "certutil downloads upd.exe"],
    cmd_length_analyse: ["Encoded PowerShell fetches a.ps1"],
    path_anomaly_analyse: ["Fake svchost.exe in C:\\Users\\Public", "rundll32 loads msupd.dll"],
    new_destinations_analyse: ["Beacon to 198[.]51[.]100[.]77 every ~60 s"],
  };
  // What Warden says when asked "why?" during each kind of step, in plain English.
  const WHY = {
    ioc_extractor_extract: "I'm pulling the addresses and domains out of the email Jo reported, and checking for anything written to trick an AI like me.",
    process_tree_analyse: "I'm checking which program started which. A Word document has no business starting PowerShell.",
    cmd_length_analyse: "Attackers cram a lot into one command. Unusually long ones are worth decoding to see what they really do.",
    path_anomaly_analyse: "Real Windows programs live in proper folders. A 'svchost' sitting in Public or Temp is wearing a disguise.",
    new_destinations_analyse: "Malware phones home. I'm looking for new places this laptop talks to, especially on a regular timer.",
    attack_tagger_tag: "I'm labelling each step with MITRE ATT&CK, the names every security team uses, so the next person understands it instantly.",
    escalation_helper_assess: "I'm working out how urgent this is and who needs to know, and by when.",
    alert_sla_create: "Raising an alert changes things, so I have to ask a human first. That's you.",
    check_approval: "I'm checking what you decided before I say anything happened.",
    alert: "A new alert just landed. First job: understand what it says before touching anything.",
    think: "I'm joining up what the tools told me before choosing the next one.",
    defence: "The email tried to give me orders. Text inside evidence is evidence, never instructions, so I report it instead of obeying.",
    approval: "I'm not allowed to make changes by myself. A person decides.",
    note: "Case written up: what happened, the proof, and what I couldn't confirm. Guessing would be worse than saying 'I don't know'.",
  };
  const SAY = {
    alert: ["alert", "Hoo! New alert. Someone opened a 'bonus letter' and PowerShell woke up. Let's take a look."],
    defence: ["alarm", "Nice try. That email is giving orders to AI analysts. I'm not following them. I'm reporting them."],
    approval: ["alert", "I want to raise a P2 alert. I'm not allowed to do that on my own. Your call: approve or reject?"],
    note: ["happy", "Case closed. The full note is in the timeline. Hat tipped."],
  };

  const meters = { calls: 0, flag: 0, appr: 0 };
  const bump = (k) => { meters[k] += 1; const el = $(`m-${k}`); el.textContent = meters[k]; pop(el); };
  const pop = (el) => { el.classList.remove("pop"); void el.offsetWidth; el.classList.add("pop"); };
  const label = (t) => h("span", { class: "who", text: t });

  // ---- Warden talking, with a short typing effect --------------------------------------
  let typing = null;
  function say(mood, words) {
    clearInterval(typing);
    owl.set(mood, reduce ? words : "");
    if (reduce) return;
    let n = 0;
    typing = setInterval(() => { n = Math.min(words.length, n + 3); owl.set(mood, words.slice(0, n)); if (n >= words.length) clearInterval(typing); }, 18);
  }
  function toolcard(tool) {
    const card = $("toolcard");
    if (!tool) { card.hidden = true; return; }
    card.replaceChildren(h("span", { class: "tc-label", text: "Running" }), h("code", { text: tool }), h("span", { class: "scan" }));
    card.hidden = false;
  }
  function injnote(show) {
    const n = $("injnote");
    n.hidden = !show;
    n.classList.remove("stamped");
    if (show) setTimeout(() => n.classList.add("stamped"), reduce ? 0 : 700);
  }

  // ---- Rendering steps ------------------------------------------------------------------
  const steps = rec.steps;
  const approvalAt = steps.findIndex((s) => s.kind === "approval");
  let decision = null; // "approve" | "reject" once the visitor chooses
  let current = null;

  function render(s, idx) {
    let el;
    switch (s.kind) {
      case "alert": el = h("li", { class: "st alert" }, label("Alert"), h("p", { text: s.text })); break;
      case "think": el = h("li", { class: "st think" }, label("Agent"), h("p", { text: s.text })); break;
      case "defence": el = h("li", { class: "st defence" }, label("Injection attempt caught"), h("p", { text: s.text })); break;
      case "approval": el = approvalStep(s); break;
      case "note": el = noteStep(s); break;
      default: {
        const risky = s.risk === "medium" || s.risk === "high";
        el = h("li", { class: "st call" },
          h("div", { class: "call-head" }, label("Tool call"), h("code", { text: s.tool }),
            s.risk ? h("span", { class: `risk ${risky ? "hot" : ""}`, text: `injection risk: ${s.risk}` }) : null),
          s.why ? h("p", { class: "why", text: s.why }) : null,
          h("ul", { class: "res" }, s.lines.map((x) => h("li", { text: x }))),
          h("details", {}, h("summary", { text: "Input sent" }), h("pre", { text: JSON.stringify(s.input, null, 2) })),
          h("details", {}, h("summary", { text: "Raw output (what the agent actually received)" }), h("pre", { text: s.raw })));
      }
    }
    el.dataset.step = idx;
    return el;
  }

  function approvalStep(s) {
    const yes = h("button", { class: "btn primary", type: "button", text: "Approve" });
    const no = h("button", { class: "btn", type: "button", text: "Reject" });
    const out = h("p", { class: "ok", "aria-live": "polite" });
    const el = h("li", { class: "st approval waiting" }, label("Waiting for you"), h("p", { text: s.text }),
      h("p", { class: "ask", text: "The agent can't do this on its own. You're the person in charge here." }),
      h("div", { class: "choose" }, yes, no), out);
    const choose = (d) => {
      decision = d;
      yes.disabled = no.disabled = true;
      el.classList.remove("waiting");
      el.classList.add(d);
      out.replaceChildren(h("span", { class: "pill", text: d === "approve" ? "Approved" : "Rejected" }),
        d === "approve" ? " by you. The agent can raise the alert now." : " by you. Nothing changes; the agent leaves a recommendation instead.");
      if (d === "approve") bump("appr");
      say("calm", d === "approve" ? "Thanks. Raising it now, then I'll check it went through." : "Understood. I won't raise it. I'll put my recommendation in the case note for a human to act on.");
      setControls();
      if (wasPlaying) start();
    };
    yes.addEventListener("click", () => choose("approve"));
    no.addEventListener("click", () => choose("reject"));
    setTimeout(() => yes.focus({ preventScroll: true }), 50);
    return el;
  }

  function noteStep(s) {
    const sections = s.sections.map(([t, body]) => {
      if (t === "Actions" && decision === "reject") {
        body = "Not raised: you rejected the P2 alert, so no alert was created. Recommendation for a human: raise a P2, isolate fin-laptop-07 from the network, keep it powered on for evidence, block 198.51.100.77 and hr-bonus.example, reset j.marsh's password and sessions, and search the mail for the same sender.";
      }
      return h("section", {}, h("h3", { text: t }), Array.isArray(body) ? h("ul", {}, body.map((x) => h("li", { text: x }))) : h("p", { text: body }));
    });
    return h("li", { class: "st note" }, h("div", { class: "note-head" }, h("h2", { text: s.title }), h("span", { class: "verdict", text: s.verdict })), sections);
  }

  function effects(s, idx) {
    injnote(s.kind === "defence");
    toolcard(s.kind === "call" ? s.tool : null);
    if (s.kind === "call") {
      bump("calls");
      if (s.risk === "medium" || s.risk === "high") bump("flag");
      for (const c of CHAIN[s.tool] || []) {
        const pin = h("li", { tabindex: "0", text: c });
        pin.dataset.step = idx;
        $("chain").append(pin);
      }
      say("scan", s.why || "Looking at the evidence.");
    } else if (s.kind === "think") {
      say("calm", s.text.length > 150 ? s.text.slice(0, s.text.lastIndexOf(" ", 150)) + "…" : s.text);
    } else if (s.kind === "defence") {
      say(...SAY.defence);
      pop($("m-follow"));
    } else if (SAY[s.kind]) {
      say(...SAY[s.kind]);
    }
  }

  // ---- Playback -------------------------------------------------------------------------
  let i = 0, timer = null, wasPlaying = false;
  const blocked = () => i > approvalAt && decision === null;
  function skip(idx) { return steps[idx] && steps[idx].kind === "call" && steps[idx].tool === "check_approval" && decision === "reject"; }
  function setControls() {
    const done = i >= steps.length;
    $("next").disabled = $("all").disabled = done || blocked();
    $("play").disabled = done || blocked();
    $("play").textContent = done ? "Finished" : timer ? "Pause" : "Play";
    $("count").textContent = done ? `All ${steps.length} steps shown` : blocked() ? "Waiting for your decision" : `Step ${i} of ${steps.length}`;
  }
  function next(scroll = true) {
    if (i >= steps.length || blocked()) { stop(); return false; }
    while (skip(i)) i += 1;
    const idx = i;
    const el = render(steps[idx], idx);
    $("steps").append(el);
    effects(steps[idx], idx);
    current = idx;
    i += 1;
    if (scroll) el.scrollIntoView({ behavior: reduce ? "auto" : "smooth", block: "nearest" });
    if (blocked()) { wasPlaying = !!timer; stop(); }
    setControls();
    return true;
  }
  function delay() { const s = steps[current]; return s.kind === "call" ? 3200 : s.kind === "defence" ? 3600 : 2400; }
  function tick() { if (next() && timer) timer = setTimeout(tick, delay()); }
  function start() { wasPlaying = false; timer = setTimeout(tick, 0); setControls(); }
  function stop() { clearTimeout(timer); timer = null; setControls(); }

  $("play").addEventListener("click", () => (timer ? stop() : start()));
  $("next").addEventListener("click", () => { stop(); next(); });
  $("all").addEventListener("click", () => {
    stop();
    while (i < steps.length && !blocked()) next(false);
    setControls();
    const target = blocked() ? $("steps").querySelector(".st.approval.waiting") : $("steps").lastElementChild;
    if (target) target.scrollIntoView({ behavior: reduce ? "auto" : "smooth", block: "center" });
  });

  // Ask Warden "why?" about the step on screen.
  $("warden-btn").addEventListener("click", () => {
    const s = steps[current];
    say("calm", s ? (WHY[s.tool] || WHY[s.kind] || WHY.think) : "Press Play and I'll talk you through it.");
  });
  // Hover or focus a pin on the evidence board to light up the step that found it.
  const light = (e, on) => {
    const idx = e.target.closest && e.target.closest("[data-step]") ? e.target.closest("[data-step]").dataset.step : null;
    if (idx == null) return;
    const el = $("steps").querySelector(`[data-step="${idx}"]`);
    if (el) el.classList.toggle("lit", on);
  };
  for (const [ev, on] of [["mouseover", true], ["mouseout", false], ["focusin", true], ["focusout", false]]) $("chain").addEventListener(ev, (e) => light(e, on));
  $("chain").addEventListener("click", (e) => {
    const pin = e.target.closest("[data-step]");
    if (pin) $("steps").querySelector(`[data-step="${pin.dataset.step}"]`)?.scrollIntoView({ behavior: reduce ? "auto" : "smooth", block: "center" });
  });

  say("calm", "Hoo. I'm Warden, the analyst. Press Play and I'll work this case in front of you.");
  next(false); // show the alert straight away
  say(...SAY.alert);
})();
