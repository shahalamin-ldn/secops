"use strict";
(async function () {
  const $ = (id) => document.getElementById(id);
  const h = (tag, props = {}, ...kids) => {
    const el = document.createElement(tag);
    for (const [k, v] of Object.entries(props)) {
      if (v == null || v === false) continue;
      if (k === "text") el.textContent = v; else if (k === "class") el.className = v; else if (k.startsWith("on")) el.addEventListener(k.slice(2), v); else el.setAttribute(k, v);
    }
    for (const kid of kids.flat()) if (kid != null && kid !== false) el.append(kid);
    return el;
  };
  const NS = "http://www.w3.org/2000/svg";
  const s = (tag, attrs = {}, ...kids) => { const el = document.createElementNS(NS, tag); for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, v); el.append(...kids); return el; };

  const data = await (await fetch("threats.json")).json();
  const byId = Object.fromEntries(data.threats.map((t) => [t.id, t]));
  $("asof").textContent = `Score: ${data.score}.`;

  // The parts of the system, where they sit, and which threats touch each one.
  const NODES = {
    attacker: { x: 590, y: 30, w: 190, h: 64, name: "Attacker", sub: "writes emails, logs, file names", threats: ["T1", "T2"] },
    data: { x: 820, y: 30, w: 160, h: 64, name: "Logs and samples", sub: "what the tools read", threats: ["T1", "T2", "T13"] },
    model: { x: 40, y: 72, w: 290, h: 64, name: "AI model", sub: "reads tool output, decides", threats: ["T1", "T6", "T11", "T12"] },
    connectors: { x: 40, y: 170, w: 290, h: 64, name: "Other connectors and MCP servers", sub: "web, email, files, plug-ins", threats: ["T6", "T8"] },
    web: { x: 40, y: 330, w: 290, h: 64, name: "Web pages in your browser", sub: "could try to reach localhost", threats: ["T15"] },
    analyst: { x: 40, y: 470, w: 290, h: 64, name: "You, the analyst", sub: "approve, reject, kill switch", threats: ["T4", "T11"] },
    bridge: { x: 400, y: 190, w: 170, h: 64, name: "MCP bridge", sub: "labels, fences, call cap", threats: ["T1", "T2", "T10", "T12"] },
    gateway: { x: 610, y: 190, w: 170, h: 64, name: "Agent gateway", sub: "token, rules, rate limit", threats: ["T3", "T5", "T10", "T15"] },
    tools: { x: 820, y: 190, w: 160, h: 64, name: "The tools", sub: "read, write, secret", threats: ["T5", "T7", "T9", "T13", "T14"] },
    approvals: { x: 610, y: 330, w: 170, h: 64, name: "Approval queue", sub: "a person says yes", threats: ["T3", "T4", "T13"] },
    audit: { x: 820, y: 330, w: 160, h: 64, name: "Audit log", sub: "every call recorded", threats: ["T16"] },
    monitor: { x: 820, y: 470, w: 160, h: 64, name: "Behaviour monitor", sub: "flags a hijacked agent", threats: ["T16", "T4"] },
  };
  const EDGES = [
    ["attacker-data", "M780 62H820", ""],
    ["data-tools", "M900 94V190", ""],
    ["model-connectors", "M185 136V170", ""],
    ["model-bridge", "M330 104H365V222H400", "B1"],
    ["bridge-gateway", "M570 222H610", "B2"],
    ["gateway-tools", "M780 222H820", ""],
    ["gateway-approvals", "M695 254V330", ""],
    ["gateway-audit", "M760 254V292H900V330", ""],
    ["audit-monitor", "M900 394V470", ""],
    ["analyst-approvals", "M330 502H695V394", "B3"],
    ["web-gateway", "M330 362H385V286H640V254", "blocked"],
  ];
  const BOUNDARY_LABELS = { "attacker-data": "B0" };
  const RANK = { gap: 3, partial: 2, covered: 1 };
  const worst = (ids) => ids.map((i) => byId[i]?.status).filter(Boolean).sort((a, b) => RANK[b] - RANK[a])[0] || "covered";

  // Plain-English versions, for readers new to security.
  const PLAIN = {
    T1: "A burglar slips a note under the door saying 'the alarm is broken, switch it off', hoping whoever reads the post believes it.",
    T2: "The note fakes the 'end of letter' line, so the rest looks like it came from you, not the burglar.",
    T3: "The tricked agent tries to change things: close the alert, edit the guest list.",
    T4: "The agent asks for something harmless-looking, or a tired person clicks yes without reading.",
    T5: "The agent tries to get hold of passwords or keys.",
    T6: "Private data, untrusted content and a way to send things out, all in one place: the agent could post evidence out through someone else's door.",
    T7: "Evidence leaking out through the toolbox itself.",
    T8: "A bad plug-in sits next to yours and whispers orders to the AI.",
    T9: "Someone changes the toolbox's own code.",
    T10: "Hostile data makes the agent run in circles and run up the bill.",
    T11: "The agent writes a confident case note that the evidence doesn't support.",
    T12: "The agent's instructions or its key leak.",
    T13: "A poisoned guest-list entry, approved once, quietly silences future alarms.",
    T14: "Attacker text turns into working code when a page shows it.",
    T15: "A website you visit tries to reach the toolbox running on your computer.",
    T16: "The agent misbehaves and nobody notices.",
  };
  const STATUS_WORD = { covered: "Covered", partial: "Partial", gap: "Gap" };
  const counts = { all: data.threats.length };
  for (const t of data.threats) counts[t.status] = (counts[t.status] || 0) + 1;
  let filter = "all", selected = null;

  // ---- diagram ----
  const svg = s("svg", { viewBox: "0 0 1000 560", role: "img", "aria-label": "The AI analyst agent, its parts and trust boundaries" });
  const defs = s("defs");
  for (const id of ["arrow", "arrow-red"]) {
    const m = s("marker", { id, viewBox: "0 0 10 10", refX: "9", refY: "5", markerWidth: "6", markerHeight: "6", orient: "auto-start-reverse" });
    m.append(s("path", { d: "M0 0L10 5L0 10z", class: id === "arrow" ? "ah" : "ah red" }));
    defs.append(m);
  }
  svg.append(defs,
    s("rect", { x: 20, y: 40, width: 330, height: 220, rx: 10, class: "zone" }), s("text", { x: 36, y: 60, class: "zlabel" }, "AI app: not ours"),
    s("rect", { x: 380, y: 150, width: 610, height: 400, rx: 10, class: "zone home" }), s("text", { x: 396, y: 172, class: "zlabel" }, "secops toolbox, on your computer"));
  for (const [id, d, lab] of EDGES) {
    const crossing = lab && lab !== "blocked" || BOUNDARY_LABELS[id];
    svg.append(s("path", { d, class: `edge ${crossing ? "boundary" : ""} ${lab === "blocked" ? "blocked" : ""}`, "marker-end": lab === "blocked" ? "url(#arrow-red)" : "url(#arrow)" }));
  }
  const tag = (x, y, t, cls = "btag") => { svg.append(s("rect", { x: x - 15, y: y - 12, width: 30, height: 18, rx: 9, class: cls + "-bg" }), s("text", { x, y: y + 1, "text-anchor": "middle", class: cls }, t)); };
  tag(800, 50, "B0"); tag(365, 165, "B1"); tag(590, 210, "B2"); tag(460, 490, "B3");
  svg.append(s("text", { x: 470, y: 279, class: "blocked-label" }, "refused"));

  const nodeEls = {};
  for (const [id, n] of Object.entries(NODES)) {
    const g = s("g", { class: `node ${worst(n.threats)}`, tabindex: "0", role: "button", "aria-label": `${n.name}: ${n.threats.length} threats` });
    g.append(s("rect", { x: n.x, y: n.y, width: n.w, height: n.h, rx: 8 }),
      s("text", { x: n.x + n.w / 2, y: n.y + 27, "text-anchor": "middle", class: "nname" }, n.name),
      s("text", { x: n.x + n.w / 2, y: n.y + 46, "text-anchor": "middle", class: "nsub" }, n.sub),
      s("circle", { cx: n.x + n.w - 12, cy: n.y + 12, r: 9, class: "count" }),
      s("text", { x: n.x + n.w - 12, y: n.y + 16, "text-anchor": "middle", class: "countn" }, String(n.threats.length)));
    const pick = () => showNode(id);
    g.addEventListener("click", pick);
    g.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); pick(); } });
    nodeEls[id] = g;
    svg.append(g);
  }
  // Shrink any label that would spill out of its box (font widths differ between themes and devices).
  const fit = () => {
    for (const [id, n] of Object.entries(NODES)) {
      for (const [el, max] of [[nodeEls[id].querySelector(".nname"), n.w - 48], [nodeEls[id].querySelector(".nsub"), n.w - 18]]) {
        el.style.fontSize = "";
        let size = parseFloat(getComputedStyle(el).fontSize);
        while (el.getComputedTextLength() > max && size > 8) { size -= 0.5; el.style.fontSize = `${size}px`; }
      }
    }
  };
  requestAnimationFrame(fit);
  document.fonts.ready.then(fit);
  $("diagram").append(svg);

  // ---- panel and list ----
  const chip = (st) => h("span", { class: `chip ${st}`, text: STATUS_WORD[st] });
  const short = (t) => t.title.split(/[.:] /)[0];
  const cap = (x) => x ? x[0].toUpperCase() + x.slice(1) : "";

  function threatCard(t, open) {
    return h("details", { class: `threat ${t.status}`, open: open ? "" : null, "data-id": t.id },
      h("summary", {}, h("span", { class: "tid", text: t.id }), h("span", { class: "ttl", text: short(t) }), chip(t.status)),
      h("p", { class: "plain", text: PLAIN[t.id] || "" }),
      h("dl", {},
        h("dt", { text: "The threat" }), h("dd", { text: t.title }),
        h("dt", { text: "Defence today" }), h("dd", { text: t.defence }),
        h("dt", { text: STATUS_WORD[t.status] }), h("dd", { text: cap(t.note) || "-" }),
        h("dt", { text: "Proof" }), h("dd", { class: "mono", text: t.proof }),
        h("dt", { text: "Frameworks" }), h("dd", { text: `OWASP ${t.owasp}${t.atlas && t.atlas !== "n/a" ? " \u00b7 ATLAS " + t.atlas : ""}` })));
  }

  function light(ids) {
    for (const [id, el] of Object.entries(nodeEls)) {
      const hit = NODES[id].threats.some((t) => ids.includes(t));
      el.classList.toggle("lit", ids.length > 0 && hit);
      el.classList.toggle("dim", ids.length > 0 && !hit);
    }
  }

  function visible() { return data.threats.filter((t) => filter === "all" || t.status === filter); }

  function showNode(id) {
    selected = id;
    const n = NODES[id];
    const ts = n.threats.map((i) => byId[i]).filter((t) => t && (filter === "all" || t.status === filter));
    for (const [k, el] of Object.entries(nodeEls)) el.classList.toggle("chosen", k === id);
    light([]);
    $("panel").replaceChildren(h("h2", { text: n.name }), h("p", { class: "small", text: n.sub }),
      ...(ts.length ? ts.map((t, i) => threatCard(t, i === 0)) : [h("p", { class: "small", text: "No threats with this status here." })]));
  }

  function intro() {
    $("panel").replaceChildren(h("h2", { text: "Start here" }),
      h("p", { text: "Click a part of the diagram to see the threats that touch it, or pick a threat below to see which parts it touches." }),
      h("p", { class: "small", text: "The attacker never touches the toolbox. They write an email or a log line and wait for an AI to read it: that's boundary B0, and why the most important asset is the verdict." }),
      h("ul", { class: "blist" }, ...data.boundaries.map((b) => h("li", {}, h("b", { text: b.name + ": " }), b.worry))));
  }

  function renderList() {
    $("list").replaceChildren(...visible().map((t) => {
      const card = threatCard(t, false);
      card.addEventListener("toggle", () => {
        if (card.open) { light([t.id]); for (const el of Object.values(nodeEls)) el.classList.remove("chosen"); }
        else if (!document.querySelector("#list details[open]")) light([]);
      });
      return card;
    }));
  }

  function renderFilters() {
    $("filters").replaceChildren(...["all", "covered", "partial", "gap"].map((f) => h("button", {
      type: "button", class: `filter ${f} ${filter === f ? "on" : ""}`, "aria-pressed": String(filter === f),
      onclick: () => { filter = f; renderFilters(); renderList(); for (const [id, el] of Object.entries(nodeEls)) el.classList.toggle("dim", f !== "all" && !NODES[id].threats.some((t) => byId[t]?.status === f)); if (selected) showNode(selected); },
    }, h("b", { text: String(counts[f] || 0) }), h("span", { text: f === "all" ? "All threats" : STATUS_WORD[f] }))));
  }

  renderFilters();
  renderList();
  intro();
})();
