"use strict";

// Everything shown here comes from the toolbox's own API and is added as text, never as HTML.

const $ = (id) => document.getElementById(id);
const SVGNS = "http://www.w3.org/2000/svg";
const REPO = "https://github.com/shahalamin-ldn/secops/tree/main/";
const MOTION = !window.matchMedia("(prefers-reduced-motion: reduce)").matches;
const DECISION_LABEL = {
  "allowed": "allowed", "needs-approval": "needs approval", "blocked": "never", "not-connected": "not connected", "refused": "refused",
};
const RULES = [
  ["allowed", "Allowed", "Read-only analysis of text it is handed. Nothing changes."],
  ["needs-approval", "Needs a person", "Anything that changes something. A person approves each call."],
  ["blocked", "Never", "Anything that creates or shows secrets. Secrets must not pass through an AI model."],
  ["not-connected", "Not connected", "Tools with no gateway connection yet. An agent is never shown them."],
];

let catalogue = null;
let pendingCount = 0;
let readyCount = 0;
let owl = null;
const nodes = new Map();      // tool id or "p<project>" -> {node, halo, stage}
const toolNames = new Map();
let lastSeq = 0;

function h(tag, props, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k === "class") el.className = v;
    else if (k === "text") el.textContent = v;
    else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, v === true ? "" : v);
  }
  for (const kid of kids.flat()) if (kid !== null && kid !== undefined && kid !== false) el.append(kid);
  return el;
}

function s(tag, attrs, text) {
  const el = document.createElementNS(SVGNS, tag);
  for (const [k, v] of Object.entries(attrs || {})) el.setAttribute(k, v);
  if (text !== undefined) el.textContent = text;
  return el;
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// ---- the workflow map -----------------------------------------------------------

function stageMembers(stageId) {
  const built = catalogue.tools.filter((t) => t.stage === stageId);
  const planned = catalogue.planned.filter((p) => p.stage === stageId);
  return { built, planned };
}

function addNode(svg, key, x, y, kind, label) {
  const halo = s("circle", { class: "halo", cx: x, cy: y, r: 16 });
  const node = s("circle", { class: `node ${kind}${kind === "built" ? " checking" : ""}`, cx: x, cy: y, r: kind === "built" ? 7.5 : 4.5,
    tabindex: kind === "built" ? "0" : "-1" });
  node.append(s("title", {}, label));
  svg.append(halo, node);
  nodes.set(key, { node, halo });
  node.addEventListener("mouseenter", () => highlight(key, true));
  node.addEventListener("mouseleave", () => highlight(key, false));
  node.addEventListener("focus", () => highlight(key, true));
  node.addEventListener("blur", () => highlight(key, false));
  if (kind === "built") {
    const go = () => $(`card-${key}`)?.scrollIntoView({ behavior: MOTION ? "smooth" : "auto", block: "center" });
    node.addEventListener("click", go);
    node.addEventListener("keydown", (e) => { if (e.key === "Enter") go(); });
  }
}

function drawMap() {
  const svg = $("map");
  for (const el of [...svg.children]) if (el.tagName !== "desc") el.remove();
  nodes.clear();
  const wide = svg.parentElement.clientWidth >= 760;
  const main = catalogue.stages.filter((st) => st.id !== "test");
  const lab = catalogue.stages.find((st) => st.id === "test");
  const anchors = [];

  if (wide) {
    const W = 1200, top = 74;
    const step = (W - 220) / (main.length - 1);
    main.forEach((st, i) => anchors.push({ st, x: 110 + i * step, y: top }));
    // The lab lane sits just below the deepest stage, so the band has no dead space.
    const depth = Math.max(...main.map((st) => {
      const { built, planned } = stageMembers(st.id);
      return top + 40 + Math.ceil((built.length + planned.length) / 4) * 24 + built.length * 18;
    }));
    const lane = depth + 44, H = lane + 50;
    svg.setAttribute("viewBox", `0 0 ${W} ${H}`);
    svg.append(s("path", { class: "lab-lane", id: "lab-lane",
      d: `M${anchors.at(-1).x} ${top} C${W - 40} ${top} ${W - 40} ${top + 30} ${W - 40} ${top + 60} L${W - 40} ${lane - 30} Q${W - 40} ${lane} ${W - 70} ${lane} L80 ${lane} Q50 ${lane} 50 ${lane - 30} L50 ${top + 30} Q50 ${top} ${anchors[0].x} ${top}` }));
    svg.append(s("path", { class: "track", d: `M${anchors[0].x} ${top} L${anchors.at(-1).x} ${top}` }));
    for (const a of anchors) {
      svg.append(s("text", { class: "stage-name", x: a.x, y: top - 34, "text-anchor": "middle" }, a.st.name));
      svg.append(s("line", { class: "track", x1: a.x, y1: top, x2: a.x, y2: top + 22 }));
      svg.append(s("circle", { class: "anchor", cx: a.x, cy: top, r: 6 }));
      const { built, planned } = stageMembers(a.st.id);
      const all = [...built.map((t) => ["built", t]), ...planned.map((p) => ["planned", p])];
      all.forEach(([kind, item], i) => {
        const col = i % 4, row = Math.floor(i / 4);
        const x = a.x - 36 + col * 24, y = top + 40 + row * 24;
        if (kind === "built") addNode(svg, item.id, x, y, "built", item.name);
        else addNode(svg, `p${item.project}`, x, y, "planned", `Planned: ${item.name}`);
      });
      const rows = Math.ceil(all.length / 4);
      built.forEach((t, k) => svg.append(s("text", { class: "tool-name", id: `label-${t.id}`, x: a.x, y: top + 40 + rows * 24 + 8 + k * 18, "text-anchor": "middle" }, t.name)));
    }
    if (lab) {
      const { built, planned } = stageMembers("test");
      const items = [...built.map((t) => ["built", t]), ...planned.map((p) => ["planned", p])];
      const x0 = 380, x1 = 820;
      items.forEach(([kind, item], i) => {
        const x = items.length > 1 ? x0 + (i * (x1 - x0)) / (items.length - 1) : (x0 + x1) / 2;
        if (kind === "built") addNode(svg, item.id, x, lane, "built", item.name);
        else addNode(svg, `p${item.project}`, x, lane, "planned", `Planned: ${item.name}`);
      });
      svg.append(s("text", { class: "lab-name", x: 600, y: lane + 32, "text-anchor": "middle" }, "Test in the lab: what breaks feeds back into hardening"));
    }
  } else {
    const W = 360, x = 22;
    let y = 50;
    const blocks = [];
    for (const st of main) {
      const { built, planned } = stageMembers(st.id);
      const all = [...built.map((t) => ["built", t]), ...planned.map((p) => ["planned", p])];
      const rows = Math.max(1, Math.ceil(all.length / 8));
      blocks.push({ st, y, all, built, rows });
      anchors.push({ st, x, y });
      y += 30 + rows * 22 + built.length * 18 + 34;
    }
    const labY = y;
    const { built: lb, planned: lp } = stageMembers("test");
    const labItems = [...lb.map((t) => ["built", t]), ...lp.map((p) => ["planned", p])];
    const H = labY + 70;
    svg.setAttribute("viewBox", `0 0 ${W} ${H}`);
    svg.append(s("path", { class: "lab-lane", id: "lab-lane",
      d: `M${x} ${anchors.at(-1).y} L${x} ${labY} Q${x} ${labY + 18} ${x + 18} ${labY + 18} L${W - 30} ${labY + 18} Q${W - 12} ${labY + 18} ${W - 12} ${labY} L${W - 12} 30 Q${W - 12} 14 ${W - 30} 14 L${x + 18} 14 Q${x} 14 ${x} ${anchors[0].y - 8}` }));
    svg.append(s("path", { class: "track", d: `M${x} ${anchors[0].y} L${x} ${anchors.at(-1).y}` }));
    for (const b of blocks) {
      svg.append(s("circle", { class: "anchor", cx: x, cy: b.y, r: 6 }));
      svg.append(s("text", { class: "stage-name", x: x + 18, y: b.y + 6 }, b.st.name));
      b.all.forEach(([kind, item], i) => {
        const col = i % 8, row = Math.floor(i / 8);
        const nx = x + 26 + col * 22, ny = b.y + 30 + row * 22;
        if (kind === "built") addNode(svg, item.id, nx, ny, "built", item.name);
        else addNode(svg, `p${item.project}`, nx, ny, "planned", `Planned: ${item.name}`);
      });
      b.built.forEach((t, k) => svg.append(s("text", { class: "tool-name", id: `label-${t.id}`, x: x + 18, y: b.y + 30 + b.rows * 22 + 4 + k * 18 }, t.name)));
    }
    labItems.forEach(([kind, item], i) => {
      const nx = 60 + i * ((W - 120) / Math.max(1, labItems.length - 1));
      if (kind === "built") addNode(svg, item.id, nx, labY + 18, "built", item.name);
      else addNode(svg, `p${item.project}`, nx, labY + 18, "planned", `Planned: ${item.name}`);
    });
    svg.append(s("text", { class: "lab-name", x: W / 2, y: labY + 50, "text-anchor": "middle" }, "Test in the lab, feeding back into hardening"));
  }

  const pulseTrail = s("circle", { class: "pulse-trail", r: 12, cx: -50, cy: -50 });
  const pulse = s("circle", { class: "pulse", r: 5, cx: -50, cy: -50 });
  svg.append(pulseTrail, pulse);
  mapState.anchors = anchors;
  mapState.pulse = pulse;
  mapState.trail = pulseTrail;
  if (MOTION) $("lab-lane").classList.add("flowing");
  applyHealthToMap();
}

// An "alert" travels from Detect to Report. Each stage it reaches lights up its working tools.
const mapState = { anchors: [], pulse: null, trail: null, start: 0, lastStage: -1 };
const SEGMENT_MS = 1500, PAUSE_MS = 1800;

function animate(now) {
  const a = mapState.anchors;
  if (a.length >= 3 && mapState.pulse) {
    const first = 1; // Detect
    const segments = a.length - 1 - first;
    const cycle = segments * SEGMENT_MS + PAUSE_MS;
    if (!mapState.start) mapState.start = now;
    const t = (now - mapState.start) % cycle;
    if (t < segments * SEGMENT_MS) {
      const pos = t / SEGMENT_MS;
      const i = Math.floor(pos), f = pos - i;
      const eased = f < 0.5 ? 2 * f * f : 1 - Math.pow(-2 * f + 2, 2) / 2;
      const p0 = a[first + i], p1 = a[first + i + 1];
      const x = p0.x + (p1.x - p0.x) * eased, y = p0.y + (p1.y - p0.y) * eased;
      for (const el of [mapState.pulse, mapState.trail]) { el.setAttribute("cx", x); el.setAttribute("cy", y); }
      const reached = f > 0.92 ? first + i + 1 : first + i;
      if (reached !== mapState.lastStage) { mapState.lastStage = reached; flashStage(a[reached].st.id); }
    } else {
      for (const el of [mapState.pulse, mapState.trail]) { el.setAttribute("cx", -50); el.setAttribute("cy", -50); }
      mapState.lastStage = -1;
    }
  }
  requestAnimationFrame(animate);
}

function flashStage(stageId) {
  for (const t of catalogue.tools) {
    if (t.stage !== stageId || t.health?.state !== "ready") continue;
    const n = nodes.get(t.id);
    if (!n) continue;
    n.halo.classList.add("on");
    n.node.classList.add("flash");
    setTimeout(() => { n.halo.classList.remove("on"); n.node.classList.remove("flash"); }, 650);
  }
}

function highlight(key, on) {
  nodes.get(key)?.node.classList.toggle("hl", on);
  ($(`card-${key}`) || $(`plan-${key}`))?.classList.toggle("hl", on);
}

// ---- health checks ----------------------------------------------------------------

function applyHealthToMap() {
  for (const t of catalogue?.tools || []) {
    const n = nodes.get(t.id);
    if (!n || !t.health) continue;
    n.node.classList.remove("checking", "ready", "script", "failed");
    n.node.classList.add(t.health.state);
    $(`label-${t.id}`)?.classList.toggle("failed", t.health.state === "failed");
    const title = n.node.querySelector("title");
    if (title) title.textContent = `${t.name}: ${t.health.detail}`;
  }
}

async function runHealthChecks() {
  let ready = 0;
  for (const t of catalogue.tools) {
    try {
      const res = await fetch(`api/health/${encodeURIComponent(t.id)}`);
      t.health = await res.json();
    } catch {
      t.health = { state: "failed", detail: "No answer from the toolbox" };
    }
    if (t.health.state === "ready") ready += 1;
    readyCount = ready;
    $("st-ready").textContent = String(ready);
    const pill = $(`health-${t.id}`);
    if (pill) {
      pill.className = `health ${t.health.state}`;
      pill.textContent = t.health.state === "ready" ? `Ready, ${t.health.ms} ms`
        : t.health.state === "script" ? "Script" : t.health.state === "failed" ? "Failed" : "Checking";
      pill.title = t.health.detail;
    }
    applyHealthToMap();
    if (MOTION) await sleep(160); // lets each point light in turn rather than all at once
  }
}

// ---- tool cards ---------------------------------------------------------------------

function toolCard(t) {
  const meta = t.runtime === "python"
    ? `Python${t.ui ? ", web page" : ""}${t.tests ? `, ${t.tests} tests` : ""}`
    : "PowerShell script";
  const chips = t.agent.map((r) => h("span", { class: `chip ${r.decision}`, title: r.reason, text: `${r.action}: ${DECISION_LABEL[r.decision]}` }));
  const actions = [];
  if (t.ui) actions.push(h("a", { class: "btn primary", href: `tools/${encodeURIComponent(t.id)}/`, text: "Open tool" }));
  actions.push(h("a", { class: "btn", href: REPO + encodeURIComponent(t.folder), target: "_blank", rel: "noopener noreferrer", text: "Source" }));
  const card = h("article", { class: "card", id: `card-${t.id}` },
    h("div", { class: "card-top" },
      h("h4", { text: t.name }),
      h("span", { class: "health", id: `health-${t.id}`, text: "Checking" })),
    h("p", { class: "summary", text: t.summary }),
    h("p", { class: "meta", text: meta }),
    h("div", { class: "rules-mini" }, h("span", { class: "meta", text: "Agent:" }), chips),
    t.run.length ? h("div", { class: "run" }, t.run.map((cmd) => h("code", { text: cmd }))) : null,
    h("div", { class: "card-actions" }, actions,
      t.run.length ? h("button", { class: "btn", type: "button", text: "Copy command",
        onclick: async (e) => {
          try { await navigator.clipboard.writeText(t.run.join("\n")); e.target.textContent = "Copied"; }
          catch { e.target.textContent = "Copy failed"; }
          setTimeout(() => { e.target.textContent = "Copy command"; }, 1500);
        } }) : null));
  card.addEventListener("mouseenter", () => highlight(t.id, true));
  card.addEventListener("mouseleave", () => highlight(t.id, false));
  return card;
}

function drawStages() {
  const root = $("stages");
  root.replaceChildren(...catalogue.stages.map((st) => {
    const { built, planned } = stageMembers(st.id);
    const plannedList = planned.length ? h("ul", { class: "planned", "aria-label": `Planned ${st.name} tools` },
      planned.map((p) => {
        const li = h("li", { id: `plan-p${p.project}` }, h("span", { text: `#${p.project}` }), p.name);
        li.addEventListener("mouseenter", () => highlight(`p${p.project}`, true));
        li.addEventListener("mouseleave", () => highlight(`p${p.project}`, false));
        return li;
      })) : null;
    return h("section", { class: "stage", id: `stage-${st.id}` },
      h("div", { class: "stage-label" }, h("h3", { text: st.name }), h("p", { text: st.blurb })),
      h("div", { class: "stage-body" }, built.length ? h("div", { class: "cards" }, built.map(toolCard)) : null, plannedList));
  }));
  if (catalogue.problems.length) {
    const box = $("problems");
    box.hidden = false;
    box.replaceChildren(h("strong", { text: "Some tools could not be loaded: " }),
      ...catalogue.problems.map((p) => `${p.folder} (${p.error}) `));
  }
}

// ---- agent rules and audit log ----------------------------------------------------

function drawAgent() {
  const counts = {};
  for (const t of catalogue.tools) for (const r of t.agent) counts[r.decision] = (counts[r.decision] || 0) + 1;
  $("rules").replaceChildren(...RULES.map(([key, title, text]) =>
    h("div", { class: `rule ${key}` },
      h("h3", {}, title, h("b", { text: String(counts[key] || 0) })),
      h("p", { text: text }))));
  const g = catalogue.gateway;
  $("kill-row").hidden = !g.open;
  const gd = $("st-gateway");
  gd.textContent = g.open ? "Open" : "Closed";
  gd.className = g.open ? "open" : "closed";
  $("gateway-line").replaceChildren(
    h("strong", { text: g.open ? "The gateway is open. " : g.killed_at ? "The gateway was shut with the kill switch. " : "The gateway is closed. " }),
    g.killed_at ? `No agent can call any tool until the toolbox is restarted with --agent-gateway (which also issues a new token).` : g.open
      ? `Agents use their own door on port ${g.port}, with the token printed at start-up. They can see ${g.listed_for_agents} actions, make at most ${g.calls_per_minute} calls a minute, and every input is checked against the tool's schema. Changes wait below for you, for up to ${g.approval_minutes} minutes.`
      : `Started with --agent-gateway, agents get their own door on a separate port. It shows them ${g.listed_for_agents} actions, needs a token, allows at most ${g.calls_per_minute} calls a minute, checks every input, and sends anything that changes something to you for approval.`);
}

function fmtTime(iso) {
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

async function pollAudit() {
  if (document.visibilityState !== "visible") return;
  let entries;
  try {
    entries = (await (await fetch(`api/audit?after=${lastSeq}`)).json()).entries;
  } catch { return; }
  if (!entries.length) return;
  const body = $("audit-body");
  const firstLoad = lastSeq === 0;
  for (const e of entries) {
    lastSeq = Math.max(lastSeq, e.seq);
    const row = h("tr", { class: firstLoad ? "" : "new" },
      h("td", { class: "mono", text: fmtTime(e.time) }),
      h("td", { text: e.actor === "agent" ? "Agent" : e.actor === "unknown" ? "Unknown caller" : "Person" }),
      h("td", { text: toolNames.get(e.tool) || e.tool }),
      h("td", { class: "mono", text: e.action }),
      h("td", {}, h("span", { class: `chip ${e.decision}`, text: DECISION_LABEL[e.decision] || e.decision })),
      h("td", {}, `${e.status}${e.ms ? `, ${e.ms} ms` : ""}`, e.note ? h("span", { class: "note", text: e.note }) : null));
    body.prepend(row);
  }
  while (body.children.length > 100) body.lastElementChild.remove();
  $("audit-empty").hidden = body.children.length > 0;
}

// ---- light / dark ----------------------------------------------------------------

function setupThemeToggle() {
  const btn = $("theme-toggle");
  const label = () => { btn.textContent = document.documentElement.dataset.theme === "light" ? "Switch to dark" : "Switch to light"; };
  label();
  btn.addEventListener("click", () => {
    const next = document.documentElement.dataset.theme === "light" ? "dark" : "light";
    document.documentElement.dataset.theme = next;
    try { localStorage.setItem("secops-theme", next); } catch { /* not remembered, still switched */ }
    label();
  });
}

// ---- banners and the kill switch --------------------------------------------------------

let bannerData = [];
let bannerAt = 0;

function clock(seconds) {
  const neg = seconds < 0;
  let t = Math.abs(Math.trunc(seconds));
  const hh = Math.floor(t / 3600); t -= hh * 3600;
  const mm = Math.floor(t / 60); const ss = t - mm * 60;
  const p = (n) => String(n).padStart(2, "0");
  return (neg ? "-" : "") + (hh ? `${hh}:${p(mm)}:${p(ss)}` : `${mm}:${p(ss)}`);
}

async function killSwitch(btn, note) {
  if (btn.dataset.armed !== "yes") {  // two clicks, so it is never pressed by accident
    btn.dataset.armed = "yes";
    btn.textContent = "Click again to cut off all agents";
    setTimeout(() => { if (btn.isConnected) { btn.dataset.armed = ""; btn.textContent = "Cut off all agents"; } }, 4000);
    return;
  }
  btn.disabled = true;
  try {
    const res = await fetch("api/gateway/close", { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || "Could not close the gateway.");
    if (note) note.textContent = `Gateway closed. ${data.cancelled} waiting requests cancelled.`;
    catalogue = await (await fetch("api/tools")).json();
    drawAgent();
    updateOwl();
    pollBanners();
    pollAudit();
    pollApprovals();
  } catch (err) {
    if (note) note.textContent = err.message;
    btn.disabled = false;
  }
}

function drawBanners() {
  $("banners").replaceChildren(...bannerData.map((b) => {
    if (b.level === "p1") {
      const kill = catalogue?.gateway.open ? h("button", { type: "button", class: "btn danger", text: "Cut off all agents" }) : null;
      if (kill) kill.addEventListener("click", () => killSwitch(kill, null));
      return h("div", { class: "banner p1", role: "alert" },
        h("span", { class: "banner-beacon", "aria-hidden": "true" }),
        h("strong", { text: `Major incident ${b.id}: ${b.title}` }),
        h("span", { class: "mono b-elapsed", "data-base": b.elapsed_s }),
        h("span", { class: "b-update", "data-base": b.next_update_s }),
        b.count > 1 ? h("span", { text: `(${b.count} active)` }) : null,
        h("span", { class: "spacer" }), kill,
        b.link ? h("a", { class: "btn", href: b.link, text: "Open incident room" }) : null);
    }
    return h("div", { class: "banner breach" },
      h("strong", { text: `${b.count} alert${b.count === 1 ? " has" : "s have"} missed a deadline` }),
      h("span", { text: `in the ${b.tool_name}.` }), h("span", { class: "spacer" }),
      b.link ? h("a", { class: "btn", href: b.link, text: "Open the queue" }) : null);
  }));
  tickBanners();
}

function tickBanners() {
  const gone = Math.floor((Date.now() - bannerAt) / 1000);
  for (const el of document.querySelectorAll(".b-elapsed")) el.textContent = `T+${clock(Number(el.dataset.base) + gone)}`;
  for (const el of document.querySelectorAll(".b-update")) {
    const left = Number(el.dataset.base) - gone;
    el.textContent = left >= 0 ? `next update in ${clock(left)}` : `status update overdue ${clock(-left)}`;
  }
}

async function pollBanners() {
  if (document.visibilityState !== "visible") return;
  let fresh;
  try { fresh = (await (await fetch("api/banners")).json()).banners; } catch { return; }
  bannerAt = Date.now();
  bannerData = fresh;
  updateOwl();
  const shape = JSON.stringify(fresh.map((b) => [b.level, b.id, b.count, b.title])) + String(catalogue?.gateway.open);
  bannerData = fresh;
  if (shape !== drawBanners.shape || document.querySelector(".banner .btn.danger[data-armed='yes']") === null) {
    if (shape !== drawBanners.shape) { drawBanners.shape = shape; drawBanners(); return; }
  }
  // same banners: just refresh the numbers so an armed kill switch is not reset
  for (const [i, b] of fresh.entries()) {
    const el = $("banners").children[i];
    el?.querySelector(".b-elapsed")?.setAttribute("data-base", b.elapsed_s);
    el?.querySelector(".b-update")?.setAttribute("data-base", b.next_update_s);
  }
  tickBanners();
}

// ---- Warden's mood ----------------------------------------------------------------------

function updateOwl() {
  if (!owl || !catalogue) return;
  const p1 = bannerData.find((b) => b.level === "p1");
  const breach = bannerData.find((b) => b.level === "breach");
  if (catalogue.gateway.killed_at) owl.set("asleep", "Agents cut off. I'm switched off until the toolbox restarts. Zzz.");
  else if (p1) owl.set("alarm", `Major incident ${p1.id}! Everyone to the incident room.`);
  else if (pendingCount) owl.set("alert", `An agent wants to change something (${pendingCount} waiting). It's your call, not mine.`);
  else if (breach) owl.set("worried", `${breach.count} alert${breach.count === 1 ? "" : "s"} missed a deadline. Worth a look.`);
  else if (catalogue.gateway.open) owl.set("calm", `All quiet. ${readyCount} tools passed their self-test. Watching the agent door.`);
  else owl.set("calm", `All quiet. ${readyCount} tools passed their self-test. Agent door closed.`);
}

// ---- approvals ------------------------------------------------------------------------

let approvalIds = "";

function valueText(v) {
  return typeof v === "string" ? v : JSON.stringify(v);
}

function approvalCard(req) {
  const msg = h("span", { class: "approval-msg" });
  const decide = async (decision, btns) => {
    btns.forEach((b) => { b.disabled = true; });
    try {
      const res = await fetch(`api/approvals/${encodeURIComponent(req.id)}`, {
        method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ decision }) });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "That did not work.");
      msg.textContent = decision === "reject" ? "Rejected." : data.result_status === 200 ? "Approved and done." : `Approved, but the tool refused: ${valueText(data.output?.error || data.output)}`;
      setTimeout(pollApprovals, 1200);
      pollAudit();
    } catch (err) { msg.textContent = err.message; btns.forEach((b) => { b.disabled = false; }); }
  };
  const approve = h("button", { type: "button", class: "btn primary", text: "Approve" });
  const reject = h("button", { type: "button", class: "btn", text: "Reject" });
  approve.addEventListener("click", () => decide("approve", [approve, reject]));
  reject.addEventListener("click", () => decide("reject", [approve, reject]));
  const findings = req.preview?.findings || [];
  return h("article", { class: "approval" },
    h("div", { class: "approval-top" },
      h("h4", { text: `${req.tool_name}: ${req.action}` }),
      h("span", { class: "mono small", text: `${req.id}, asked at ${fmtTime(req.created)}` })),
    h("p", { class: "summary", text: req.description }),
    (req.warnings || []).map((w) => h("p", { class: "finding block risk-warning", text: `Careful: ${w.message}` })),
    h("dl", { class: "fields" }, Object.entries(req.input).flatMap(([k, v]) => [h("dt", { text: k }), h("dd", { class: "mono", text: valueText(v) })])),
    req.preview?.error ? h("p", { class: "finding block", text: `The tool says this is not valid: ${req.preview.error}` }) : null,
    findings.length ? h("ul", { class: "findings" }, findings.map((f) =>
      h("li", { class: `finding ${f.level}`, text: `${f.level === "block" ? "Stop" : f.level === "warn" ? "Warning" : "Note"}: ${f.message}${f.technique ? ` (${f.technique})` : ""}` }))) : null,
    h("div", { class: "card-actions" }, approve, reject, msg));
}

async function pollApprovals() {
  if (document.visibilityState !== "visible") return;
  let requests;
  try { requests = (await (await fetch("api/approvals")).json()).requests; } catch { return; }
  pendingCount = requests.length;
  updateOwl();
  const ids = requests.map((r) => r.id).join(",");
  if (ids === approvalIds) return; // leave cards alone while someone is reading them
  approvalIds = ids;
  $("approvals").hidden = requests.length === 0;
  $("approval-list").replaceChildren(...requests.map(approvalCard));
}

// ---- start ----------------------------------------------------------------------------

async function start() {
  setupThemeToggle();
  owl = Warden.mount($("warden"), $("warden-says"));
  try {
    catalogue = await (await fetch("api/tools")).json();
  } catch {
    $("stages").textContent = "The toolbox server is not answering. Start it with python -m toolbox.";
    return;
  }
  for (const t of catalogue.tools) toolNames.set(t.id, t.name);
  $("st-planned").textContent = String(catalogue.planned.length);
  drawStages();
  drawAgent();
  drawMap();
  let resizeTimer;
  let lastWide = $("map").parentElement.clientWidth >= 760;
  window.addEventListener("resize", () => {
    clearTimeout(resizeTimer);
    resizeTimer = setTimeout(() => {
      const wide = $("map").parentElement.clientWidth >= 760;
      if (wide !== lastWide) { lastWide = wide; drawMap(); }
    }, 150);
  });
  await runHealthChecks();
  updateOwl();
  if (MOTION) requestAnimationFrame(animate);
  $("kill").addEventListener("click", () => killSwitch($("kill"), $("kill-note")));
  pollAudit();
  pollApprovals();
  pollBanners();
  setInterval(() => { pollAudit(); pollApprovals(); }, 2500);
  setInterval(pollBanners, 5000);
  setInterval(tickBanners, 1000);
  document.addEventListener("visibilitychange", () => { pollAudit(); pollApprovals(); });
}

start();
