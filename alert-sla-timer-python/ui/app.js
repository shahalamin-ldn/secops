"use strict";

// Everything from alerts and incidents is added to the page as text, never as HTML.

const $ = (id) => document.getElementById(id);
const IN_TOOLBOX = location.pathname.startsWith("/tools/");
if (IN_TOOLBOX) $("toolbox-link").hidden = false;
const MOTION = !window.matchMedia("(prefers-reduced-motion: reduce)").matches;

let state = null;          // last status from the server
let fetchedAt = 0;         // local time (ms) when state arrived
let serverOffset = 0;      // server clock minus local clock, ms
let openIncident = null;   // id of the incident shown in the room
let roomMinimised = false;
const expanded = new Set();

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

async function call(action, body = {}) {
  const res = await fetch(`api/${action}`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
  const data = await res.json();
  if (!res.ok) throw new Error(data.error || "The request failed.");
  return data;
}

function who() {
  try { return localStorage.getItem("sla-who") || "analyst"; } catch { return "analyst"; }
}

// ---- time -----------------------------------------------------------------------

const nowMs = () => Date.now() + serverOffset;
const sinceFetch = () => Math.floor((Date.now() - fetchedAt) / 1000);

function dur(seconds) {
  const neg = seconds < 0;
  let s = Math.abs(Math.trunc(seconds));
  const d = Math.floor(s / 86400); s -= d * 86400;
  const hh = Math.floor(s / 3600); s -= hh * 3600;
  const mm = Math.floor(s / 60); s -= mm * 60;
  const p = (n) => String(n).padStart(2, "0");
  const core = d ? `${d}d ${hh}:${p(mm)}:${p(s)}` : hh ? `${hh}:${p(mm)}:${p(s)}` : `${mm}:${p(s)}`;
  return (neg ? "-" : "") + core;
}

function hoursLeft(seconds) {
  if (seconds < 0) return `${Math.floor(-seconds / 3600)}h overdue`;
  const hh = Math.floor(seconds / 3600);
  const mm = Math.floor((seconds % 3600) / 60);
  return `${hh}h ${String(mm).padStart(2, "0")}m left`;
}

function shortDur(seconds) {
  if (seconds === null || seconds === undefined) return "none yet";
  if (seconds < 3600) return `${Math.round(seconds / 60)} min`;
  return `${(seconds / 3600).toFixed(1)} h`;
}

function clockTime(iso) {
  const d = new Date(iso);
  return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

// ---- loading ----------------------------------------------------------------------

async function refresh() {
  try {
    const data = await call("status");
    state = data;
    fetchedAt = Date.now();
    serverOffset = new Date(data.now).getTime() - fetchedAt;
    draw();
  } catch (err) {
    $("n-status").textContent = err.message;
  }
}

function draw() {
  const m = state.metrics;
  for (const k of ["open", "at_risk", "breached"]) {
    $(`m-${k}`).textContent = String(m[k]);
    $(`m-${k}`).parentElement.classList.toggle("on", m[k] > 0);
  }
  $("m-mtta").textContent = shortDur(m.mtta_s);
  $("m-mttr").textContent = shortDur(m.mttr_s);

  const open = state.alerts.filter((a) => a.status !== "resolved");
  const done = state.alerts.filter((a) => a.status === "resolved");
  $("queue").replaceChildren(...open.map(alertRow));
  $("resolved").replaceChildren(...done.map(alertRow));
  $("resolved-count").textContent = done.length ? `(${done.length})` : "";
  $("empty").hidden = open.length > 0;

  $("policy").replaceChildren(...Object.entries(state.policy).map(([sev, p]) =>
    h("tr", {}, h("td", {}, h("span", { class: `sev ${sev}`, text: sev })), h("td", { text: `${p.name}. ${p.meaning}` }),
      h("td", { text: shortDur(p.ack * 60) }), h("td", { text: shortDur(p.resolve * 60) }))));

  const active = state.incidents.filter((i) => i.status === "active");
  if (active.length) {
    if (!openIncident || !active.find((i) => i.id === openIncident)) openIncident = active[0].id;
  } else {
    openIncident = null;
  }
  drawRoom();
  tick();
}

// ---- the queue --------------------------------------------------------------------

function alertRow(a) {
  const clock = a.active_clock ? a[`${a.active_clock}_clock`] : null;
  const cls = clock ? clock.state : "done";
  const late = clock && clock.remaining_s < 0;
  const lbl = a.active_clock === "ack" ? (late ? "Acknowledge deadline missed" : "Acknowledge within")
    : a.active_clock === "resolve" ? (late ? "Resolve deadline missed" : "Resolve within") : "Resolved";
  const cd = h("span", { class: "cd", "data-rem": clock ? clock.remaining_s : "", "data-total": clock ? clock.minutes * 60 : "" });
  const bar = h("i");
  if (!clock) cd.textContent = `in ${dur(a.resolve_clock.taken_s)} (${a.resolve_clock.state === "met" ? "on time" : "late"})`;
  const details = h("div", { class: "details", hidden: !expanded.has(a.id) },
    a.status !== "resolved" ? h("div", { class: "row" },
      h("input", { placeholder: "How was it dealt with? (needed to resolve)", maxlength: "1000", class: "res-input" }),
      h("button", { type: "button", class: "quiet", text: "Resolve", onclick: (e) => act(e, "resolve", { id: a.id, resolution: e.target.previousSibling.value }) })) : null,
    a.status !== "resolved" ? h("div", { class: "row" },
      h("select", { "aria-label": "New severity" }, ["P1", "P2", "P3", "P4"].filter((s) => s !== a.severity).map((s) => h("option", { value: s, text: s }))),
      h("input", { placeholder: "Why change the severity?", maxlength: "300" }),
      h("button", { type: "button", class: "quiet", text: "Change severity", onclick: (e) => {
        const row = e.target.parentElement;
        act(e, "set_severity", { id: a.id, severity: row.querySelector("select").value, reason: row.querySelector("input").value });
      } })) : null,
    h("div", { class: "row" },
      h("input", { placeholder: "Add a note", maxlength: "1000" }),
      h("button", { type: "button", class: "quiet", text: "Add note", onclick: (e) => act(e, "note", { id: a.id, text: e.target.previousSibling.value }) })),
    a.status !== "resolved" && !a.incident && !["P1", "P2"].includes(a.severity)
      ? h("div", { class: "row" }, h("button", { type: "button", class: "quiet", text: "Declare major incident", onclick: (e) => declare(e, a) }),
        h("span", { class: "hint", text: "For when this turns out to be much worse than it looked." })) : null,
    h("ol", { class: "mini-tl" }, [...a.timeline].reverse().map((t) =>
      h("li", {}, h("span", { class: "mono", text: clockTime(t.time) }), `${t.who}: ${t.text}`))),
    h("span", { class: "status err-line" }));
  const actions = h("div", { class: "a-actions" },
    a.status === "open" ? h("button", { type: "button", class: "primary", text: "Acknowledge", onclick: (e) => act(e, "acknowledge", { id: a.id }) }) : null,
    a.status !== "resolved" && !a.incident && ["P1", "P2"].includes(a.severity)
      ? h("button", { type: "button", class: "declare", text: "Declare major incident", onclick: (e) => declare(e, a) }) : null,
    a.incident ? h("button", { type: "button", class: "quiet", text: `Open ${a.incident}`, onclick: () => { openIncident = a.incident; roomMinimised = false; drawRoom(); } }) : null,
    h("button", { type: "button", class: "quiet", text: expanded.has(a.id) ? "Less" : "More", "aria-expanded": String(expanded.has(a.id)), onclick: () => {
      if (expanded.has(a.id)) expanded.delete(a.id); else expanded.add(a.id);
      draw();
    } }));
  return h("li", { class: `alert ${cls}`, id: `row-${a.id}` },
    h("span", { class: `sev ${a.severity}`, title: state.policy[a.severity].name, text: a.severity }),
    h("div", {}, h("div", { class: "a-title", text: a.title }),
      h("div", { class: "a-meta" }, `${a.id}, from ${a.source}, detected ${clockTime(a.detected_at)}`,
        a.acknowledged_by && a.status !== "resolved" ? `, owned by ${a.acknowledged_by}` : "",
        a.machine_speed ? h("span", { class: "tag", text: "machine speed" }) : null,
        a.ai_related ? h("span", { class: "tag", text: "AI" }) : null)),
    h("div", { class: "clockbox" }, h("span", { class: "lbl", text: lbl }), cd, clock ? h("div", { class: "bar" }, bar) : null),
    actions, details);
}

async function act(e, action, body) {
  const btn = e.target;
  btn.disabled = true;
  try {
    await call(action, { ...body, who: who() });
    await refresh();
  } catch (err) {
    const line = btn.closest(".alert")?.querySelector(".err-line");
    if (line) { line.textContent = err.message; line.classList.add("error"); }
    if (line?.parentElement.hidden) { const row = btn.closest(".alert"); expanded.add(row.id.slice(4)); draw(); }
    else $("n-status").textContent = err.message;
    btn.disabled = false;
  }
}

async function declare(e, alert) {
  e.target.disabled = true;
  try {
    const { incident } = await call("declare", { alert_id: alert.id, who: who() });
    openIncident = incident.id;
    roomMinimised = false;
    theatrics();
    await refresh();
  } catch (err) {
    $("n-status").textContent = err.message;
    e.target.disabled = false;
  }
}

// ---- the incident room ---------------------------------------------------------------

function current() {
  return state?.incidents.find((i) => i.id === openIncident) || null;
}

function drawRoom() {
  const inc = current();
  const bar = $("incident-bar");
  bar.hidden = !inc;
  $("room").hidden = !inc || roomMinimised;
  document.body.classList.toggle("room-open", Boolean(inc) && !roomMinimised);
  if (!inc) return;
  const others = state.incidents.filter((i) => i.status === "active").length - 1;
  $("bar-title").textContent = `Major incident ${inc.id}: ${inc.title}${others > 0 ? ` (+${others} more)` : ""}`;
  $("room-id").textContent = `MAJOR INCIDENT ${inc.id}`;
  $("room-title").textContent = inc.title;
  $("cmd-name").textContent = inc.commander || "not named yet";
  $("cmd-input").placeholder = inc.commander ? "Hand over to..." : "Name";
  $("cmd-set").textContent = inc.commander ? "Hand over" : "Name commander";
  $("flag-pd").hidden = Boolean(inc.personal_data_at);
  $("c-ico-box").classList.toggle("ico", Boolean(inc.personal_data_at));
  $("cl-count").textContent = `${inc.checklist_done}/${inc.checklist_items.length}`;
  $("checklist").replaceChildren(...inc.checklist_items.map((item) => {
    const box = h("input", { type: "checkbox", id: `cl-${item.id}`, checked: Boolean(item.done) });
    box.addEventListener("change", () => roomAct("check", { item: item.id, done: box.checked }));
    const label = h("label", { for: `cl-${item.id}` }, item.text,
      item.done ? h("span", { class: "when", text: `${clockTime(item.done.time)} by ${item.done.who}` }) : null);
    const kill = item.id === "ai_kill" && IN_TOOLBOX && !item.done
      ? h("button", { type: "button", class: "room-btn kill", text: "Cut off all AI agents now", onclick: killSwitch }) : null;
    return h("li", { class: item.done ? "done" : "" }, box, h("div", {}, label, kill));
  }));
  $("timeline").replaceChildren(...[...inc.timeline].reverse().map((t) =>
    h("li", { class: t.kind }, h("span", { class: "meta", text: `${clockTime(t.time)}  ${t.kind}  ${t.who}` }), t.text)));
}

async function roomAct(action, extra) {
  const inc = current();
  if (!inc) return;
  try {
    await call(action, { id: inc.id, who: who(), ...extra });
    $("room-status").textContent = "";
    await refresh();
  } catch (err) {
    $("room-status").textContent = err.message;
    await refresh();
  }
}

// The kill switch: closes the toolbox's agent gateway, so no AI agent can call any tool.
async function killSwitch(e) {
  e.target.disabled = true;
  try {
    const res = await fetch("../../api/gateway/close", { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" });
    const data = await res.json();
    if (!res.ok && res.status !== 409) throw new Error(data.error || "Could not close the gateway.");
    await roomAct("post", { kind: "action", text: res.status === 409 ? "Checked the agent gateway: it was already closed." : `Agent gateway closed. ${data.cancelled || 0} waiting agent requests cancelled. No agent can call any tool until the toolbox is restarted.` });
    await roomAct("check", { item: "ai_kill", done: true });
  } catch (err) {
    $("room-status").textContent = err.message;
    e.target.disabled = false;
  }
}

// ---- the theatrics: a siren and a stamp, only right after someone presses Declare ----

function soundOn() {
  try { return localStorage.getItem("sla-sound") !== "off"; } catch { return true; }
}

function drawSound() {
  const on = soundOn();
  $("sound").textContent = on ? "Sound on" : "Sound off";
  $("sound").setAttribute("aria-pressed", String(on));
}

function siren() {
  if (!soundOn()) return;
  try {
    const ctx = new (window.AudioContext || window.webkitAudioContext)();
    const osc = ctx.createOscillator();
    const gain = ctx.createGain();
    osc.type = "sawtooth";
    gain.gain.value = 0.06;
    osc.connect(gain).connect(ctx.destination);
    const t = ctx.currentTime;
    for (let i = 0; i < 6; i++) {  // six up-and-down sweeps, about three seconds
      osc.frequency.setValueAtTime(620, t + i * 0.5);
      osc.frequency.linearRampToValueAtTime(1100, t + i * 0.5 + 0.25);
      osc.frequency.linearRampToValueAtTime(620, t + i * 0.5 + 0.5);
    }
    gain.gain.setValueAtTime(0.06, t + 2.8);
    gain.gain.linearRampToValueAtTime(0, t + 3.0);
    osc.start(t);
    osc.stop(t + 3.05);
    osc.onended = () => ctx.close();
  } catch { /* no audio available: the screen still says it */ }
}

function theatrics() {
  siren();
  if (!MOTION) return;
  const stamp = $("stamp");
  stamp.hidden = false;
  setTimeout(() => { stamp.hidden = true; }, 1900);
}

// ---- the ticking -----------------------------------------------------------------------

function tick() {
  if (!state) return;
  const gone = sinceFetch();
  for (const cd of document.querySelectorAll(".cd[data-rem]")) {
    if (cd.dataset.rem === "") continue;
    const rem = Number(cd.dataset.rem) - gone;
    const total = Number(cd.dataset.total);
    cd.textContent = rem >= 0 ? dur(rem) : `${dur(-rem)} late`;
    const used = Math.min(1, (total - rem) / total);
    const fill = cd.parentElement.querySelector(".bar i");
    if (fill) fill.style.width = `${Math.max(0, 100 - used * 100)}%`;
    const row = cd.closest(".alert");
    const st = rem < 0 ? "breached" : used >= 0.75 ? "at-risk" : "running";
    if (row && !row.classList.contains(st)) { row.classList.remove("running", "at-risk", "breached"); row.classList.add(st); }
  }
  const inc = current();
  if (inc) {
    $("c-elapsed").textContent = `T+${dur(inc.elapsed_s + gone)}`;
    $("c-declared").textContent = dur(inc.since_declared_s + gone);
    const upd = inc.next_update_s - gone;
    $("c-update-label").textContent = upd >= 0 ? "Next status update due in" : "Status update overdue by";
    $("c-update").textContent = dur(Math.abs(upd));
    $("c-update-box").classList.toggle("overdue", upd < 0);
    $("c-ico").textContent = inc.personal_data_at ? hoursLeft(inc.ico_remaining_s - gone) : "not started";
    $("bar-clock").textContent = `T+${dur(inc.elapsed_s + gone)}`;
    $("bar-update").textContent = upd >= 0 ? `next update in ${dur(upd)}` : `update overdue ${dur(-upd)}`;
  }
}

// ---- new alert form ---------------------------------------------------------------------

let suggestTimer;
async function suggest() {
  const text = $("n-title").value.trim();
  if (text.length < 3) { $("suggestion").replaceChildren(); return; }
  try {
    const r = await call("suggest", { text });
    $("suggestion").replaceChildren(h("strong", { text: `Suggested: ${r.severity} ${state ? state.policy[r.severity].name : ""}` }),
      h("ul", {}, r.reasons.map((x) => h("li", { text: x }))));
  } catch { /* the suggestion is optional */ }
}

async function raise() {
  const body = {
    title: $("n-title").value, source: $("n-source").value || "manual",
    detected_minutes_ago: Number($("n-ago").value) || 0, who: $("n-who").value || who(),
  };
  if ($("n-sev").value) body.severity = $("n-sev").value;
  try {
    try { if ($("n-who").value) localStorage.setItem("sla-who", $("n-who").value); } catch { /* not remembered */ }
    const { alert } = await call("create", body);
    $("n-status").textContent = `Raised ${alert.id} as ${alert.severity}.`;
    $("n-status").classList.remove("error");
    $("n-title").value = "";
    $("suggestion").replaceChildren();
    await refresh();
  } catch (err) {
    $("n-status").textContent = err.message;
    $("n-status").classList.add("error");
  }
}

// ---- wiring ---------------------------------------------------------------------------------

$("toggle-new").addEventListener("click", () => {
  const box = $("new-alert");
  box.hidden = !box.hidden;
  $("toggle-new").setAttribute("aria-expanded", String(!box.hidden));
  if (!box.hidden) $("n-title").focus();
});
$("n-title").addEventListener("input", () => { clearTimeout(suggestTimer); suggestTimer = setTimeout(suggest, 250); });
$("n-save").addEventListener("click", raise);
$("load-sample").addEventListener("click", async () => {
  try {
    const { added } = await call("load_sample", { who: who() });
    $("n-status").textContent = added ? `Loaded ${added} sample alerts.` : "The sample alerts are already in the queue.";
    await refresh();
  } catch (err) { $("n-status").textContent = err.message; }
});
$("bar-open").addEventListener("click", () => { roomMinimised = false; drawRoom(); });
$("room-close").addEventListener("click", () => { roomMinimised = true; drawRoom(); });
document.addEventListener("keydown", (e) => { if (e.key === "Escape" && !$("room").hidden) { roomMinimised = true; drawRoom(); } });
$("sound").addEventListener("click", () => {
  try { localStorage.setItem("sla-sound", soundOn() ? "off" : "on"); } catch { /* not remembered */ }
  drawSound();
});
$("cmd-set").addEventListener("click", () => roomAct("assign", { commander: $("cmd-input").value }).then(() => { $("cmd-input").value = ""; }));
$("flag-pd").addEventListener("click", () => roomAct("flag_personal_data", {}));
$("post-send").addEventListener("click", async () => {
  await roomAct("post", { kind: $("post-kind").value, text: $("post-text").value });
  if (!$("room-status").textContent) $("post-text").value = "";
});
$("post-text").addEventListener("keydown", (e) => { if (e.key === "Enter") $("post-send").click(); });
$("sd-open").addEventListener("click", () => { $("sd-form").hidden = !$("sd-form").hidden; if (!$("sd-form").hidden) $("sd-summary").focus(); });
$("sd-confirm").addEventListener("click", () => roomAct("stand_down", { summary: $("sd-summary").value }).then(() => {
  if (!$("room-status").textContent) { $("sd-summary").value = ""; $("sd-form").hidden = true; }
}));

drawSound();
refresh();
setInterval(tick, 1000);
setInterval(() => { if (document.visibilityState === "visible") refresh(); }, 10000);
