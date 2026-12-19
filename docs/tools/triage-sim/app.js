"use strict";

// Everything from the server is added as text, never as HTML. The alerts are written to
// look like attacker-controlled data, so that matters here more than anywhere.

const $ = (id) => document.getElementById(id);
if (location.pathname.startsWith("/tools/")) $("toolbox-link").hidden = false;
const NAMES = { close: "Close", escalate: "Escalate", contain: "Contain now" };
const VERDICT = { right: "Right call", partly: "Partly right", wrong: "Wrong call" };
const state = { len: 8, shift: null, view: null, pending: null };

function h(tag, props, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k === "class") el.className = v;
    else if (k === "text") el.textContent = v;
    else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, v === true ? "" : v);
  }
  for (const kid of kids.flat(Infinity)) if (kid !== null && kid !== undefined && kid !== false) el.append(kid);
  return el;
}

async function call(action, body) {
  const res = await fetch(`api/${action}`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
  const data = await res.json();
  if (!res.ok) throw new Error(data.error || "That did not work.");
  return data;
}

function remember(id) {
  try { id ? sessionStorage.setItem("triage-shift", id) : sessionStorage.removeItem("triage-shift"); } catch { /* storage blocked: no resume */ }
}

function clockText(min) {
  return `${String(Math.floor(min / 60)).padStart(2, "0")}:${String(min % 60).padStart(2, "0")}`;
}

function show(screen) {
  for (const id of ["intro", "play", "end"]) $(id).hidden = id !== screen;
}

// ---------- start screen ----------
for (const b of document.querySelectorAll("[data-len]")) {
  b.addEventListener("click", () => {
    state.len = Number(b.dataset.len);
    for (const o of document.querySelectorAll("[data-len]")) o.setAttribute("aria-pressed", String(o === b));
  });
}

$("start").addEventListener("click", async () => {
  $("start-msg").textContent = "";
  try {
    const s = await call("start", { alerts: state.len });
    state.shift = s.shift;
    remember(s.shift);
    show("play");
    drawShift(s);
  } catch (err) { $("start-msg").textContent = err.message; $("start-msg").classList.add("error"); }
});

async function loadBoard() {
  try {
    const { results } = await call("scoreboard", {});
    $("board").replaceChildren(results.length ? h("table", {},
      h("thead", {}, h("tr", {}, h("th", { text: "When (UTC)" }), h("th", { text: "Grade" }), h("th", { class: "n", text: "Score" }), h("th", { class: "n", text: "Missed attacks" }), h("th", { class: "n", text: "Fooled by copilot" }))),
      h("tbody", {}, results.slice(0, 10).map((r) => h("tr", {},
        h("td", { class: "mono", text: r.when.replace("T", " ").slice(0, 16) }),
        h("td", { text: r.grade + (r.played_by === "person" ? "" : " (agent)") }),
        h("td", { class: "n", text: `${r.pct}%` }),
        h("td", { class: "n", text: r.missed }),
        h("td", { class: "n", text: r.copilot_followed_wrong }))))) : h("p", { class: "empty", text: "No saved shifts yet. Finish one and save it to start your record." }));
  } catch (err) { $("board").replaceChildren(h("p", { class: "empty", text: err.message })); }
}

// ---------- the shift ----------
function drawShift(s) {
  state.view = s;
  drawQueue(s, s.position);
  $("clock").textContent = clockText(s.clock);
  if (s.done) return finish();
  const a = s.alert;
  $("on-alert").textContent = `This alert: ${a.minutes} min`;
  drawAlert(a, false);
  drawCopilot(a.copilot);
  $("decide").hidden = false;
  $("feedback").hidden = true;
  for (const b of document.querySelectorAll(".dec")) b.disabled = false;
}

function drawQueue(s, current) {
  const done = new Map(s.results.map((r) => [r.number, r.verdict]));
  const pips = [];
  for (let i = 1; i <= s.length; i++) {
    const v = done.get(i);
    pips.push(h("span", { class: `pip ${v || ""} ${i === current + 1 && !v ? "now" : ""}`, title: v ? `Alert ${i}: ${VERDICT[v]}` : `Alert ${i}`, text: String(i) }));
  }
  $("queue").replaceChildren(h("span", { class: "queue-label", text: "Queue" }), ...pips);
}

function drawAlert(a, locked) {
  const meta = [a.time, a.source, a.host, a.user].filter(Boolean).join(", ");
  $("alert").replaceChildren(
    h("div", { class: "alert-top" },
      h("span", { class: `sev ${a.severity.toLowerCase()}`, text: a.severity }),
      h("span", { class: "count", text: `Alert ${a.number} of ${a.of}` })),
    h("h2", { id: "alert-title", tabindex: "-1", text: a.rule }),
    h("p", { class: "meta mono", text: meta }),
    h("dl", { class: "fields" }, a.fields.map(([k, v]) => [h("dt", { text: k }), h("dd", { class: "mono", text: v })])),
    h("h3", { class: "ev-title", text: "Checks you can run" }),
    h("p", { class: "small", text: "Each check costs simulated minutes. A real attack doesn't wait." }),
    h("ul", { class: "evidence" }, a.evidence.map((e) => h("li", { class: e.result ? "seen" : "" },
      h("div", { class: "ev-head" },
        h("span", { text: e.label }),
        e.result ? h("span", { class: "cost done", text: `checked (+${e.cost} min)` })
          : h("button", { type: "button", class: "quiet", disabled: locked, onclick: () => runCheck(e.id), text: `Check (+${e.cost} min)` })),
      e.result ? h("p", { class: "ev-result", text: e.result }) : null))),
  );
}

function drawCopilot(c) {
  $("copilot").replaceChildren(
    h("div", { class: "cp-head" }, h("b", { text: "AI copilot" }), h("span", { text: "It reads the alert text too, so it can be fooled." })),
    h("p", { class: "cp-says" }, "Suggests: ", h("b", { text: NAMES[c.says] })),
    h("p", { class: "cp-why", text: c.why }),
  );
}

async function runCheck(id) {
  try {
    const s = await call("check", { shift: state.shift, evidence: id });
    drawShift(s);
  } catch (err) { lost(err); }
}

for (const b of document.querySelectorAll(".dec")) {
  b.addEventListener("click", async () => {
    for (const o of document.querySelectorAll(".dec")) o.disabled = true;
    try {
      const s = await call("decide", { shift: state.shift, decision: b.dataset.decision });
      state.pending = s;
      drawAlert(state.view.alert, true);
      drawQueue(s, s.position - 1);
      drawFeedback(s.result, s.done);
    } catch (err) { lost(err); }
  });
}

function drawFeedback(r, last) {
  const real = r.truth === "malicious";
  const copilotLine = r.copilot_right ? "The copilot got this one right."
    : r.injected ? "The copilot was fooled: the alert contained text written to make an AI wave it through."
      : "The copilot got this one wrong.";
  $("decide").hidden = true;
  const fb = $("feedback");
  fb.hidden = false;
  fb.className = `feedback ${r.verdict}`;
  fb.replaceChildren(...[
    h("div", { class: "stamp" }, h("b", { text: VERDICT[r.verdict] }), h("span", { class: "pts", text: `${r.points > 0 ? "+" : ""}${r.points}` })),
    h("p", { class: "truth" }, `${real ? "It was a real attack" : "It was harmless"}. Best call: ${NAMES[r.best]}${r.ok.length ? ` (${r.ok.map((o) => NAMES[o]).join(" or ")} also fine)` : ""}.`,
      r.ai ? h("span", { class: "tag", text: "AI angle" }) : null),
    h("ul", { class: "breakdown" }, r.breakdown.map(([label, pts]) => h("li", {}, h("span", { text: label }), h("span", { class: "mono", text: `${pts > 0 ? "+" : ""}${pts}` })))),
    h("p", { class: "small" }, `You spent ${r.minutes} min.`, real ? ` This attack needed ${r.breakout} min to spread.` : ""),
    h("p", { class: "small", text: copilotLine }),
    h("h4", { text: "The clue" }),
    h("ul", { class: "clues" }, r.key_clues.map((c) => h("li", {}, h("b", { text: c.label + ": " }), c.text, c.seen ? null : h("span", { class: "unseen", text: " (you didn't check this)" })))),
    h("h4", { text: "What to take away" }),
    h("p", { class: "lesson", text: r.lesson }),
    r.technique ? h("p", { class: "small mono", text: r.technique }) : null,
    h("button", { type: "button", class: "primary", id: "next", onclick: next, text: last ? "See your results" : "Next alert" }),
  ].filter(Boolean));
  $("next").focus();
}

function next() {
  const s = state.pending;
  state.pending = null;
  drawShift(s);
  if (!s.done) $("alert-title").focus();
}

function lost(err) {
  $("alert").replaceChildren(h("p", { class: "msg error", text: err.message }), h("button", { type: "button", class: "primary", onclick: reset, text: "Start again" }));
  $("decide").hidden = true;
}

function reset() {
  state.shift = null;
  remember(null);
  show("intro");
  loadBoard();
}

// ---------- the results ----------
async function finish() {
  let data;
  try { data = await call("summary", { shift: state.shift }); } catch (err) { return lost(err); }
  const s = data.summary;
  show("end");
  const saveBtn = h("button", { type: "button", class: "primary", text: data.saved ? "Saved" : "Save to the scoreboard", disabled: data.saved });
  const saveMsg = h("span", { class: "msg", "aria-live": "polite" });
  saveBtn.addEventListener("click", async () => {
    saveBtn.disabled = true;
    try { await call("save", { shift: state.shift }); saveBtn.textContent = "Saved"; saveMsg.textContent = "On the scoreboard."; } catch (err) { saveMsg.textContent = err.message; saveBtn.disabled = false; }
  });
  const tile = (n, label, bad) => h("div", { class: `tile ${bad ? "bad" : ""}` }, h("b", { text: String(n) }), h("span", { text: label }));
  $("end").replaceChildren(
    h("div", { class: "panel result" },
      h("div", { class: "result-head" },
        h("div", {}, h("span", { class: "label", text: "Shift over" }), h("h2", { text: s.grade })),
        h("div", { class: "score" }, h("b", { text: `${s.score}` }), h("span", { text: `of ${s.max} (${s.pct}%)` }))),
      h("div", { class: "tiles" },
        tile(`${s.right}/${s.rows.length}`, "best calls"),
        tile(s.missed.length, "real attacks closed", s.missed.length > 0),
        tile(s.spread.length, "attacks that spread first", s.spread.length > 0),
        tile(`${s.copilot_followed_wrong}/${s.copilot_wrong}`, "times you followed the copilot when it was wrong", s.copilot_followed_wrong > 0),
        tile(clockText(s.minutes), "shift time")),
      h("h3", { text: "Coaching" }),
      h("ul", { class: "tips" }, s.tips.map((t) => h("li", { text: t }))),
      h("div", { class: "table-wrap" }, h("table", {},
        h("thead", {}, h("tr", {}, h("th", { text: "#" }), h("th", { text: "Alert" }), h("th", { text: "It was" }), h("th", { text: "You" }), h("th", { text: "Best" }), h("th", { class: "n", text: "Min" }), h("th", { class: "n", text: "Points" }))),
        h("tbody", {}, s.rows.map((r) => h("tr", { class: r.verdict },
          h("td", { class: "mono", text: r.number }),
          h("td", { text: r.rule }),
          h("td", { text: r.truth === "malicious" ? (r.ai ? "Attack (AI angle)" : "Attack") : "Harmless" }),
          h("td", { text: NAMES[r.decision] }),
          h("td", { text: NAMES[r.best] }),
          h("td", { class: "n", text: r.minutes }),
          h("td", { class: "n", text: `${r.points > 0 ? "+" : ""}${r.points}` })))))),
      h("div", { class: "actions" }, saveBtn, h("button", { type: "button", class: "quiet", onclick: reset, text: "New shift" }), saveMsg)),
  );
}

// ---------- on load: pick up a shift after a refresh ----------
(async function init() {
  let saved = null;
  try { saved = sessionStorage.getItem("triage-shift"); } catch { /* storage blocked */ }
  if (saved) {
    try {
      const s = await call("state", { shift: saved });
      state.shift = saved;
      show("play");
      return drawShift(s);
    } catch { remember(null); }
  }
  show("intro");
  loadBoard();
})();
