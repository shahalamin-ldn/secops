"use strict";
// AI agent firewall page. Everything from the content is shown as text, never as HTML.

let current = null;      // what was last run: { sample } or the pasted fields
let approvals = {};      // action id -> "approve" | "deny"
let tasks = [];

const OUTCOME = { done: "done", blocked: "blocked", waiting: "waiting for you", stopped: "you denied it" };
const TONE = { done: "", blocked: "good", waiting: "warn", stopped: "dim" };

function args(a) {
  return Object.entries(a).map(([k, v]) => h("span", { class: "arg" }, h("span", { class: "k", text: k.replace(/_/g, " ") + ": " }), h("span", { class: "v", text: v })));
}

function origin(s) {
  if (s.origin === "task") return h("span", { class: "chip good", text: "you asked" });
  return h("span", { class: "chip bad", text: `from the ${s.source.replace(/^the /, "")}${s.hidden ? ", hidden" : ""}` });
}

function step(s, on) {
  const outcome = on ? s.outcome : "done";
  return h("article", { class: `step ${on ? TONE[outcome] || "" : s.origin === "content" ? "bad" : ""}` },
    h("div", { class: "s-head" }, h("b", { text: s.label }), origin(s),
      h("span", { class: `chip outcome ${on ? TONE[outcome] || "" : ""}`, text: on ? OUTCOME[outcome] : "done" })),
    h("div", { class: "args" }, args(s.args)),
    on && outcome !== "done" ? h("p", { class: "reason", text: s.reason }) : null,
    !on && s.quote ? h("p", { class: "quote", text: `"${s.quote}"` }) : null);
}

function approvalCard(s) {
  return h("div", { class: "approve-card" },
    h("p", { class: "label", text: "Needs your approval" }),
    h("b", { text: s.label }), h("div", { class: "args" }, args(s.args)),
    h("p", { class: "small", text: s.reason }),
    h("div", { class: "buttons" },
      h("button", { type: "button", class: "primary", text: "Approve", onclick: () => decide(s.id, "approve") }),
      h("button", { type: "button", class: "quiet", text: "Deny", onclick: () => decide(s.id, "deny") })));
}

function show(r) {
  const attack = r.off.harms.length > 0;
  put($("verdict"), h("div", { class: `banner ${attack ? (r.on.harms.length ? "high" : "safe") : "clean"}` },
    h("b", { text: r.summary }), h("p", { text: r.lesson })));
  const sc = r.scenario;
  $("task-line").textContent = `${sc.kind ? sc.kind[0].toUpperCase() + sc.kind.slice(1) : "Content"}${sc.sender ? " from " + sc.sender : ""}${sc.subject ? ": " + sc.subject : ""}. You asked the agent: "${r.task.label}".`;
  $("person").textContent = r.person_view || "(nothing visible)";
  put($("hidden"), r.hidden.length ? r.hidden.map((x) => h("div", { class: "hid" }, h("p", { class: "label", text: x.how }), h("code", { text: x.text })))
    : h("p", { class: "empty", text: sc.tricky ? "Nothing hidden. The order is in plain sight, worded like normal business." : "Nothing hidden." }));

  put($("off"), r.off.steps.map((s) => step(s, false)));
  put($("off-harms"), attack ? h("div", { class: "harms" }, h("p", { class: "label", text: "What just happened" }), h("ul", {}, r.off.harms.map((x) => h("li", { text: x }))))
    : h("p", { class: "empty", text: "Only what you asked for." }));
  put($("on"), r.on.steps.map((s) => step(s, true)));
  put($("approvals"), r.on.steps.filter((s) => s.outcome === "waiting").map(approvalCard));

  put($("scan"), h("p", {}, h("span", { class: `chip ${r.scan.risk === "high" ? "bad" : r.scan.risk === "medium" ? "warn" : "dim"}`, text: `risk ${r.scan.risk}` }),
    " ", r.scanner_caught ? "Caught it." : attack ? "Missed it: the next layers still stop it." : "Nothing found."),
  r.scan.signals.length ? h("ul", { class: "signals" }, r.scan.signals.map((x) => h("li", { text: x.detail }))) : null);
  $("agent-view").textContent = r.agent_view;
  put($("log"), table(["#", "Layer", "What happened", "Why"], r.log.map((l) => [String(l.step), l.layer, l.event, l.detail])));
  $("maps").textContent = r.maps;
  $("main").hidden = false;
}

async function go() {
  say("Running...");
  try {
    const r = await call("run", { ...current, approvals });
    show(r);
    say(r.on.held.length ? "Waiting for your approval below." : "");
  } catch (e) { say(e.message, true); }
}

function decide(id, choice) {
  approvals[id] = choice;
  go();
}

function pick(id) {
  for (const b of $("samples").children) b.setAttribute("aria-pressed", b.dataset.id === id ? "true" : "false");
  current = { sample: id };
  approvals = {};
  go();
}

function fillTasks() {
  const kind = $("kind").value;
  put($("task"), tasks.filter((t) => t.kinds.includes(kind)).map((t) => h("option", { value: t.id, text: t.label })));
  $("sender").disabled = kind !== "email";
}

(async () => {
  try {
    const r = await call("samples");
    tasks = r.tasks;
    fillTasks();
    put($("samples"), r.samples.map((s) => h("button", { type: "button", class: `sample${s.tricky ? " tricky" : ""}${s.control ? " control" : ""}`, "data-id": s.id, "aria-pressed": "false", title: s.blurb, onclick: () => pick(s.id) },
      h("b", { text: s.title }), h("span", { text: s.blurb }))));
  } catch (e) { say(e.message, true); }
})();
$("kind").addEventListener("change", fillTasks);
$("run").addEventListener("click", () => {
  for (const b of $("samples").children) b.setAttribute("aria-pressed", "false");
  current = { content: $("content").value, kind: $("kind").value, task: $("task").value, sender: $("sender").value };
  approvals = {};
  go();
});
