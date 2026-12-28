"use strict";
// AI security auditor page. Everything from the server is added as text, never as HTML.
const POWERS = [["send", "Send messages or files"], ["pay", "Move money"], ["delete", "Delete things"], ["run", "Run commands"], ["change", "Change settings"]];
const WORD = { pass: "Pass", advisory: "Advisory", fail: "Fail", "not checked": "Not checked" };
const calm = matchMedia("(prefers-reduced-motion: reduce)").matches;
let run = 0;

function use(system, text) { $("system").value = system; $("out").hidden = true; say(text); }
function press(id) { document.querySelectorAll("#picker button").forEach((b) => b.setAttribute("aria-pressed", String(b.dataset.id === id))); }

async function loadSamples() {
  const r = await fetch("sample.txt");
  const { samples } = r.ok ? JSON.parse(await r.text()) : await call("samples", {});
  const pick = (s) => { press(s.id); use(s.system, `${s.title}. ${s.blurb} Press Start the audit.`); };
  put($("picker"), samples.map((s, i) => h("button", { type: "button", class: "quiet chip", "data-id": s.id, "aria-pressed": "false", onclick: () => pick(s), text: `${i + 1}. ${s.title}` })));
  if (!$("system").value) pick(samples[0]);
}

function show(r, again) {
  const mine = ++run;
  $("out").hidden = false; $("after").hidden = true;
  put($("steps"));
  const finish = () => {
    if (mine !== run) return;
    $("after").hidden = false;
    $("verdict").className = `verdict ${r.result}`;
    put($("verdict"), h("p", { class: "headline", text: `${r.system}${again ? ", after the fixes" : ""}` }), h("p", { class: "result", text: r.headline }));
    put($("sheet"), r.sheet.map((x) => h("div", { class: `row ${x.status.replace(" ", "-")}` }, h("span", { class: "mark", text: WORD[x.status] }), h("div", {}, h("b", { text: x.question }), h("p", { text: x.note })))));
    $("stories-panel").hidden = !r.stories.length;
    put($("stories"), r.stories.map((s) => h("div", { class: "story" }, h("h3", { text: s.title }), h("ol", {}, s.steps.map((t) => h("li", { text: t }))), h("p", {}, h("b", { text: "Break the chain: " }), s.break_it))));
    $("fixes-panel").hidden = !r.fixes.length;
    put($("fixes"), r.fixes.map((f) => h("li", {}, h("b", { text: f.for }), h("p", { text: f.fix }))));
    $("fixed").hidden = !!again;
    $("note").textContent = r.note;
    say("");
  };
  const step = (i) => {
    if (mine !== run) return;
    if (i === r.steps.length) { finish(); return; }
    const s = r.steps[i];
    $("steps").append(h("li", {}, h("p", { class: "why", text: s.why }), h("p", { class: "did", text: `Used ${s.tool}` }), h("p", { class: "learned", text: s.learned })));
    if (calm) step(i + 1); else setTimeout(() => step(i + 1), 550);
  };
  step(0);
}

async function audit(action) {
  try {
    say("Auditing\u2026");
    const r = await call(action, { system: $("system").value });
    if (action === "fixed") { show(r.result, true); $("steps").scrollIntoView({ block: "start", behavior: calm ? "auto" : "smooth" }); } else show(r);
  } catch (e) { say(e.message, true); $("out").hidden = true; }
}

put($("powers"), POWERS.map(([k, t]) => h("div", { class: "power" }, h("label", {}, h("input", { type: "checkbox", name: `do_${k}` }), ` ${t}`), h("label", { class: "small" }, h("input", { type: "checkbox", name: `ask_${k}` }), " a person approves it first"))));
$("form").addEventListener("submit", (ev) => {
  ev.preventDefault();
  const f = $("form").elements, on = (n) => f[n].checked;
  const d = {
    name: f.name.value.trim() || "My AI assistant",
    reads: [on("outside") ? { what: "messages from strangers", from: "outside" } : { what: "our own content", from: "inside" }],
    can_see: [{ what: on("private") ? "private data" : "nothing sensitive", private: on("private") }],
    actions: POWERS.filter(([k]) => on(`do_${k}`)).map(([k]) => ({ name: k, does: k, approval: on(`ask_${k}`) })),
    memory: { keeps: on("memory"), from: on("outside") ? "outside" : "inside" },
    controls: { own_account: on("own_account"), content_firewall: on("content_firewall"), logging: on("logging"), off_switch: on("off_switch"), attack_tested: on("attack_tested"), owner: f.owner.value.trim() },
  };
  press(null);
  use(JSON.stringify(d, null, 2), "Your description is ready. Press Start the audit.");
  $("run").focus();
});
$("run").addEventListener("click", () => audit("audit"));
$("fixed").addEventListener("click", () => audit("fixed"));
$("system").addEventListener("input", () => { press(null); $("out").hidden = true; });
loadSamples().catch(() => say("Couldn't load the examples. Describe your own system instead.", true));
