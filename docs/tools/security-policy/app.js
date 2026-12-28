"use strict";
// Security policy generator page. Everything from the server or the form is added as text, never as HTML.
let current = null;

function paper(p) {
  current = p;
  put($("paper"), h("h2", { text: p.title }), h("p", { class: "meta", text: p.meta }), h("p", { text: p.scope }),
    p.rules.map((r) => h("p", {}, h("b", { text: `${r.heading}. ` }), `${r.rule} `, h("i", { text: r.why }))),
    h("p", { class: "report" }, h("b", { text: `${p.report.heading}. ` }), p.report.text), h("p", { class: "meta", text: p.exceptions }));
  $("size").textContent = `${p.words} words. ${p.one_page ? "Fits on one page." : "Runs over one page."}`;
  put($("promises"), p.promises.map((x) => h("li", { text: x })));
}

function result(r) {
  const list = (title, rows, f) => rows.length ? [h("h3", { text: title }), h("div", {}, rows.map(f))] : null;
  put($("result"), h("p", { class: "headline", text: r.headline }), h("p", { class: "small", text: r.length }),
    list("In the wording", r.wording, (f) => h("div", { class: "item" }, h("span", { class: "mark", text: f.kind }), h("div", {}, h("b", { text: f.title }), f.quote ? h("q", { text: f.quote }) : null, h("p", { text: f.fix })))),
    list("Missing", r.missing, (f) => h("div", { class: "item" }, h("span", { class: "mark", text: "Missing" }), h("div", {}, h("b", { text: f.title }), h("p", { text: f.fix })))),
    r.has.length ? h("p", { class: "small", text: `Already covered: ${r.has.join(", ")}.` }) : null);
}

async function start() {
  const res = await fetch("sample.txt");
  const d = res.ok ? JSON.parse(await res.text()) : await call("example", {});
  const f = $("form").elements;
  put($("choices"), Object.entries(d.choices).map(([k, t]) => h("label", {}, h("input", { type: "checkbox", name: k }), ` ${t}`)));
  for (const [k, v] of Object.entries(d.answers)) if (typeof v === "boolean") f[k].checked = v; else f[k].value = v;
  paper(d.policy);
  if (!$("text").value) $("text").value = d.old;
}

$("form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const a = {};
  for (const el of $("form").elements) if (el.name) a[el.name] = el.type === "checkbox" ? el.checked : el.value;
  try { say("Writing\u2026"); paper(await call("generate", a)); say("Your policy is ready."); $("paper").scrollIntoView({ block: "start" }); } catch (e) { say(e.message, true); $("msg").scrollIntoView({ block: "center" }); }
});
$("print").addEventListener("click", () => print());
$("copy").addEventListener("click", async () => {
  try { await navigator.clipboard.writeText(current.markdown); $("copy").textContent = "Copied"; setTimeout(() => { $("copy").textContent = "Copy the text"; }, 1500); } catch { $("copy").textContent = "Couldn't copy"; }
});
$("run").addEventListener("click", async () => {
  try { result(await call("check", { text: $("text").value })); } catch (e) { put($("result"), h("p", { class: "headline", text: e.message })); }
});
start().catch(() => say("Couldn't load the example. Fill in the form instead.", true));
