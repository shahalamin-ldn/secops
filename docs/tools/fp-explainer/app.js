"use strict";
let meta = null;
let timer = null;
const FIELDS = ["rule", "severity", "time", "host", "user", "details"];

function evidenceRow(e = { type: "change-ticket", detail: "" }) {
  const sel = h("select", { class: "input type", "aria-label": "Evidence type" }, Object.entries(meta.evidence_types).map(([k, v]) => h("option", { value: k, text: v })));
  sel.value = e.type;
  const row = h("div", { class: "ev" }, sel, h("input", { class: "input detail", "aria-label": "Details", value: e.detail || "", placeholder: "What it shows" }),
    h("button", { type: "button", class: "quiet", "aria-label": "Remove", text: "Remove", onclick: () => { row.remove(); schedule(); } }));
  return row;
}

function fill(s) {
  for (const k of FIELDS) $(k).value = s.alert[k] || (k === "severity" ? "P3" : "");
  $("aid").value = s.alert.id || "";
  $("reason").value = s.reason;
  $("analyst").value = s.analyst || "";
  put($("evidence"), s.evidence.map(evidenceRow));
  run();
}

function request() {
  const alert = Object.fromEntries(FIELDS.map((k) => [k, $(k).value]));
  alert.id = $("aid").value;
  return { alert, reason: $("reason").value, analyst: $("analyst").value,
    evidence: [...document.querySelectorAll(".ev")].map((r) => ({ type: r.querySelector(".type").value, detail: r.querySelector(".detail").value })) };
}

function schedule() { clearTimeout(timer); timer = setTimeout(run, 200); }

async function run() {
  try { draw(await call("explain", request())); } catch (err) { put($("result"), h("p", { class: "msg error", text: err.message })); }
}

function draw(r) {
  const copy = h("button", { type: "button", class: "quiet", text: "Copy note", disabled: !r.allowed });
  copy.addEventListener("click", async () => { try { await navigator.clipboard.writeText(r.note); copy.textContent = "Copied"; } catch { copy.textContent = "Select and copy"; } });
  const lvl = { pass: "good", warn: "warn", block: "bad" };
  put($("result"),
    h("div", { class: `verdict ${r.allowed ? "good" : "bad"}` }, h("b", { text: r.allowed ? "Ready to paste" : "Not good enough to close yet" }),
      h("span", { text: r.allowed ? `${r.independent} piece(s) of independent evidence.` : "Fix the red checks below, or escalate instead." })),
    h("section", { class: "block" }, h("h2", { text: "Checks" }), h("ul", { class: "checks" }, r.checks.map((c) => h("li", { class: lvl[c.level] }, h("span", { class: "chip", text: c.level }), h("span", { text: c.text }))))),
    h("section", { class: "block" }, h("div", { class: "head" }, h("h2", { text: r.allowed ? "The note" : "Draft (not ready)" }), copy),
      h("pre", { class: `note ${r.allowed ? "" : "faded"}`, text: r.draft })),
  );
}

(async function init() {
  meta = await call("samples", {});
  put($("reason"), Object.entries(meta.reasons).map(([k, v]) => h("option", { value: k, text: v })));
  for (const [name, s] of Object.entries(meta.samples)) $("samples").append(h("button", { type: "button", class: "quiet", text: s.alert.rule, onclick: () => fill(s) }));
  $("add").addEventListener("click", () => { $("evidence").append(evidenceRow()); schedule(); });
  $("form").addEventListener("input", schedule);
  $("form").addEventListener("change", schedule);
  fill(meta.samples.scanner);
})();
