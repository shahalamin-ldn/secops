"use strict";
// Azure misconfiguration checker page. Everything from the server is added as text, never as HTML.
let sampleJson = null;

function count() {
  try {
    const d = JSON.parse($("json").value);
    const res = Array.isArray(d) ? d : (d.resources || []);
    $("count").textContent = `${res.length} resources${d.users ? ` \u00b7 ${d.users.length} accounts` : ""}`;
  } catch { $("count").textContent = $("json").value.trim() ? "not valid JSON yet" : "empty"; }
}
async function loadSample() {
  const r = await fetch("sample.txt");
  sampleJson = r.ok ? await r.text() : (await call("sample", {})).json;
  $("json").value = sampleJson;
  count();
}

function finding(f, names) {
  return h("details", { class: `finding ${f.severity}` },
    h("summary", {}, h("span", { class: "sev", text: f.severity }), h("span", { class: "res", text: f.resource }), h("span", { class: "ttl", text: f.title })),
    h("div", { class: "body" },
      h("p", {}, h("b", { text: "Why it matters: " }), h("span", { text: f.why })),
      h("p", {}, h("b", { text: "Fix: " }), h("span", { text: f.fix })),
      h("pre", { class: "cmd", text: f.command }),
      h("p", { class: "small", text: `${f.type} \u00b7 MITRE ATT&CK: ${f.attack.map((a) => `${a} ${names[a] || ""}`).join("; ")}` })));
}

function render(r) {
  $("out").hidden = false;
  put($("tiles"), [tile(r.grade, `grade (exposure ${r.exposure}/100)`, r.grade > "B" ? "bad" : ""),
    tile(r.counts.critical, "critical", r.counts.critical ? "bad" : ""), tile(r.counts.high, "high", r.counts.high ? "bad" : ""),
    tile(r.counts.medium + r.counts.low, "medium and low"), tile(r.resources, "resources checked")]);
  $("paths-panel").hidden = !r.paths.length;
  put($("paths"), r.paths.map((p) => h("div", { class: `path ${p.severity}` }, h("b", { text: p.title }),
    h("ol", {}, p.steps.map((s) => h("li", { text: s }))), h("p", { class: "small", text: `Fix: ${p.fix}` }))));
  put($("findings"), r.findings.length ? r.findings.map((f) => finding(f, r.attack_names))
    : h("p", { text: "No misconfigurations found. Every door the checker looks at is shut." }));
  $("fixall").disabled = !r.findings.length;
}

async function run() {
  if (!$("json").value.trim()) { say("The box is empty: paste or upload an export, or press Reset to sample."); return; }
  try { say("Inspecting\u2026"); render(await call("check", { json: $("json").value })); say(""); } catch (e) { say(e.message, true); $("out").hidden = true; }
}

$("run").addEventListener("click", run);
$("fixall").addEventListener("click", async () => {
  try {
    const before = $("json").value;
    const r = await call("fix", { json: before });
    $("json").value = r.json; count();
    render(r.result);
    say(`Every fix applied to the copy in the box (nothing changed in Azure). Exposure is now ${r.result.exposure}/100, grade ${r.result.grade}. Press Reset to sample to start again.`);
  } catch (e) { say(e.message, true); }
});
$("reset").addEventListener("click", () => { $("json").value = sampleJson || ""; count(); $("out").hidden = true; say("Back to the sample. Press Inspect."); });
$("clear").addEventListener("click", () => { $("json").value = ""; count(); $("out").hidden = true; say("Cleared. Paste an Azure export (JSON), then press Inspect."); $("json").focus(); });
$("file").addEventListener("change", async () => {
  const f = $("file").files[0];
  if (!f) return;
  if (f.size > 3_000_000) { say("That file is over 3 MB.", true); return; }
  $("json").value = await f.text(); count(); $("out").hidden = true;
  say(`Loaded ${f.name}. Press Inspect.`); $("file").value = "";
});
$("json").addEventListener("input", count);
loadSample().catch(() => {});
