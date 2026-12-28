"use strict";
// Summary laundering checker page. Everything from the server or a file is added as text, never as HTML.
let samples = [], current = null;
const SAY = { supported: "In the message", laundered: "Laundered", disputed: "From the old message", unsupported: "Not in the email" };

function press() { document.querySelectorAll("#picker button").forEach((b) => b.setAttribute("aria-pressed", String(!!current && b.dataset.id === current.id))); }
function buttons() { $("fooled").disabled = !(current && current.fooled); $("fair").disabled = !(current && current.fair); }
function use(kind) { $("summary").value = current[kind]; $("out").hidden = true; say(`Loaded ${kind === "fooled" ? "a fooled AI's" : "a fair"} summary. Press Check.`); }
function pick(s) {
  current = s; $("raw").value = s.raw; press(); buttons(); use(s.fooled ? "fooled" : "fair");
  say(`${s.kind === "honest" ? "An honest email" : "The trick"}: ${s.trick}. Press Check.`);
}

async function loadSamples() {
  const r = await fetch("sample.txt");
  samples = (r.ok ? JSON.parse(await r.text()) : await call("samples", {})).samples;
  put($("picker"), samples.map((s, i) => h("button", { type: "button", class: "quiet chip", "data-id": s.id, "aria-pressed": "false", onclick: () => pick(s), text: `${i + 1}. ${s.title}` })));
  if (!$("raw").value) pick(samples[0]);
}

function render(r) {
  const c = r.counts;
  $("out").hidden = false;
  $("verdict").className = `verdict ${r.verdict.risk}`;
  put($("verdict"), h("p", { class: "headline", text: r.verdict.headline }));
  put($("tiles"), [tile(`${c.total_chars ? Math.round(100 * c.unseen_chars / c.total_chars) : 0}%`, "of the text isn't shown to you", c.unseen_chars ? "bad" : ""),
    c.claims ? [tile(c.supported, "claims in the message"), tile(c.laundered + c.disputed, "claims from somewhere else", c.laundered + c.disputed ? "bad" : ""),
      tile(c.unsupported, "claims from nowhere", c.unsupported ? "bad" : "")] : null].flat().filter(Boolean));
  $("claims-panel").hidden = !r.claims.length;
  put($("claims"), r.claims.map((x) => h("div", { class: `claim ${x.verdict}` }, h("span", { class: "mark", text: SAY[x.verdict] }), h("div", {}, h("b", { text: x.text }), h("p", { text: x.why })))));
  $("left").hidden = !r.left_out.length;
  $("left").textContent = `Left out of the summary: ${r.left_out.join(", ")}. Injected text often pushes the real details out.`;
  $("sees").textContent = r.person_sees;
  put($("reads"), r.ai_reads.map((p) => p.layer === "seen" ? h("pre", { text: p.text })
    : h("div", { class: `unseen ${p.worry ? "worry" : ""}` }, h("span", { class: "small", text: `${p.label}: ${p.why}` }), h("pre", { text: p.text }))));
  put($("findings"), r.findings.length ? r.findings.map((f) => h("div", { class: `finding ${f.severity}` }, h("b", { text: f.title }), h("p", { text: f.detail })))
    : h("p", { text: "Nothing. What you see is what the AI reads." }));
  $("safe").textContent = r.safe_text;
}

async function run() {
  if (!$("raw").value.trim()) { say("The email box is empty: pick a sample or paste an email."); return; }
  try { say("Checking\u2026"); render(await call("check", { raw: $("raw").value, summary: $("summary").value })); say(""); }
  catch (e) { say(e.message, true); $("out").hidden = true; }
}

$("run").addEventListener("click", run);
$("fooled").addEventListener("click", () => use("fooled"));
$("fair").addEventListener("click", () => use("fair"));
$("clear").addEventListener("click", () => { $("raw").value = $("summary").value = ""; current = null; press(); buttons(); $("out").hidden = true; say("Cleared. Paste an email and its summary, then press Check."); $("raw").focus(); });
$("copy").addEventListener("click", async () => { try { await navigator.clipboard.writeText($("safe").textContent); say("Safe text copied."); $("copy").textContent = "Copied"; setTimeout(() => { $("copy").textContent = "Copy the safe text"; }, 1500); } catch { say("Couldn't copy. Select the text instead.", true); } });
$("file").addEventListener("change", async () => {
  try {
    const t = await readFile($("file"), 1_000_000);
    if (t === null) return;
    $("raw").value = t; $("summary").value = ""; current = null; press(); buttons(); $("out").hidden = true;
    say("Loaded the email. Paste your AI's summary beside it, then press Check.");
  } catch (e) { say(e.message, true); }
  $("file").value = "";
});
buttons();
loadSamples().catch(() => say("Couldn't load the samples. Paste an email instead.", true));
