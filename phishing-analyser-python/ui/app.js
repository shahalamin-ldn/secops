"use strict";
// Phishing email analyser page. Everything from the server or a file is added as text, never as HTML.
let samples = [], current = null;
const AREAS = ["Envelope", "Links", "Attachments", "Request", "Hidden"];
const AREA_NAMES = { Envelope: "The envelope", Links: "The links", Attachments: "The attachments", Request: "What it asks you to do", Hidden: "Hidden text" };

function pick(id) {
  const s = samples.find((x) => x.id === id);
  if (!s) return;
  current = id;
  $("raw").value = s.raw;
  document.querySelectorAll("#picker button").forEach((b) => b.setAttribute("aria-pressed", String(b.dataset.id === id)));
  $("out").hidden = true;
  say(`Loaded "${s.title}". Press Analyse.`);
}

async function loadSamples() {
  const r = await fetch("sample.txt");
  const d = r.ok ? JSON.parse(await r.text()) : await call("samples", {});
  samples = d.samples;
  if (!$("domains").value) $("domains").value = d.domains;
  put($("picker"), h("span", { class: "small", text: "Pick an email:" }),
    samples.map((s, i) => h("button", { type: "button", class: "chip", "data-id": s.id, "aria-pressed": "false", onclick: () => pick(s.id), text: `${i + 1}. ${s.title}` })));
  pick("ai-written");
  say("Loaded the flawless AI-written email. Press Analyse, then try the others.");
}

function finding(f) {
  return h("div", { class: `finding ${f.severity}` },
    h("div", { class: "fhead" }, h("span", { class: "sev", text: f.severity }), h("b", { text: f.title })),
    h("p", { text: f.detail }), f.evidence ? h("code", { class: "ev", text: f.evidence }) : null);
}

function render(r) {
  const v = r.verdict, e = r.envelope;
  $("out").hidden = false;
  $("verdict").className = `verdict ${v.level}`;
  put($("verdict"), h("div", { class: "score" }, h("b", { text: String(v.score) }), h("span", { text: "/100" })),
    h("div", {}, h("p", { class: "headline", text: v.headline }), v.writing_note ? h("p", { class: "small", text: v.writing_note }) : null));
  const groups = AREAS.map((a) => [a, r.findings.filter((f) => f.area === a && (f.points > 0 || r.findings.length < 3))]).filter(([, fs]) => fs.length);
  put($("findings"), groups.length ? groups.map(([a, fs]) => h("div", { class: "group" }, h("h3", { text: AREA_NAMES[a] }), fs.map(finding)))
    : h("p", { text: "Nothing suspicious found: the sender's checks passed, the links go where they say, and it isn't pushing you to do anything risky." }));
  put($("actions"), r.actions.map((a) => h("li", { text: a })));
  const auth = (x) => h("span", { class: `auth ${x === "pass" ? "ok" : x === "fail" ? "bad" : "meh"}`, text: x || "not recorded" });
  put($("envelope"), table(["", ""], [
    ["From", `${e.from_name ? e.from_name + " " : ""}<${e.from}>${e.external ? "  (outside your company)" : ""}`],
    ["Reply-To", e.reply_to.length ? e.reply_to.join(", ") : "same as From"], ["Return-Path", e.return_path || "not recorded"],
    ["Subject", e.subject], ["Date", e.date],
    ["SPF", auth(e.spf)], ["DKIM", h("span", {}, auth(e.dkim), e.dkim_domain ? ` signed by ${e.dkim_domain}` : "")], ["DMARC", auth(e.dmarc)]]));
  $("links-panel").hidden = !r.links.length;
  put($("links"), table(["Shows", "Really goes to", "Why it's a problem"], r.links.map((l) =>
    [l.text || "(the address itself)", h("code", { text: l.url }), l.flags.length ? l.flags.join("; ") : "nothing found"]), (i) => r.links[i].points ? "bad" : ""));
  $("att-panel").hidden = !r.attachments.length;
  put($("attachments"), table(["Name", "Type", "#Size", "Why it's a problem"], r.attachments.map((a) =>
    [a.name, a.type, `${a.size.toLocaleString()} bytes`, a.flags.join("; ") || "nothing found"]), (i) => r.attachments[i].flags.length ? "bad" : ""));
  $("hidden-panel").hidden = !r.hidden_text;
  $("hidden").textContent = r.hidden_text;
}

async function run() {
  if (!$("raw").value.trim()) { say("The box is empty: pick a sample email, paste one, or upload a .eml file."); return; }
  try { say("Analysing\u2026"); render(await call("analyse", { raw: $("raw").value, domains: $("domains").value })); say(""); }
  catch (e) { say(e.message, true); $("out").hidden = true; }
}

$("run").addEventListener("click", run);
$("clear").addEventListener("click", () => {
  $("raw").value = ""; $("out").hidden = true; current = null;
  document.querySelectorAll("#picker button").forEach((b) => b.setAttribute("aria-pressed", "false"));
  say("Cleared. Paste a whole email (with its headers), then press Analyse."); $("raw").focus();
});
$("file").addEventListener("change", async () => {
  try {
    const t = await readFile($("file"), 2_000_000);
    if (t === null) return;
    $("raw").value = t; $("out").hidden = true;
    document.querySelectorAll("#picker button").forEach((b) => b.setAttribute("aria-pressed", "false"));
    say(`Loaded ${$("file").files[0].name}. Press Analyse.`);
  } catch (e) { say(e.message, true); }
  $("file").value = "";
});
loadSamples().catch(() => say("Couldn't load the samples. Paste an email instead.", true));
