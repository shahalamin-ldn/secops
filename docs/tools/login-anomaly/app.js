"use strict";
// Login anomaly detector page. Everything from the server is added as text, never as HTML.
// ---- Version 2 ----
const NAMES = {
  "brute-force": "Brute force (rolling hour)", "distributed-brute-force": "Distributed brute force", "guessed-it": "Guessed it",
  "password-spraying": "Password spraying", "spray-succeeded": "Spray succeeded", "credential-stuffing": "Credential stuffing",
  "machine-speed": "Machine rhythm", "low-and-slow": "Low and slow", "mfa-fatigue": "MFA fatigue", "new-country": "New country",
  "new-device": "New device", "impossible-travel": "Impossible travel", "odd-hours": "Odd hours", "text-aimed-at-ai": "Text aimed at AI",
};
// A one-line summary of what's in the box, so nobody has to scroll through it.
function count() {
  const lines = $("csv2").value.split("\n").filter((l) => l.trim());
  const users = new Set(lines.slice(1).map((l) => (l.split(",")[1] || "").trim().toLowerCase()).filter(Boolean));
  $("count").textContent = lines.length > 1 ? `${lines.length - 1} lines \u00b7 ${users.size} accounts` : "empty";
}
$("csv2").addEventListener("input", count);
// The answer key for whatever log is in the box, if we made it (sample or randomised).
let answerKey = null, keyedCsv = null, defaultCsv = null;
async function loadSample2() {
  // A plain file, so it appears straight away (no need to wait for Python to start).
  const r = await fetch("sample.txt");
  $("csv2").value = r.ok ? await r.text() : (await call("sample", {})).csv;
  defaultCsv = $("csv2").value;
  count();
}
const TYPES = { "guessed-it": "Brute force that worked", "impossible-travel": "Impossible travel", "password-spraying": "Password spraying",
  "spray-succeeded": "Spray succeeded", "distributed-brute-force": "Distributed brute force", "low-and-slow": "Low and slow",
  "mfa-fatigue": "MFA fatigue", "credential-stuffing": "Credential stuffing", "text-aimed-at-ai": "Text aimed at AI" };
function showKey(m) {
  $("key-panel").hidden = false;
  put($("key"), [
    h("div", { class: "tiles" }, tile(`${m.found}/${m.total}`, "hidden attacks found", m.found < m.total ? "bad" : ""),
      tile(m.false_alarms.length, "false alarms", m.false_alarms.length ? "bad" : "")),
    m.total ? h("ul", { class: "keylist" }, m.hidden.map((k) => h("li", { class: k.found ? "hit" : "miss" },
      h("b", { text: k.found ? "Found" : "Missed" }), h("span", { text: ` ${TYPES[k.type] || k.type}: ${k.detail}` }))))
      : h("p", { text: "Nothing was hidden in this one: a quiet week. The right answer is no incidents." }),
    m.false_alarms.length ? h("p", { class: "small", text: `False alarms: ${m.false_alarms.join("; ")}` }) : null]);
}
function showRead(r) {
  const own = keyedCsv === null || $("csv2").value !== keyedCsv;
  $("read-panel").hidden = !own;
  if (!own) return;
  const c = r.read.columns;
  put($("readout"), [h("ul", {}, Object.entries(c).map(([ours, theirs]) => h("li", { text: `${ours} \u2190 your column "${theirs}"` }))),
    r.read.missing.length ? h("p", { class: "small", text: `Not in your file: ${r.read.missing.join(", ")}. Checks that need them (spraying, travel, devices) are skipped.` }) : null,
    r.read.skipped ? h("p", { class: "small", text: `${r.read.skipped} line(s) skipped because the result was neither a success nor a failure (for example "Interrupted").` }) : null]);
}
function incident(i, names) {
  return h("details", { class: `incident ${i.severity}` },
    h("summary", {},
      h("span", { class: "score", text: String(i.score) }),
      h("span", { class: "sev", text: i.severity }),
      h("span", { class: "ttl", text: i.title }),
      h("span", { class: "chips" }, i.signals.map((s) => h("span", { class: "chip", text: NAMES[s] || s })))),
    h("div", { class: "body" },
      i.findings.map((f) => h("div", { class: "finding" }, h("b", { text: `${NAMES[f.rule] || f.rule} (${f.severity})` }),
        h("ul", {}, f.why.map((w) => h("li", { text: w }))))),
      h("p", {}, h("b", { text: "What to do: " }), h("span", { text: i.action })),
      h("p", { class: "small", text: `MITRE ATT&CK: ${i.attack.map((a) => `${a} ${names[a] || ""}`).join("; ")}` }),
      h("p", { class: "small", text: `${i.first} to ${i.last}` })));
}
async function run2() {
  $("msg2").textContent = "Checking…";
  try {
    if (!$("csv2").value.trim()) { $("msg2").textContent = "The box is empty: paste a log, upload one, or press Randomise."; return; }
    if (answerKey === null && defaultCsv !== null && $("csv2").value === defaultCsv) {
      answerKey = (await call("sample", {})).key; keyedCsv = defaultCsv;
    }
    const r = await call("detect", { csv: $("csv2").value });
    $("out2").hidden = false;
    put($("compare"), [
      h("div", { class: "side" }, h("b", { text: `${r.version1.alerts}` }), h("span", { text: `alerts from the basic rule (5 failures in a clock hour), about ${r.version1.users.join(", ") || "no one"}` })),
      h("div", { class: "side good" }, h("b", { text: `${r.incidents.length}` }), h("span", { text: `incidents found in ${r.logins} logins` })),
      r.suppressed.length ? h("div", { class: "side" }, h("b", { text: `${r.suppressed.length}` }), h("span", { text: `allowlisted noisy account(s): ${r.suppressed.join(", ")}` })) : null]);
    put($("incidents"), r.incidents.length ? r.incidents.map((i) => incident(i, r.attack_names)) : h("p", { text: "No incidents." }));
    put($("notes2"), r.notes.length ? [h("h3", { text: "Noted, not raised" }),
      h("p", { class: "small", text: "Weak signals on their own. Worth knowing, not worth waking anyone up for." }),
      r.notes.map((n) => h("p", { text: n.title }))] : null);
    $("key-panel").hidden = true;
    if (answerKey && $("csv2").value === keyedCsv) showKey(await call("mark", { csv: $("csv2").value, key: answerKey }));
    showRead(r);
    $("msg2").textContent = "";
  } catch (e) { $("msg2").textContent = e.message; $("out2").hidden = true; }
}
$("run2").addEventListener("click", run2);
$("random2").addEventListener("click", async () => {
  try {
    $("msg2").textContent = "Making a new company…";
    const r = await call("random", {});
    $("csv2").value = r.csv; answerKey = r.key; keyedCsv = r.csv; count();
    $("out2").hidden = true;
    $("msg2").textContent = "New company ready, with a surprise mix of attacks (maybe none). Press Find the attacks.";
  } catch (e) { $("msg2").textContent = e.message; }
});
$("clear2").addEventListener("click", () => {
  $("csv2").value = ""; answerKey = null; keyedCsv = null; $("out2").hidden = true; count();
  $("msg2").textContent = "Cleared. Paste your log (CSV) into the box, then press Find the attacks.";
  $("csv2").focus();
});
$("file2").addEventListener("change", async () => {
  const f = $("file2").files[0];
  if (!f) return;
  if (f.size > 2_000_000) { $("msg2").textContent = "That file is over 2 MB. Try a smaller export."; return; }
  $("csv2").value = await f.text(); answerKey = null; keyedCsv = null; $("out2").hidden = true; count();
  $("msg2").textContent = `Loaded ${f.name}. Press Find the attacks.`;
  $("file2").value = "";
});
loadSample2().catch(() => {});
