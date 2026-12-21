"use strict";
// Login anomaly detector page. Everything from the server is added as text, never as HTML.
// ---- Version 2 ----
const NAMES = {
  "brute-force": "Brute force (rolling hour)", "distributed-brute-force": "Distributed brute force", "guessed-it": "Guessed it",
  "password-spraying": "Password spraying", "spray-succeeded": "Spray succeeded", "credential-stuffing": "Credential stuffing",
  "machine-speed": "Machine rhythm", "low-and-slow": "Low and slow", "mfa-fatigue": "MFA fatigue", "new-country": "New country",
  "new-device": "New device", "impossible-travel": "Impossible travel", "odd-hours": "Odd hours", "text-aimed-at-ai": "Text aimed at AI",
};
async function loadSample2() {
  // A plain file, so it appears straight away (no need to wait for Python to start).
  const r = await fetch("sample.txt");
  $("csv2").value = r.ok ? await r.text() : (await call("sample", {})).csv;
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
    if (!$("csv2").value.trim()) await loadSample2();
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
    $("msg2").textContent = "";
  } catch (e) { $("msg2").textContent = e.message; }
}
$("run2").addEventListener("click", run2);
$("load2").addEventListener("click", () => loadSample2().then(() => {
  $("out2").hidden = true;
  $("msg2").textContent = "Sample loaded: a normal week, then a day with nine attacks. Press Find the attacks.";
}).catch((e) => { $("msg2").textContent = e.message; }));
loadSample2().catch(() => {});
