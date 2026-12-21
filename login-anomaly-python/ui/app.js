"use strict";
// Login anomaly detector page. Everything from the server is added as text, never as HTML.
async function sample() {
  const r = await fetch("sample.txt");
  if (!r.ok) throw new Error("Could not load the sample.");
  $("csv").value = await r.text();
}

function render(r) {
  $("main").hidden = false;
  put($("tiles"), [tile(r.logins, "logins"), tile(r.failures, "failed"), tile(r.users, "users"),
    tile(r.alerts.length, "alerts", r.alerts.length ? "bad" : "")]);
  $("rule").textContent = `Rule: ${r.rule}.`;
  put($("alerts"), r.alerts.length
    ? r.alerts.map((a) => h("div", { class: "alert" }, h("b", { text: `ALERT: ${a.username}` }),
        h("span", { text: `${a.failures} failed logins in the hour starting ${a.hour}` })))
    : h("p", { text: "No alerts. No user reached the threshold in any single clock hour." }));
  $("miss-panel").hidden = !r.near_misses.length;
  put($("misses"), r.near_misses.map((m) => h("div", { class: "alert miss" }, h("b", { text: m.username }),
    h("span", { text: `${m.failures} failures from ${m.from} to ${m.to}` }))));
}

async function run() {
  try { say(""); render(await call("analyse", { csv: $("csv").value })); } catch (e) { say(e.message, true); }
}

$("run").addEventListener("click", run);
$("load-sample").addEventListener("click", () => sample().then(() => {
  $("main").hidden = true;
  say("Sample loaded: 18 logins, and jonas.ek has 5 wrong passwords. Press Check the logins.");
}).catch((e) => say(e.message, true)));
$("flip").addEventListener("click", () => {
  const lines = $("csv").value.split("\n");
  const i = lines.findIndex((l) => /,failure\s*$/.test(l));
  if (i < 0) { say("There are no failures left to change.", true); return; }
  lines[i] = lines[i].replace(/,failure(\s*)$/, ",success$1");
  $("csv").value = lines.join("\n");
  run().then(() => say(`Changed line ${i + 1} (${lines[i].split(",")[1]}) from failure to success, then checked again.`));
});
sample().catch(() => {});

// ---- Version 2 ----
const NAMES = {
  "brute-force": "Brute force (rolling hour)", "distributed-brute-force": "Distributed brute force", "guessed-it": "Guessed it",
  "password-spraying": "Password spraying", "spray-succeeded": "Spray succeeded", "credential-stuffing": "Credential stuffing",
  "machine-speed": "Machine rhythm", "low-and-slow": "Low and slow", "mfa-fatigue": "MFA fatigue", "new-country": "New country",
  "new-device": "New device", "impossible-travel": "Impossible travel", "odd-hours": "Odd hours", "text-aimed-at-ai": "Text aimed at AI",
};
async function loadSample2() {
  if ($("csv2").value.trim()) return;
  $("csv2").value = (await call("sample", {})).csv;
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
    await loadSample2();
    const r = await call("detect", { csv: $("csv2").value });
    $("out2").hidden = false;
    put($("compare"), [
      h("div", { class: "side" }, h("b", { text: `${r.version1.alerts}` }), h("span", { text: `version 1 alerts, about ${r.version1.users.join(", ") || "no one"}` })),
      h("div", { class: "side good" }, h("b", { text: `${r.incidents.length}` }), h("span", { text: `version 2 incidents from ${r.logins} logins` })),
      r.suppressed.length ? h("div", { class: "side" }, h("b", { text: `${r.suppressed.length}` }), h("span", { text: `allowlisted noisy account(s): ${r.suppressed.join(", ")}` })) : null]);
    put($("incidents"), r.incidents.length ? r.incidents.map((i) => incident(i, r.attack_names)) : h("p", { text: "No incidents." }));
    put($("notes2"), r.notes.length ? [h("h3", { text: "Noted, not raised" }),
      h("p", { class: "small", text: "Weak signals on their own. Worth knowing, not worth waking anyone up for." }),
      r.notes.map((n) => h("p", { text: n.title }))] : null);
    $("msg2").textContent = "";
  } catch (e) { $("msg2").textContent = e.message; }
}
$("run2").addEventListener("click", run2);
$("show2").addEventListener("click", () => loadSample2().then(() => { $("csv2").hidden = !$("csv2").hidden; }).catch((e) => { $("msg2").textContent = e.message; }));
