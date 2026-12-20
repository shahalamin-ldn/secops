"use strict";
// MCP server scanner page. Everything from a snapshot is shown as text, never as HTML.

const VERDICT = {
  high: "Don't plug this in until the high findings are explained.",
  medium: "Review the findings before you trust this server.",
  low: "Nothing serious. A few things worth a look.",
  info: "Nothing wrong found. Check you're happy with what the tools can do.",
  clean: "Nothing wrong found.",
};

function show(r, label) {
  put($("verdict"), h("div", { class: `banner ${r.verdict}` }, h("b", { text: r.verdict === "clean" ? "Clean" : `Verdict: ${r.verdict}` }), " ", VERDICT[r.verdict]));
  put($("tiles"), tile(r.servers.length, "servers"), tile(r.servers.reduce((n, s) => n + s.tools, 0), "tools"),
    tile(r.counts.high, "high", r.counts.high ? "bad" : ""), tile(r.counts.medium, "medium", r.counts.medium ? "warn" : ""), tile(r.counts.low, "worth a look"));
  put($("servers"), r.servers.length
    ? table(["Server", "Version", "Tools", "Verdict"], r.servers.map((s) => [s.name, s.version || "", String(s.tools), h("span", { class: `sev ${s.verdict}`, text: s.verdict })]))
    : h("p", { class: "empty", text: "No servers in this input (a config file only)." }));
  const real = r.findings.filter((f) => f.severity !== "info");
  put($("findings"), real.length ? real.map((f) => h("article", { class: `finding ${f.severity}` },
    h("div", { class: "f-head" }, h("span", { class: `sev ${f.severity}`, text: f.severity }), h("b", { text: f.title })),
    h("p", { class: "where", text: f.where }),
    h("p", { class: "why", text: f.why }),
    f.evidence ? h("code", { class: "ev", text: f.evidence }) : null,
    f.maps ? h("p", { class: "maps", text: f.maps }) : null)) : h("p", { class: "empty", text: "No findings." }));
  const powers = r.findings.filter((f) => f.severity === "info");
  $("powers-panel").hidden = !powers.length;
  put($("powers"), table(["Where", "Note"], powers.map((f) => [f.where, f.title + (f.evidence ? ` (${f.evidence})` : "")])));
  $("main").hidden = false;
  say(`${label}: ${r.summary}`);
}

async function scanSample(id, title) {
  say("Scanning...");
  for (const b of $("samples").children) b.setAttribute("aria-pressed", b.dataset.id === id ? "true" : "false");
  try { show(await call("scan", { sample: id }), title); } catch (e) { say(e.message, true); }
}

async function scanPasted() {
  say("Scanning...");
  try { show(await call("scan", { json: $("json").value, previous: $("prev").value }), "Your input"); } catch (e) { say(e.message, true); }
}

(async () => {
  try {
    const { samples } = await call("samples");
    put($("samples"), samples.map((s) => h("button", { type: "button", class: "sample", "data-id": s.id, "aria-pressed": "false", text: s.title,
      onclick: () => scanSample(s.id, s.title) })));
  } catch (e) { say(e.message, true); }
})();
$("scan").addEventListener("click", scanPasted);
