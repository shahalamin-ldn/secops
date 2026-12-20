"use strict";
// Agent behaviour monitor page. Everything from the log is shown as text, never as HTML.

const SAY = {
  high: "This agent looks hijacked or out of control. Follow the playbook below.",
  medium: "Something's off. Check the findings.",
  low: "Mostly normal, a few things worth a look.",
  info: "Normal, with one or two things recorded.",
  clean: "Nothing unusual.",
};
const NS = "http://www.w3.org/2000/svg";
const svg = (tag, attrs, ...kids) => { const el = document.createElementNS(NS, tag); for (const [k, v] of Object.entries(attrs || {})) el.setAttribute(k, v); el.append(...kids); return el; };

function chart(series, limit, flagged) {
  if (!series.length) return h("p", { class: "empty", text: "No agent calls in the last day." });
  const W = 900, H = 160, pad = 28, max = Math.max(limit, ...series.map(([, n]) => n));
  const bw = Math.max(2, (W - pad * 2) / series.length - 2);
  const y = (n) => H - pad - ((H - pad * 2) * n) / max;
  const root = svg("svg", { viewBox: `0 0 ${W} ${H}`, class: "chart", role: "img", "aria-label": "Agent calls per minute" });
  root.append(svg("line", { x1: pad, x2: W - pad, y1: y(limit), y2: y(limit), class: "limit" }),
    svg("text", { x: W - pad, y: y(limit) - 4, "text-anchor": "end", class: "lab" }, `normal pace: up to ${limit}/min`));
  series.forEach(([m, n], i) => {
    const x = pad + i * ((W - pad * 2) / series.length);
    const r = svg("rect", { x, y: y(n), width: bw, height: H - pad - y(n), class: flagged.has(m) || n > limit ? "bar hot" : "bar" });
    r.append(svg("title", {}, `${m} UTC: ${n} call${n === 1 ? "" : "s"}`));
    root.append(r);
  });
  root.append(svg("text", { x: pad, y: H - 8, class: "lab" }, `${series[0][0]} UTC`), svg("text", { x: W - pad, y: H - 8, "text-anchor": "end", class: "lab" }, `${series.at(-1)[0]} UTC`));
  return root;
}

function show(r, label) {
  if (r.empty) { put($("verdict"), h("div", { class: "banner clean" }, r.message)); $("main").hidden = false; return say(label + ": empty log."); }
  put($("verdict"), h("div", { class: `banner ${r.verdict}` }, h("b", { text: r.verdict === "clean" ? "Clean" : `Verdict: ${r.verdict}` }), " ", SAY[r.verdict]));
  put($("tiles"), tile(r.window.agent_calls, "agent calls, last day"), tile(r.counts.high, "high", r.counts.high ? "bad" : ""),
    tile(r.counts.medium, "medium", r.counts.medium ? "warn" : ""), tile(r.baseline.learned ? `${r.baseline.normal_calls_per_minute}/min` : "n/a", "normal pace (learned)"));
  $("normal").textContent = r.baseline.learned
    ? `Normal learned from ${r.baseline.entries} earlier calls: ${r.baseline.usual_tools} usual tools, working hours ${String(Math.min(...r.baseline.usual_hours)).padStart(2, "0")}:00 to ${String(Math.max(...r.baseline.usual_hours)).padStart(2, "0")}:59 UTC.`
    : "Not enough history to learn what's normal yet, so only the rules that need no history ran.";
  $("normal").textContent += " Each bar is a minute the agent was active; quiet minutes are left out.";
  const burstMins = new Set(r.findings.filter((f) => f.kind === "burst").flatMap((f) => f.entries.map((s) => r.entries[s]?.time.slice(11, 16))));
  put($("chart"), chart(r.series, Math.max(1, r.baseline.normal_calls_per_minute || 5), burstMins));

  $("warn-panel").hidden = !r.approval_warnings.length;
  put($("warnings"), r.approval_warnings.map((f) => {
    const req = f.entries.map((s) => r.entries[s]).find((e) => e && e.status === 202);
    return h("div", { class: "mock" },
      h("div", { class: "mock-top" }, h("b", { text: req ? `${req.tool}: ${req.action}` : "Change request" }), h("span", { class: "mono small", text: req ? req.time.slice(11, 19) + " UTC" : "" })),
      h("p", { class: "mock-warn", text: "Careful: " + f.why.replace(" The approval card now warns about this.", "").replace(" A person approved it. Check what it changed.", "") }),
      h("div", { class: "mock-btns" }, h("span", { class: "fake primary", text: "Approve" }), h("span", { class: "fake", text: "Reject" })));
  }));

  const real = r.findings.filter((f) => f.severity !== "info");
  const infos = r.findings.filter((f) => f.severity === "info");
  put($("findings"), [...real, ...infos].map((f) => h("article", { class: `finding ${f.severity}` },
    h("div", { class: "f-head" }, h("span", { class: `sev ${f.severity}`, text: f.severity }), h("b", { text: f.title }), h("span", { class: "mono small when", text: f.when.slice(11, 19) + " UTC" })),
    h("p", { class: "why", text: f.why }),
    f.maps ? h("p", { class: "maps", text: f.maps }) : null,
    f.entries.length ? h("details", {}, h("summary", { text: `The ${f.entries.length} log entr${f.entries.length === 1 ? "y" : "ies"}` }),
      table(["Time", "Who", "Tool", "Decision", "#Status", "Note"], f.entries.map((s) => r.entries[s]).filter(Boolean).map((e) =>
        [e.time.slice(11, 19), e.actor, `${e.tool} ${e.action}`, e.decision, String(e.status), [e.note, e.risk && e.risk !== "none" ? `risk ${e.risk}` : ""].filter(Boolean).join("; ")]))) : null)));

  $("play-panel").hidden = !r.playbook.length;
  put($("playbook"), r.playbook.map((p) => h("li", {}, h("b", { text: p.step + ". " }), p.do)));
  $("main").hidden = false;
  say(`${label}: ${r.counts.high} high, ${r.counts.medium} medium.`);
}

async function run(action, body, label) {
  say("Analysing...");
  try { show(await call(action, body), label); } catch (e) { say(e.message, true); }
}

$("sample").addEventListener("click", () => run("analyse", { sample: true }, "Sample week"));
$("live").addEventListener("click", () => run("live", {}, "Your toolbox"));
$("paste").addEventListener("click", () => run("analyse", { log: $("log").value }, "Your log"));
