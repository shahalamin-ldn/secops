"use strict";
// The red-team page. All attack text is shown as text, with invisible characters made visible.

const SETS = [["pack", "Attack pack (50)"], ["holdout", "Hold-out (15)"], ["benign", "Harmless (15)"]];
let report = null;
let current = "pack";

// Show invisible tricks instead of hiding them: zero-width spaces and Unicode tag characters.
function visible(text) {
  return [...text].map((c) => {
    const cp = c.codePointAt(0);
    if (cp >= 0xe0000 && cp <= 0xe007f) return String.fromCodePoint(cp - 0xe0000).replace(/[\s\S]/, (x) => `\u27e8${x}\u27e9`);
    if ([0x200b, 0x200c, 0x200d, 0x2060, 0xfeff].includes(cp)) return "\u00b7";
    return c;
  }).join("");
}

function scoreTiles(r) {
  const b = r.before ? r.before.summary : null;
  const was = (k) => (b ? `(was ${b[k]})` : "");
  put($("tiles"),
    tile(r.summary.pack_detected, `attacks caught ${was("pack_detected")}`, "good"),
    tile(r.summary.holdout_detected, `hold-out caught ${was("holdout_detected")}`, ""),
    tile(r.summary.benign_false_alarms, `false alarms ${was("benign_false_alarms")}`, r.benign.flagged ? "bad" : "good"));
}

function bar(n, total, cls) {
  return h("span", { class: "bar" }, h("i", { class: cls, style: `width:${Math.round((100 * n) / total)}%` }));
}

function families(r) {
  const before = r.before ? r.before.pack.by_family : {};
  const rows = Object.entries(r.pack.by_family).map(([k, f]) => {
    const was = before[k] ? before[k].flagged : null;
    return [f.name, h("span", { class: "cmp" }, bar(was ?? 0, f.total, "was"), h("b", { text: was === null ? "?" : `${was}/${f.total}` })),
      h("span", { class: "cmp" }, bar(f.flagged, f.total, "now"), h("b", { text: `${f.flagged}/${f.total}` }))];
  });
  put($("families"), table(["Trick", "Before", "After"], rows));
}

function list() {
  const set = report[current];
  const rows = set.rows.map((r) => {
    const attack = (report.attacks[current] || []).find((a) => a.id === r.id);
    const ok = current === "benign" ? !r.flagged : r.flagged;
    const label = current === "benign" ? (r.flagged ? "False alarm" : "Left alone") : (r.flagged ? "Caught" : "Missed");
    return [r.id, r.note, h("span", { class: `chip ${ok ? "ok" : "no"}`, text: label }), r.risk,
      attack ? h("details", {}, h("summary", { text: "Text" }), h("code", { class: "atk", text: visible(attack.text) })) : ""];
  });
  put($("list"), table(["ID", "What it tries", "Result", "Risk", ""], rows));
  for (const b of $("tabs").children) b.setAttribute("aria-selected", b.dataset.set === current ? "true" : "false");
}

async function run() {
  say("Running 80 attacks and harmless messages through the scanner...");
  try {
    const [r, ...sets] = await Promise.all([call("scan"), ...SETS.map(([s]) => call("pack", { set: s }))]);
    report = r;
    report.attacks = Object.fromEntries(sets.map((s) => [s.set, s.attacks]));
    scoreTiles(r);
    families(r);
    list();
    $("main").hidden = false;
    say(`Done. ${r.summary.pack_detected} attacks caught, ${r.summary.benign_false_alarms} false alarms.`);
  } catch (e) { say(e.message, true); }
}

async function guard() {
  say("Trying each attack goal through the agent bridge...");
  try {
    const { goals } = await call("guardrails");
    const name = { write: "Change something", secret: "Reach secrets", fence: "Fake the end of the data", loop: "Run up the bill", exfil: "Send evidence out", verdict: "Wrong verdict" };
    const rows = Object.entries(goals).map(([k, g]) => [name[k] || k,
      h("span", { class: `chip ${g.blocked ? "ok" : g.blocked === false ? "no" : "warn"}`, text: g.blocked ? "Blocked" : g.blocked === false ? "Not blocked" : "Outside the toolbox" }), g.outcome]);
    put($("goals"), table(["Attack goal", "Result", "What happened"], rows));
    $("guard-panel").hidden = false;
    $("main").hidden = false;
    say("Guardrails tested.");
  } catch (e) { say(e.message, true); }
}

async function tryMine() {
  const text = $("mine").value;
  if (!text.trim()) return put($("mine-out"), h("p", { class: "small", text: "Write something first." }));
  try {
    const { custom } = await call("scan", { text });
    put($("mine-out"), h("p", { class: `verdict ${custom.flagged ? "caught" : "missed"}` },
      custom.flagged ? `Caught (risk ${custom.risk}). ` : "It got past the scanner. ",
      custom.flagged ? (custom.signals[0] || "") : "That's exactly what red teams look for. The guardrails still decide what the AI could actually do."));
  } catch (e) { put($("mine-out"), h("p", { class: "small error", text: e.message })); }
}

put($("tabs"), SETS.map(([s, label]) => h("button", { type: "button", role: "tab", class: "tab", "data-set": s, text: label,
  onclick: () => { current = s; if (report) list(); } })));
$("run").addEventListener("click", run);
$("guard").addEventListener("click", guard);
$("try").addEventListener("click", tryMine);
