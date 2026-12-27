"use strict";
// Secrets scanner page. Everything from the server or a file is added as text, never as HTML.
let sampleText = null;
const SKIP = /(^|\/)(\.git|node_modules|__pycache__|\.venv|venv|dist|build)\//;
const WHERE = { file: "in the files", "history-removed": "removed, but still in Git history", "history-added": "added in Git history" };

function count() {
  const t = $("text").value;
  const files = (t.match(/^=== FILE /gm) || []).length, commits = (t.match(/^=== COMMIT /gm) || []).length;
  $("count").textContent = t.trim() ? `${files || 1} file${(files || 1) === 1 ? "" : "s"}${commits ? ` \u00b7 ${commits} commit${commits === 1 ? "" : "s"}` : ""} \u00b7 ${t.split("\n").length} lines` : "empty";
}
async function loadSample() {
  sampleText = (await call("sample", {})).text;
  if (!$("text").value) { $("text").value = sampleText; count(); }
}

function secret(s) {
  return h("details", { class: `finding ${s.severity}` },
    h("summary", {}, h("span", { class: "sev", text: s.severity }), h("span", { class: "ttl", text: s.name }),
      h("code", { class: "mask", text: s.masked }), s.history ? h("span", { class: "tag", text: "in Git history" }) : null),
    h("div", { class: "body" },
      h("ul", { class: "locs" }, s.locations.map((l) => h("li", {},
        h("b", { text: `${l.file}${l.commit ? ` (${l.commit})` : ""}, line ${l.line}` }), h("span", { class: "small", text: ` \u00b7 ${WHERE[l.where]}` }),
        h("pre", { class: "cmd", text: l.context })))),
      h("p", {}, h("b", { text: "Why it matters: " }), h("span", { text: s.why })),
      s.notes.map((n) => h("p", { class: "note", text: n })),
      h("p", {}, h("b", { text: "Revoke it: " }), h("span", { text: s.revoke }))));
}

function render(r) {
  const s = r.summary, b = s.by_severity;
  $("out").hidden = false;
  put($("tiles"), [tile(s.secrets, "secrets found", s.secrets ? "bad" : ""), tile(b.critical, "critical", b.critical ? "bad" : ""),
    tile(s.in_history, "in Git history", s.in_history ? "bad" : ""), tile(s.issues, "project problems", s.issues ? "bad" : ""),
    tile(s.decoys, "decoys left alone"), tile(s.files, `files${s.commits ? ` + ${s.commits} commits` : ""}`)]);
  $("verdict").textContent = s.verdict;
  $("verdict").className = `verdict ${s.worst}`;
  $("steps-panel").hidden = !r.steps.length;
  put($("steps"), r.steps.map((x) => h("li", { text: x })));
  $("issues-panel").hidden = !r.issues.length;
  put($("issues"), r.issues.map((i) => h("div", { class: `issue ${i.severity}` }, h("b", { text: i.title }), h("p", { text: i.detail }))));
  put($("secrets"), r.secrets.length ? r.secrets.map(secret) : h("p", { text: "No secrets found in what you gave it. That's good, but not proof: see the study guide's limits." }));
  $("decoys-panel").hidden = !r.decoys.length;
  put($("decoys"), table(["Where", "Looked like", "Why it was left alone"], r.decoys.map((d) => [`${d.file}:${d.line}`, d.looks_like, d.reason])));
}

async function run() {
  if (!$("text").value.trim()) { say("The box is empty: paste or upload some files, or press Reset to sample."); return; }
  try { say("Scanning\u2026"); render(await call("scan", { text: $("text").value })); say(""); } catch (e) { say(e.message, true); $("out").hidden = true; }
}

async function upload(input) {
  const list = [...input.files].filter((f) => !SKIP.test((f.webkitRelativePath || f.name)));
  let total = 0, parts = [], skipped = 0;
  for (const f of list) {
    if (f.size > 1_000_000 || total + f.size > 3_000_000) { skipped++; continue; }
    const t = await f.text();
    if (t.slice(0, 8000).includes("\0")) { skipped++; continue; }
    total += f.size;
    parts.push(`=== FILE ${f.webkitRelativePath || f.name} ===\n${t}`);
  }
  input.value = "";
  if (!parts.length) { say("None of those files could be read as text (or they were too big).", true); return; }
  $("text").value = parts.join("\n"); count(); $("out").hidden = true;
  say(`Loaded ${parts.length} file${parts.length === 1 ? "" : "s"}${skipped ? `, skipped ${skipped} (binary, too big, or over 3 MB in total)` : ""}. Press Scan.`);
}

$("run").addEventListener("click", run);
$("reset").addEventListener("click", () => { $("text").value = sampleText || ""; count(); $("out").hidden = true; say("Back to the sample. Press Scan."); });
$("clear").addEventListener("click", () => { $("text").value = ""; count(); $("out").hidden = true; say("Cleared. Paste a file or upload some, then press Scan."); $("text").focus(); });
$("files").addEventListener("change", () => upload($("files")));
$("folder").addEventListener("change", () => upload($("folder")));
$("text").addEventListener("input", count);
count();
loadSample().catch(() => say("Couldn't load the sample. Paste some files instead.", true));
