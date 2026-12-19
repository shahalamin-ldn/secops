"use strict";

// Everything that comes from the analysed text or the data is added to the page as text,
// never as HTML, so a hostile paste cannot run code in this page.

const $ = (id) => document.getElementById(id);

// When this tool is opened from the secops toolbox, offer a way back.
if (location.pathname.startsWith("/tools/")) $("toolbox-link").hidden = false;

let lastResult = null;
let lastText = "";
const dismissed = new Set(); // IDs the analyst unticked

function h(tag, props, ...kids) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(props || {})) {
    if (key === "class") node.className = value;
    else node.setAttribute(key, value);
  }
  node.append(...kids);
  return node;
}

const setStatus = (message) => { $("status").textContent = message; };
const isAi = (s) => s.framework === "atlas" || ["T1698", "T1699", "T1700", "T1588.007", "T1682", "T1608.007", "T1685.007"].includes(s.id);
const active = () => (lastResult ? lastResult.suggestions.filter((s) => s.status === "suggested") : []);
const kept = () => active().filter((s) => !dismissed.has(s.id)).map((s) => s.id);

// ---- the attack-stage strip -----------------------------------------------

// Short labels so every stage fits its cell (full name is in the tooltip and aria-label).
const SHORT = { "Reconnaissance": "Recon", "Resource Development": "Resource dev.", "Privilege Escalation": "Privilege esc." };

// ATT&CK enterprise stages in order, as in the data (names come from the result).
const STAGES = [
  "Reconnaissance", "Resource Development", "Initial Access", "Execution", "Persistence", "Privilege Escalation",
  "Stealth", "Defense Impairment", "Credential Access", "Discovery", "Lateral Movement", "Collection",
  "Command and Control", "Exfiltration", "Impact",
];

function groupKey(s) {
  return s.framework === "atlas" ? "AI: " + (s.tactics[0]?.name || "Other") : (s.tactics[0]?.name || "Other");
}

function renderChain() {
  const counts = {};
  for (const s of active()) {
    if (s.framework !== "attack") continue;
    for (const t of s.tactics.slice(0, 1)) counts[t.name] = (counts[t.name] || 0) + 1;
  }
  const nav = $("chain");
  nav.replaceChildren(...STAGES.map((name) => {
    const n = counts[name] || 0;
    const cell = h("button", { type: "button", class: "stage" + (n ? " lit" : ""), "aria-label": `${name}: ${n} technique${n === 1 ? "" : "s"}` },
      h("span", { title: name }, SHORT[name] || name), h("b", {}, n ? String(n) : "\u2013"));
    if (n) cell.addEventListener("click", () => document.getElementById("g-" + name.replace(/\W+/g, "-"))?.scrollIntoView({ behavior: "smooth" }));
    else cell.disabled = true;
    return cell;
  }));
  nav.hidden = false;
}

// ---- suggestions -----------------------------------------------------------

function renderCard(s) {
  const box = h("input", { type: "checkbox", "aria-label": `Keep ${s.id} ${s.name}` });
  box.checked = !dismissed.has(s.id);
  const card = h("li", { class: "card" + (box.checked ? "" : " dismissed") });
  box.addEventListener("change", () => {
    if (box.checked) dismissed.delete(s.id); else dismissed.add(s.id);
    card.classList.toggle("dismissed", !box.checked);
    renderVerdict();
    renderAnnotated();
  });
  const link = h("a", { href: s.url, target: "_blank", rel: "noopener noreferrer", class: "tid" }, s.id);
  const head = h("div", {}, link, " ", h("span", { class: "tname" }, s.name),
    h("span", { class: "conf " + s.confidence, title: s.confidence === "explicit" ? "The text names this ID." : s.confidence === "strong" ? "A known sign of this behaviour is in the text." : "Only the technique's name is in the text." }, s.confidence));
  if (isAi(s)) head.append(h("span", { class: "ai-tag" }, "about AI"));
  const body = h("div", {}, head);
  const because = h("p", { class: "because" }, "Because the text says ");
  s.evidence.slice(0, 3).forEach((ev, i) => {
    if (i) because.append(", ");
    because.append(h("q", {}, ev.text));
    if (ev.negated) because.append(" (possibly ruled out)");
  });
  body.append(because);
  if (s.note) body.append(h("p", { class: "note" }, s.note));
  body.append(h("p", { class: "what" }, s.summary));
  card.append(box, body);
  return card;
}

function renderGroups() {
  const box = $("groups");
  box.replaceChildren();
  const groups = new Map();
  for (const s of active()) {
    const key = groupKey(s);
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(s);
  }
  const tacticInfo = {};
  for (const s of active()) if (s.tactics[0]) tacticInfo[groupKey(s)] = s.tactics[0];
  for (const [key, list] of groups) {
    const heading = h("header", {}, h("h3", {}, key), h("span", { class: "group-count" }, `${list.length} technique${list.length === 1 ? "" : "s"}`));
    const section = h("section", { class: "group", id: "g-" + key.replace(/\W+/g, "-") }, heading, h("ul", { class: "cards" }, ...list.map(renderCard)));
    box.append(section);
  }
  const out = lastResult.suggestions.filter((s) => s.status !== "suggested");
  const ruled = $("ruled-out");
  ruled.replaceChildren();
  if (out.length) {
    const list = h("ul", { class: "cards" });
    for (const s of out) {
      list.append(h("li", { class: "card" }, h("span", {}), h("div", {},
        h("div", {}, h("a", { href: s.url, target: "_blank", rel: "noopener noreferrer", class: "tid" }, s.id), " ", h("span", { class: "tname" }, s.name)),
        h("p", { class: "because" }, "The text says ", h("q", {}, s.evidence[0].text), " but with a negative nearby. It may say this did not happen."))));
    }
    ruled.append(h("details", { class: "ruled" }, h("summary", {}, `Mentioned, but possibly ruled out (${out.length})`), list));
  }
}

function renderNotices() {
  const box = $("notices");
  box.replaceChildren();
  for (const u of lastResult.unknown_ids) {
    const note = h("p", { class: "notice" }, h("code", {}, u.id), " is not in the MITRE data this tool uses. ");
    if (u.replaced_by) note.append("It was retired. MITRE now uses ", h("code", {}, u.replaced_by.id), " ", u.replaced_by.name, ".");
    else note.append("It may be mistyped, or from a different release.");
    box.append(note);
  }
}

function renderVerdict() {
  const list = active().filter((s) => !dismissed.has(s.id));
  const tactics = new Set(list.flatMap((s) => (s.framework === "attack" ? s.tactics.slice(0, 1).map((t) => t.name) : [])));
  const ai = list.filter(isAi).length;
  const v = $("verdict");
  v.dataset.state = "done";
  const line = list.length ? `${list.length} technique${list.length === 1 ? "" : "s"} suggested.` : "No techniques suggested.";
  const sub = list.length
    ? `They touch ${tactics.size} attack stage${tactics.size === 1 ? "" : "s"}${ai ? `, and ${ai} ${ai === 1 ? "is" : "are"} about attacks involving AI` : ""}. Untick any that do not fit. These are suggestions for a person to confirm.`
    : "Nothing in the text matched a known sign. That does not mean nothing happened.";
  v.replaceChildren(h("p", { class: "verdict-line" }, line), h("p", { class: "verdict-sub" }, sub));
  $("exports").hidden = false;
}

// ---- marked-up source ------------------------------------------------------

function renderAnnotated() {
  if (!lastResult) return;
  const marks = [];
  for (const s of active()) {
    for (const ev of s.evidence) {
      marks.push({ s: ev.span[0], e: ev.span[1], cls: (s.framework === "atlas" ? "m-atlas" : "m-attack") + (dismissed.has(s.id) ? " m-off" : ""), title: `${s.id} ${s.name}` });
    }
  }
  marks.sort((a, b) => a.s - b.s || (b.e - b.s) - (a.e - a.s));
  const pre = $("annotated");
  pre.replaceChildren();
  let pos = 0;
  for (const m of marks) {
    if (m.e <= m.s || m.s < pos) continue;
    if (m.s > pos) pre.append(lastText.slice(pos, m.s));
    pre.append(h("mark", { class: m.cls, title: m.title }, lastText.slice(m.s, m.e)));
    pos = m.e;
  }
  pre.append(lastText.slice(pos));
}

function setTab(which) {
  if (which === "view") {
    if (!lastResult) return setStatus("Press Suggest techniques first.");
    if ($("input").value !== lastText) return setStatus("The text changed since the last run. Press Suggest techniques to refresh.");
  }
  const viewing = which === "view";
  $("input").hidden = viewing;
  $("annotated").hidden = !viewing;
  $("legend").hidden = !viewing;
  $("tab-edit").setAttribute("aria-selected", String(!viewing));
  $("tab-view").setAttribute("aria-selected", String(viewing));
}

// ---- actions -----------------------------------------------------------------

async function post(path, body) {
  const response = await fetch(path, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
  if (!response.ok) {
    let message = "The request failed.";
    try { message = (await response.json()).error || message; } catch { /* keep the default */ }
    throw new Error(message);
  }
  return response;
}

async function run() {
  const text = $("input").value;
  if (!text.trim()) return setStatus("Paste some text first.");
  const button = $("tag");
  button.disabled = true;
  setStatus("Working\u2026");
  try {
    const response = await post("api/tag", { text, options: { include_possible: $("opt-possible").checked } });
    lastResult = await response.json();
    lastText = text;
    dismissed.clear();
    const d = lastResult.data;
    $("credit").textContent = `Technique data: ${d.attack.name} v${d.attack.version} and ${d.atlas.name} ${d.atlas.version}, \u00a9 The MITRE Corporation, used with permission (see NOTICE.md).`;
    $("credit").hidden = false;
    renderChain();
    renderNotices();
    renderGroups();
    renderVerdict();
    renderAnnotated();
    setTab("view");
    setStatus("Done. Hover a highlight to see which technique it supports.");
  } catch (err) {
    setStatus(err.message || "Could not reach the local server. Is it still running?");
  } finally {
    button.disabled = false;
  }
}

async function exported(format) {
  const response = await post("api/export", { text: lastText, format, keep: kept(), options: { include_possible: $("opt-possible").checked } });
  return response.text();
}

function download(name, content, type) {
  const url = URL.createObjectURL(new Blob([content], { type }));
  const link = h("a", { href: url, download: name });
  document.body.append(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(url);
}

async function loadSample() {
  try {
    $("input").value = await (await fetch("sample.txt")).text();
    setTab("edit");
    setStatus("Sample loaded. It is made-up data. Press Suggest techniques.");
  } catch {
    setStatus("Could not load the sample.");
  }
}

async function openFile(event) {
  const file = event.target.files[0];
  event.target.value = "";
  if (!file) return;
  if (file.size > 8_000_000) return setStatus("That file is too large. The limit is about 2 million characters.");
  $("input").value = await file.text();
  setTab("edit");
  setStatus(`Loaded ${file.name}. Press Suggest techniques.`);
}

const guarded = (fn) => async () => {
  if (!lastResult) return;
  try { await fn(); } catch (err) { setStatus(err.message); }
};

$("tag").addEventListener("click", run);
$("load-sample").addEventListener("click", loadSample);
$("file").addEventListener("change", openFile);
$("tab-edit").addEventListener("click", () => setTab("edit"));
$("tab-view").addEventListener("click", () => setTab("view"));
$("input").addEventListener("keydown", (event) => { if ((event.ctrlKey || event.metaKey) && event.key === "Enter") run(); });
$("copy-text").addEventListener("click", guarded(async () => {
  try { await navigator.clipboard.writeText(await exported("text")); setStatus("Copied."); }
  catch { setStatus("Could not copy. Download the CSV instead."); }
}));
$("dl-csv").addEventListener("click", guarded(async () => download("techniques.csv", await exported("csv"), "text/csv")));
$("dl-nav").addEventListener("click", guarded(async () => download("attack-layer.json", await exported("navigator"), "application/json")));
$("dl-json").addEventListener("click", guarded(async () => download("techniques.json", await exported("json"), "application/json")));
