"use strict";

// Everything from the analysed text is added to the page as text, never as HTML,
// so a hostile paste cannot run code in this page.

const $ = (id) => document.getElementById(id);

// When this tool is opened from the secops toolbox, offer a way back.
if (location.pathname.startsWith("/tools/")) $("toolbox-link").hidden = false;

const TYPE_ORDER = ["url", "domain", "ipv4", "ipv6", "email", "sha256", "sha1", "md5", "cve", "mitre_technique", "secret"];
const TYPE_LABELS = {
  url: "URLs", domain: "Domains", ipv4: "IPv4 addresses", ipv6: "IPv6 addresses", email: "Email addresses",
  sha256: "SHA-256 hashes", sha1: "SHA-1 hashes", md5: "MD5 hashes", cve: "CVE IDs",
  mitre_technique: "ATT&CK technique IDs", secret: "Exposed secrets (masked)",
};
const SEVERITY_LABELS = { high: "High", medium: "Medium", low: "Low", info: "Context" };
const VERDICTS = {
  none: ["No instructions aimed at an AI agent found.", "No hidden text, no injection phrases."],
  low: ["Low risk: hidden formatting, but no instructions in it.", "Worth a look before an agent reads it."],
  medium: ["Medium risk: text that gives orders to an AI agent.", "Review it before an agent reads it."],
  high: ["High risk: hidden text that gives orders to an AI agent.", "Do not let an agent read this unreviewed."],
};
const INVISIBLE_NAMES = {
  "\u200b": "zero-width space", "\u200c": "zero-width non-joiner", "\u200d": "zero-width joiner",
  "\u2060": "word joiner", "\ufeff": "zero-width no-break space",
  "\u202a": "left-to-right embedding", "\u202b": "right-to-left embedding", "\u202c": "pop direction",
  "\u202d": "left-to-right override", "\u202e": "right-to-left override",
  "\u2066": "left-to-right isolate", "\u2067": "right-to-left isolate", "\u2068": "first strong isolate", "\u2069": "pop isolate",
};
// zero-width and direction characters, or a run of Unicode tag characters (U+E0020 to U+E007E)
const INVISIBLE_RE = /[\u200b\u200c\u200d\u2060\ufeff\u202a-\u202e\u2066-\u2069]|(?:\udb40[\udc20-\udc7e])+/g;

let lastResult = null;
let lastText = "";

function h(tag, props, ...kids) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(props || {})) {
    if (key === "class") node.className = value;
    else node.setAttribute(key, value);
  }
  node.append(...kids);
  return node;
}

function setStatus(message) {
  $("status").textContent = message;
}

// ---- source view ---------------------------------------------------------

function appendPlain(parent, text) {
  let last = 0;
  for (const match of text.matchAll(INVISIBLE_RE)) {
    if (match.index > last) parent.append(text.slice(last, match.index));
    const token = match[0];
    let label;
    let title;
    if (token.charCodeAt(0) === 0xdb40) {
      let hidden = "";
      for (let i = 1; i < token.length; i += 2) hidden += String.fromCharCode(token.charCodeAt(i) - 0xdc00);
      label = `\u27e6hidden text: ${hidden}\u27e7`;
      title = "Invisible Unicode tag characters carrying a hidden message";
    } else {
      label = `\u27e6${INVISIBLE_NAMES[token]}\u27e7`;
      title = "Invisible character made visible";
    }
    parent.append(h("span", { class: "inv", title }, label));
    last = match.index + token.length;
  }
  if (last < text.length) parent.append(text.slice(last));
}

function collectMarks(result) {
  const marks = [];
  for (const ind of result.indicators) {
    for (const [s, e] of ind.spans) {
      marks.push({ s, e, cls: "m-ioc", title: `${TYPE_LABELS[ind.type]}: ${ind.defanged}` });
    }
  }
  for (const sig of result.ai_signals) {
    if (sig.kind === "hidden-unicode-tags") continue; // shown in place by appendPlain
    for (const [s, e] of sig.spans || []) marks.push({ s, e, cls: "m-signal", title: sig.detail });
  }
  marks.sort((a, b) => a.s - b.s || (b.e - b.s) - (a.e - a.s));
  const kept = [];
  let end = -1;
  for (const m of marks) {
    if (m.e > m.s && m.s >= end) {
      kept.push(m);
      end = m.e;
    }
  }
  return kept;
}

function renderAnnotated(text, result) {
  const pre = $("annotated");
  pre.replaceChildren();
  let pos = 0;
  for (const m of collectMarks(result)) {
    if (m.s > pos) appendPlain(pre, text.slice(pos, m.s));
    const mark = h("mark", { class: m.cls, title: m.title });
    appendPlain(mark, text.slice(m.s, m.e));
    pre.append(mark);
    pos = m.e;
  }
  if (pos < text.length) appendPlain(pre, text.slice(pos));
}

function setTab(which) {
  if (which === "view") {
    if (!lastResult) {
      setStatus("Press Extract indicators first.");
      return;
    }
    if ($("input").value !== lastText) {
      setStatus("The text changed since the last run. Press Extract indicators to refresh.");
      return;
    }
  }
  const viewing = which === "view";
  $("input").hidden = viewing;
  $("annotated").hidden = !viewing;
  $("legend").hidden = !viewing;
  $("tab-edit").setAttribute("aria-selected", String(!viewing));
  $("tab-view").setAttribute("aria-selected", String(viewing));
}

// ---- findings ------------------------------------------------------------

async function copyText(text) {
  try {
    await navigator.clipboard.writeText(text);
    setStatus("Copied.");
  } catch {
    setStatus("Could not copy. Select the text and copy it yourself.");
  }
}

function renderVerdict(result) {
  const risk = result.summary.ai_agent_risk;
  const [line, sub] = VERDICTS[risk];
  const count = result.summary.unique_indicators;
  const types = Object.keys(result.summary.by_type).length;
  const verdict = $("verdict");
  verdict.dataset.risk = risk;
  verdict.replaceChildren(
    h("p", { class: "verdict-line" }, line),
    h("p", { class: "verdict-sub" }, `${sub} ${count} indicator${count === 1 ? "" : "s"} across ${types} type${types === 1 ? "" : "s"}.`),
  );
}

function renderSignals(result) {
  const box = $("signals");
  box.replaceChildren();
  if (!result.ai_signals.length) return;
  const list = h("ul", { class: "signals", "aria-label": "AI-agent signals" });
  for (const sig of result.ai_signals) {
    const item = h("li", { "data-sev": sig.severity },
      h("span", { class: "sev" }, SEVERITY_LABELS[sig.severity]), sig.detail);
    if (sig.evidence) item.append(h("code", {}, sig.evidence));
    list.append(item);
  }
  box.append(list);
}

function renderIndicators(result) {
  const box = $("indicators");
  box.replaceChildren();
  for (const type of TYPE_ORDER) {
    const rows = result.indicators.filter((i) => i.type === type);
    if (!rows.length) continue;
    const table = h("table", { class: "ledger" });
    for (const row of rows) {
      const meta = [row.count > 1 ? `seen ${row.count} times` : "", ...row.tags].filter(Boolean).join(", ");
      const copy = h("button", { class: "copy", type: "button" }, "Copy");
      copy.addEventListener("click", () => copyText(row.defanged));
      table.append(h("tr", {},
        h("td", { class: "val" }, row.defanged),
        h("td", { class: "meta" }, meta),
        h("td", {}, copy)));
    }
    box.append(h("details", { class: "group", open: "" },
      h("summary", {}, TYPE_LABELS[type], h("span", { class: "count" }, String(rows.length))), table));
  }
  const f = result.summary.filtered;
  const hidden = f.internal_ips + f.benign_domains + f.file_like_names;
  if (hidden) {
    box.append(h("p", { class: "meta" },
      `Hidden by filters: ${f.internal_ips} internal IP(s), ${f.benign_domains} common safe domain(s), ${f.file_like_names} file-like name(s).`));
  }
}

function render() {
  renderVerdict(lastResult);
  renderSignals(lastResult);
  renderIndicators(lastResult);
  renderAnnotated(lastText, lastResult);
  $("exports").hidden = false;
}

// ---- actions -------------------------------------------------------------

async function run() {
  const text = $("input").value;
  if (!text.trim()) {
    setStatus("Paste some text first.");
    return;
  }
  const button = $("extract");
  button.disabled = true;
  setStatus("Analysing\u2026");
  try {
    const response = await fetch("api/extract", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        text,
        options: {
          include_internal: $("opt-internal").checked,
          filter_benign: $("opt-benign").checked,
          keep_file_like_tlds: $("opt-filelike").checked,
        },
      }),
    });
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || "The request failed.");
    lastResult = data;
    lastText = text;
    render();
    setTab("view");
    setStatus("Done. Hover a highlight to see what it is.");
  } catch (err) {
    setStatus(err.message || "Could not reach the local server. Is it still running?");
  } finally {
    button.disabled = false;
  }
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
    const response = await fetch("sample.txt");
    $("input").value = await response.text();
    setTab("edit");
    setStatus("Sample loaded. It is made-up data. Press Extract indicators.");
  } catch {
    setStatus("Could not load the sample.");
  }
}

async function openFile(event) {
  const file = event.target.files[0];
  event.target.value = "";
  if (!file) return;
  if (file.size > 8_000_000) {
    setStatus("That file is too large. The limit is about 2 million characters.");
    return;
  }
  $("input").value = await file.text();
  setTab("edit");
  setStatus(`Loaded ${file.name}. Press Extract indicators.`);
}

$("extract").addEventListener("click", run);
$("load-sample").addEventListener("click", loadSample);
$("file").addEventListener("change", openFile);
$("tab-edit").addEventListener("click", () => setTab("edit"));
$("tab-view").addEventListener("click", () => setTab("view"));
$("input").addEventListener("keydown", (event) => {
  if ((event.ctrlKey || event.metaKey) && event.key === "Enter") run();
});
$("copy-text").addEventListener("click", () => lastResult && copyText(lastResult.exports.text));
$("dl-json").addEventListener("click", () => {
  if (!lastResult) return;
  const { exports: _omit, ...clean } = lastResult;
  download("iocs.json", JSON.stringify(clean, null, 2), "application/json");
});
$("dl-csv").addEventListener("click", () => lastResult && download("iocs.csv", lastResult.exports.csv, "text/csv"));
