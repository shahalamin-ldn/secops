"use strict";

// Everything from the allowlist or the checked text is added to the page as text, never as HTML,
// so a hostile entry or paste cannot run code here.

const $ = (id) => document.getElementById(id);

// When this tool is opened from the secops toolbox, offer a way back.
if (location.pathname.startsWith("/tools/")) $("toolbox-link").hidden = false;

const VERDICT = { "allowed": "Allowed", "expired": "Expired entry", "not-listed": "Not listed" };
const KIND = { ip: "IP address", cidr: "Network range", domain: "Domain", hash: "File hash", user: "User", host: "Computer", process: "Program" };
let lastLint = null;
let openRowForm = null;

function h(tag, props, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k === "class") el.className = v;
    else if (k === "text") el.textContent = v;
    else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, v === true ? "" : v);
  }
  for (const kid of kids.flat()) if (kid !== null && kid !== undefined && kid !== false) el.append(kid);
  return el;
}

async function call(action, body = {}) {
  const res = await fetch(`api/${action}`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
  const type = res.headers.get("Content-Type") || "";
  const data = type.includes("json") ? await res.json() : await res.text();
  if (!res.ok) throw new Error((data && data.error) || "The request failed.");
  return data;
}

function setStatus(id, text, error = false) {
  const el = $(id);
  el.textContent = text;
  el.classList.toggle("error", error);
}

// ---- the list ---------------------------------------------------------------------

async function refresh() {
  const data = await call("list");
  for (const [k, v] of Object.entries(data.summary)) {
    const cell = $(`h-${k}`);
    if (!cell) continue;
    cell.textContent = String(v);
    cell.parentElement.classList.toggle("on", v > 0);
  }
  drawEntries(data.entries);
  drawHistory((await call("history")).history);
}

function drawEntries(entries) {
  const showRetired = $("show-retired").checked;
  const shown = entries.filter((e) => showRetired || e.status !== "retired").reverse();
  const body = $("entries-body");
  body.replaceChildren(...shown.map((e) => {
    const status = e.status === "retired" ? "retired"
      : e.status === "expired" ? `expired ${-e.days_left} days ago`
      : `${e.days_left} days left`;
    const row = h("tr", { class: e.status === "retired" ? "retired" : "" },
      h("td", { class: "mono", text: e.id }),
      h("td", { class: "what" }, h("span", { class: "kind", text: KIND[e.type] || e.type }),
        h("span", { class: "mono", text: (e.wildcard ? "*." : "") + e.value })),
      h("td", {}, h("span", { class: `chip ${e.status}`, text: status }),
        e.warnings && e.warnings.length && e.status !== "retired"
          ? h("div", {}, h("span", { class: "chip warned", title: e.warnings.join(", "), text: "saved despite warnings" })) : null),
      h("td", { text: e.owner }),
      h("td", { text: e.reason + (e.ticket ? ` (${e.ticket})` : "") }),
      h("td", { text: e.added_by || "" }),
      h("td", {}, e.status === "retired" ? null : h("div", { class: "row-actions" },
        h("button", { type: "button", class: "quiet", text: "Renew", onclick: () => rowForm(row, e, "renew") }),
        h("button", { type: "button", class: "quiet", text: "Retire", onclick: () => rowForm(row, e, "retire") }))));
    return row;
  }));
  $("empty").hidden = shown.length > 0;
}

// Renewing or retiring asks for a reason inline, so the change log always says why.
function rowForm(row, entry, op) {
  openRowForm?.remove();
  const reason = h("input", { placeholder: op === "retire" ? "Why is it no longer needed?" : "Why is it still needed?", maxlength: "500" });
  const days = op === "renew" ? h("input", { type: "number", min: "1", max: "365", value: "90", class: "days" }) : null;
  const msg = h("span", { class: "status" });
  const go = async () => {
    try {
      if (op === "retire") await call("retire", { id: entry.id, reason: reason.value });
      else await call("renew", { id: entry.id, reason: reason.value, days: Number(days.value) });
      openRowForm = null;
      await refresh();
    } catch (err) { msg.textContent = err.message; msg.classList.add("error"); }
  };
  const tr = h("tr", { class: "row-form" }, h("td", { colspan: "7" }, h("div", { class: "rf" },
    h("span", { text: `${op === "retire" ? "Retire" : "Renew"} ${entry.id}:` }), reason,
    days ? h("span", { text: "days" }) : null, days,
    h("button", { type: "button", class: "primary", text: op === "retire" ? "Retire entry" : "Renew entry", onclick: go }),
    h("button", { type: "button", class: "quiet", text: "Cancel", onclick: () => { tr.remove(); openRowForm = null; } }), msg)));
  row.after(tr);
  openRowForm = tr;
  reason.focus();
}

function drawHistory(items) {
  $("history").replaceChildren(...items.map((x) => h("li", {},
    h("span", { class: "mono", text: x.time.replace("T", " ").replace("Z", " UTC") }),
    h("span", { text: x.actor }),
    h("span", { text: x.op }),
    h("span", {}, h("span", { class: "mono", text: `${x.id} ${x.value}` }), ` ${x.detail}`))));
}

// ---- adding -------------------------------------------------------------------------

function proposal() {
  return {
    type: $("f-type").value, value: $("f-value").value, reason: $("f-reason").value,
    owner: $("f-owner").value, days: Number($("f-days").value) || 90, ticket: $("f-ticket").value,
  };
}

let lintTimer;
function scheduleLint() {
  clearTimeout(lintTimer);
  lintTimer = setTimeout(runLint, 250);
}

async function runLint() {
  const p = proposal();
  const list = $("lint");
  if (!p.value.trim()) { list.replaceChildren(); $("save").disabled = true; $("ack-row").hidden = true; return; }
  let report;
  try { report = await call("lint", p); } catch (err) { setStatus("save-status", err.message, true); return; }
  lastLint = report;
  const items = [];
  if (report.error) items.push(h("li", { class: "block" }, h("span", { class: "tag", text: "Not valid" }), report.error));
  for (const f of report.findings) {
    items.push(h("li", { class: f.level },
      h("span", { class: "tag", text: f.level === "block" ? "Stop" : f.level === "warn" ? "Warning" : "Note" }),
      f.message, f.technique ? h("span", { class: "tech", title: "MITRE ATT&CK technique", text: f.technique }) : null));
  }
  if (report.ok && !report.findings.some((f) => f.level !== "info")) {
    items.push(h("li", { class: "good" }, h("span", { class: "tag", text: "Looks fine" }),
      `Will be stored as ${report.entry.wildcard ? "*." : ""}${report.entry.value}, expiring ${report.entry.expires}.`));
  }
  list.replaceChildren(...items);
  $("ack-row").hidden = !(report.ok && report.needs_acknowledgement);
  if ($("ack-row").hidden) $("f-ack").checked = false;
  updateSave();
}

function updateSave() {
  const r = lastLint;
  $("save").disabled = !r || !r.ok || (r.needs_acknowledgement && !$("f-ack").checked);
}

async function save() {
  try {
    const { entry } = await call("add", { ...proposal(), acknowledge_risks: $("f-ack").checked });
    setStatus("save-status", `Saved as ${entry.id}, expires ${entry.expires}.`);
    for (const id of ["f-value", "f-reason", "f-ticket"]) $(id).value = "";
    $("f-ack").checked = false;
    $("lint").replaceChildren();
    $("ack-row").hidden = true;
    $("save").disabled = true;
    await refresh();
  } catch (err) { setStatus("save-status", err.message, true); }
}

// ---- checking -----------------------------------------------------------------------

async function check() {
  const text = $("alert-text").value;
  if (!text.trim()) { setStatus("check-status", "Paste some alert text first.", true); return; }
  setStatus("check-status", "Checking...");
  try {
    const { results, summary } = await call("check", { text });
    $("results").replaceChildren(...results.map((r) => h("li", { class: `${r.verdict}${r.notes ? " flagged" : ""}` },
      h("span", { class: "verdict", text: VERDICT[r.verdict] }),
      h("span", { class: "val", text: r.display ? `${r.display}  (${r.value})` : r.value }),
      r.verdict === "allowed" ? h("span", { class: "sub", text: `${r.entry}, owner ${r.owner}: ${r.reason} (${r.days_left} days left)` }) : null,
      r.verdict === "expired" ? h("span", { class: "sub", text: `${r.entry} expired on ${r.expired_on}. Treat it as not listed until someone renews it.` }) : null,
      ...(r.notes || []).map((n) => h("span", { class: "note", text: n })))));
    const n = results.length;
    setStatus("check-status", n ? `${n} indicators: ${summary.allowed || 0} allowed, ${summary["not-listed"] || 0} not listed, ${summary.expired || 0} expired, ${summary.flagged || 0} flagged.` : "No IPs, domains or hashes found in that text.");
  } catch (err) { setStatus("check-status", err.message, true); }
}

// ---- downloads ----------------------------------------------------------------------

async function download(format) {
  const res = await fetch("api/export", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ format }) });
  if (!res.ok) return;
  const blob = await res.blob();
  const a = h("a", { href: URL.createObjectURL(blob), download: `allowlist.${format}` });
  document.body.append(a);
  a.click();
  setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
}

// ---- wiring -------------------------------------------------------------------------

for (const id of ["f-type", "f-value", "f-reason", "f-owner", "f-days", "f-ticket"]) $(id).addEventListener("input", scheduleLint);
$("f-ack").addEventListener("change", updateSave);
$("save").addEventListener("click", save);
$("check").addEventListener("click", check);
$("show-retired").addEventListener("change", refresh);
$("export-csv").addEventListener("click", () => download("csv"));
$("export-json").addEventListener("click", () => download("json"));
$("load-sample").addEventListener("click", async () => {
  try {
    const { added } = await call("load_sample");
    setStatus("save-status", added ? `Loaded ${added} sample entries.` : "The sample entries are already on the list.");
    await refresh();
  } catch (err) { setStatus("save-status", err.message, true); }
});
$("load-alerts").addEventListener("click", async () => {
  $("alert-text").value = await (await fetch("sample.txt")).text();
  check();
});
$("add-form").addEventListener("submit", (e) => e.preventDefault());

refresh().catch((err) => setStatus("save-status", err.message, true));
