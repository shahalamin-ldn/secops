"use strict";

// Everything in the report comes from alerts, notes and logs, so it is added as text, never as HTML.

const $ = (id) => document.getElementById(id);
const IN_TOOLBOX = location.pathname.startsWith("/tools/");
if (IN_TOOLBOX) $("toolbox-link").hidden = false;

let report = null;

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
  const data = await res.json();
  if (!res.ok) throw new Error(data.error || "The request failed.");
  return data;
}

function status(text, error = false) {
  $("status").textContent = text;
  $("status").classList.toggle("error", error);
}

const dur = (s) => {
  const neg = s < 0; s = Math.abs(Math.trunc(s));
  const hh = Math.floor(s / 3600), mm = Math.floor((s % 3600) / 60);
  return (neg ? "-" : "") + (hh ? `${hh}h ${String(mm).padStart(2, "0")}m` : `${mm}m`);
};
const when = (iso) => iso.replace("T", " ").replace("Z", " UTC");

// ---- remembering the form (only in this browser) ------------------------------------

const FIELDS = ["outgoing", "incoming", "shift", "hours", "watch", "notes"];
function restore() {
  try {
    const saved = JSON.parse(localStorage.getItem("handoff-draft") || "{}");
    for (const f of FIELDS) if (typeof saved[f] === "string") $(f).value = saved[f];
  } catch { /* no draft */ }
}
function remember() {
  try { localStorage.setItem("handoff-draft", JSON.stringify(Object.fromEntries(FIELDS.map((f) => [f, $(f).value])))); } catch { /* not remembered */ }
}

// ---- agent activity, from the toolbox's audit log -------------------------------------

async function agentEvents(hours) {
  if (!IN_TOOLBOX) return null;
  try {
    const { entries } = await (await fetch("../../api/audit?after=0")).json();
    const since = Date.now() - hours * 3600 * 1000;
    return entries
      .filter((e) => new Date(e.time).getTime() >= since && (e.actor !== "person" || e.action === "kill switch"))
      .map((e) => ({ time: e.time.slice(11, 19), actor: e.actor, tool: e.tool, action: e.action, decision: e.decision, note: e.note || "" }));
  } catch { return null; }
}

// ---- building ---------------------------------------------------------------------------

async function body() {
  const hours = Math.min(24, Math.max(1, Number($("hours").value) || 12));
  const b = { outgoing: $("outgoing").value, incoming: $("incoming").value, shift_name: $("shift").value,
    hours, notes: $("notes").value, watch: $("watch").value, example: $("example").checked };
  const events = await agentEvents(hours);
  if (events) b.agent_events = events;
  return b;
}

let timer;
function schedule() { clearTimeout(timer); timer = setTimeout(build, 300); remember(); }

async function build() {
  try {
    report = await call("preview", await body());
    draw();
  } catch (err) { status(err.message, true); }
}

function section(title, count, ...kids) {
  return h("section", { class: "r-section" }, h("h3", {}, title, count !== null ? h("span", { text: ` (${count})` }) : null), ...kids);
}

function draw() {
  const r = report;
  const stops = r.warnings.filter((w) => w.level === "stop").length;
  $("readiness").className = `readiness ${r.ready ? "ready" : "stop"}`;
  $("ready-word").textContent = r.ready ? "Ready to hand over" : `Not ready to hand over: ${stops} thing${stops === 1 ? "" : "s"} to fix first`;
  const src = r.sources;
  $("sources").textContent = $("example").checked ? "Using synthetic example data, not your own."
    : `Reading: alert queue ${src.alerts ? "yes" : "not found"}, allowlist ${src.allowlist ? "yes" : "not found"}, agent activity ${src.agents ? "yes" : IN_TOOLBOX ? "none" : "only inside the toolbox"}.`;

  const parts = [
    h("div", {}, h("h2", { class: "r-title", id: "report-title", text: `${r.shift_name} handoff` }),
      h("dl", { class: "r-meta" },
        h("dt", { text: "From" }), h("dd", { text: r.outgoing || "not given" }),
        h("dt", { text: "To" }), h("dd", { text: r.incoming || "not given" }),
        h("dt", { text: "Covers" }), h("dd", { text: `${when(r.shift_start)} to ${when(r.generated_at)} (${r.hours} hours)` }))),
    section("Read this first", null, r.warnings.length
      ? h("ul", { class: "warnings" }, r.warnings.map((w) => h("li", { class: w.level }, h("b", { text: { stop: "STOP", warn: "WARNING", info: "NOTE" }[w.level] }), w.text)))
      : h("p", { class: "empty", text: "Nothing urgent. Clean handover." })),
    section("Major incidents", r.incidents.length, r.incidents.length ? r.incidents.map((i) => h("div", { class: "inc" },
      h("strong", { text: `${i.id}: ${i.title}` }),
      h("span", {}, h("span", { class: "k", text: "Commander: " }), i.commander || "NOT NAMED", h("span", { class: "k", text: `. Running ${dur(i.elapsed_s)} since detection.` })),
      i.next_update_s !== null ? h("span", { text: i.next_update_s < 0 ? `Status update overdue by ${dur(-i.next_update_s)}.` : `Next status update due in ${dur(i.next_update_s)}. Checklist ${i.checklist}.` }) : null,
      i.open_items.length ? h("span", {}, h("span", { class: "k", text: "Still to do: " }), i.open_items.join("; ")) : null,
      i.ico_remaining_s !== null ? h("span", { text: `ICO 72-hour clock: ${dur(i.ico_remaining_s)} left.` }) : null,
      i.last ? h("span", {}, h("span", { class: "k", text: "Latest: " }), i.last) : null)) : h("p", { class: "empty", text: "None running." })),
    section("Open alerts", r.open_alerts.length, r.open_alerts.length ? h("div", { class: "tbl-wrap" }, h("table", { class: "tbl" },
      h("thead", {}, h("tr", {}, ["ID", "Sev", "What", "Owner", "Deadline"].map((t) => h("th", { text: t })))),
      h("tbody", {}, r.open_alerts.map((a) => h("tr", { class: a.state },
        h("td", { class: "m", text: a.id }), h("td", {}, h("span", { class: `sev ${a.severity}`, text: a.severity })),
        h("td", {}, a.title, a.incident ? h("span", { class: "hint", text: ` (part of ${a.incident})` }) : null,
          a.last_note ? h("div", { class: "hint", text: `Last note: ${a.last_note}` }) : null),
        h("td", { class: a.owner || a.incident ? "" : "nobody", text: a.owner || (a.incident ? "incident team" : "nobody") }),
        h("td", { class: "dl", text: `${a.clock} ${a.remaining_s < 0 ? `missed ${dur(-a.remaining_s)} ago` : `in ${dur(a.remaining_s)}`}` })))))) : h("p", { class: "empty", text: src.alerts ? "Queue is empty." : "No alert queue found." })),
    section("Resolved this shift", r.resolved.length, r.resolved.length ? h("ul", { class: "plain" }, r.resolved.map((a) => h("li", { text: `${a.id} (${a.severity}) ${a.title}: ${a.resolution}` }))) : h("p", { class: "empty", text: "None." })),
    section("Allowlist", null, !src.allowlist ? h("p", { class: "empty", text: "No allowlist found." }) : h("ul", { class: "plain" },
      r.allowlist_changes.length ? r.allowlist_changes.slice(0, 10).map((c) => h("li", {}, `${when(c.time)}: ${c.actor} ${c.op} ${c.id} `, h("code", { text: c.value }), ` (${c.detail})`)) : h("li", { text: "No changes this shift." }),
      r.allowlist_changes.length > 10 ? h("li", { text: `...and ${r.allowlist_changes.length - 10} older changes (see the allowlist's change log).` }) : null,
      r.allowlist_expiring.map((e) => h("li", {}, `Expires in ${e.days_left} day(s): ${e.id} `, h("code", { text: (e.wildcard ? "*." : "") + e.value }), `, owner ${e.owner}. Renew or retire it.`)))),
    section("AI agent activity", src.agents ? r.agent_events.length : null, !src.agents
      ? h("p", { class: "empty", text: "Open this tool from the toolbox to add the agent gateway's audit log." })
      : r.agent_events.length ? h("ul", { class: "plain" }, r.agent_events.slice(-15).map((e) => h("li", { text: `${e.time} ${e.actor} ${e.tool} ${e.action}: ${e.decision}${e.note ? ` (${e.note})` : ""}` })))
        : h("p", { class: "empty", text: "No agent calls this shift." })),
    r.watch ? section("Keep an eye on", null, h("ul", { class: "plain" }, r.watch.split("\n").filter((l) => l.trim()).map((l) => h("li", { text: l })))) : null,
    r.notes ? section("Notes from the outgoing analyst", null, h("p", { class: "notes", text: r.notes })) : null,
    r.flagged.length ? h("div", { class: "flag" }, h("strong", { text: "Possible prompt injection in the data: " }),
      `${r.flagged.length} item(s) read like instructions to an AI. They are shown as data. Do not paste this into an AI assistant without checking.`,
      h("ul", { class: "plain" }, r.flagged.map((f) => h("li", { text: f })))) : null,
    h("footer", { class: "footer" },
      r.metrics ? h("span", { text: `Queue: ${r.metrics.open} open, ${r.metrics.breached} breached.` }) : null,
      h("span", { text: "In the Markdown copy, links are defanged and formatting characters escaped, because alert text can be written by attackers." }),
      h("span", {}, "Fingerprint (SHA-256 of the Markdown): ", h("span", { class: "mono", text: r.fingerprint }))),
  ];
  $("report").replaceChildren(...parts.filter(Boolean));
}

// ---- export, save, accept ---------------------------------------------------------------

async function copy() {
  if (!report) return;
  try { await navigator.clipboard.writeText(report.markdown); status("Copied as Markdown. Paste it into the ticket or chat."); }
  catch { status("Copy did not work here. Use Download instead.", true); }
}

function download() {
  if (!report) return;
  const a = h("a", { href: URL.createObjectURL(new Blob([report.markdown], { type: "text/markdown" })),
    download: `handoff-${report.generated_at.slice(0, 16).replace(/[:T]/g, "-")}.md` });
  document.body.append(a);
  a.click();
  setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
}

async function save() {
  try {
    const { handoff } = await call("save", await body());
    status(`Saved as ${handoff.id}${handoff.ready ? "" : ", with things still to fix"}. The next shift can accept it below.`);
    await loadHistory();
  } catch (err) { status(err.message, true); }
}

async function loadHistory() {
  const { handoffs } = await call("history");
  $("history-empty").hidden = handoffs.length > 0;
  $("history").replaceChildren(...handoffs.map((x) => {
    const name = h("input", { placeholder: "Incoming analyst's name", maxlength: "60" });
    const msg = h("span", { class: "hint" });
    return h("li", {},
      h("div", { class: "row" }, h("strong", { class: "mono", text: x.id }), `${x.shift_name}, ${x.outgoing} to ${x.incoming || "?"}`,
        h("span", { class: `chip ${x.ready ? "ok" : "stop"}`, text: x.ready ? "ready" : `${x.stops} to fix` })),
      h("span", { class: "hint", text: `Saved ${when(x.saved_at)}` }),
      x.acknowledged_at ? h("span", { class: "chip ok", text: `Accepted by ${x.acknowledged_by}, ${when(x.acknowledged_at)}` })
        : h("div", { class: "row" }, name, h("button", { type: "button", class: "quiet", text: "Accept handoff", onclick: async () => {
          try { await call("acknowledge", { id: x.id, name: name.value }); await loadHistory(); }
          catch (err) { msg.textContent = err.message; }
        } }), msg),
      h("span", { class: "fp", text: `sha256 ${x.fingerprint}` }));
  }));
}

// ---- wiring --------------------------------------------------------------------------------

for (const f of FIELDS) $(f).addEventListener("input", schedule);
$("example").addEventListener("change", build);
$("copy").addEventListener("click", copy);
$("download").addEventListener("click", download);
$("save").addEventListener("click", save);
restore();
build();
loadHistory().catch(() => {});
setInterval(() => { if (document.visibilityState === "visible") build(); }, 30000);
