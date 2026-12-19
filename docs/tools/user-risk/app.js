"use strict";

// Account names and roles come from uploaded files, so everything is added as text.
const $ = (id) => document.getElementById(id);
if (location.pathname.startsWith("/tools/")) $("toolbox-link").hidden = false;
const TYPES = { human: "Person", service: "Service account", ai_agent: "AI agent" };
const files = { accounts: null, signins: null };
let data = null;
let filter = "all";
let current = null;

function h(tag, props, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k === "class") el.className = v;
    else if (k === "text") el.textContent = v;
    else if (k === "style") el.style.cssText = v;
    else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, v === true ? "" : v);
  }
  for (const kid of kids.flat(Infinity)) if (kid !== null && kid !== undefined && kid !== false) el.append(kid);
  return el;
}

async function call(action, body) {
  const res = await fetch(`api/${action}`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
  const out = await res.json();
  if (!res.ok) throw new Error(out.error || "That did not work.");
  return out;
}

async function load(body) {
  $("msg").textContent = "Scoring…";
  $("msg").classList.remove("error");
  try {
    data = await call("score", body);
    $("msg").textContent = `${data.accounts} accounts scored${data.with_signins ? ", with sign-in stories" : ""}.`;
    $("main").hidden = false;
    drawOverview();
    drawFixes();
    drawTable();
    select(data.results[0].account);
  } catch (err) { $("msg").textContent = err.message; $("msg").classList.add("error"); }
}

$("sample").addEventListener("click", () => load({ sample: true }));
for (const [id, key] of [["accounts-file", "accounts"], ["signins-file", "signins"]]) {
  $(id).addEventListener("change", async (ev) => {
    const f = ev.target.files[0];
    if (f && f.size > 4.5 * 1024 * 1024) { $("msg").textContent = "That file is too big (limit about 4.5 MB)."; return; }
    files[key] = f ? await f.text() : null;
    $("score").disabled = !files.accounts;
  });
}
$("score").addEventListener("click", () => load({ accounts: files.accounts, signins: files.signins || undefined }));
for (const b of document.querySelectorAll("[data-type]")) {
  b.addEventListener("click", () => {
    filter = b.dataset.type;
    for (const o of document.querySelectorAll("[data-type]")) o.setAttribute("aria-pressed", String(o === b));
    drawTable();
  });
}

function drawOverview() {
  const b = data.bands;
  const tile = (n, label, cls) => h("div", { class: `tile ${cls}` }, h("b", { text: String(n || 0) }), h("span", { text: label }));
  $("overview").replaceChildren(h("div", { class: "tiles" },
    tile(b.critical, "critical", "critical"), tile(b.high, "high", "high"), tile(b.medium, "medium", "medium"), tile(b.low, "low", "low"),
    tile(`${data.types.ai_agent || 0} / ${data.types.service || 0}`, "AI agents / service accounts", "machines")));
}

function drawFixes() {
  const max = Math.max(...data.top_fixes.map((f) => f.saves), 1);
  $("fixes").replaceChildren(
    h("h2", { text: "Fix these first" }),
    h("p", { class: "small", text: "Each fix, applied to every account it fits, and how many points of risk it removes in total." }),
    h("ul", { class: "fixes" }, data.top_fixes.map((f) => h("li", {},
      h("span", { class: "fix-label", text: `${f.label} (${f.count} account${f.count === 1 ? "" : "s"})` }),
      h("span", { class: "bar" }, h("span", { style: `width:${Math.max(2, (100 * f.saves) / max)}%` })),
      h("span", { class: "mono saves", text: `-${f.saves}` })))),
  );
}

function drawTable() {
  const rows = data.results.filter((r) => filter === "all" || r.type === filter);
  $("table").replaceChildren(
    h("thead", {}, h("tr", {}, h("th", { text: "Account" }), h("th", { text: "Type" }), h("th", { text: "Risk" }), h("th", { class: "n", text: "Likelihood × impact" }))),
    h("tbody", {}, rows.map((r) => h("tr", { class: r.account === current ? "on" : "", tabindex: "0", onclick: () => select(r.account), onkeydown: (e) => { if (e.key === "Enter") select(r.account); } },
      h("td", {}, h("b", { class: "mono", text: r.account }), h("span", { class: "role", text: r.role })),
      h("td", { text: TYPES[r.type] }),
      h("td", {}, h("span", { class: `meter ${r.band}` }, h("span", { style: `width:${r.risk}%` })), h("span", { class: `band ${r.band}`, text: `${r.risk} ${r.band}` })),
      h("td", { class: "n mono", text: `${r.likelihood} × ${r.impact}` })))),
  );
}

function select(account) {
  current = account;
  drawTable();
  const r = data.results.find((x) => x.account === account);
  $("detail").replaceChildren(
    h("div", { class: `head ${r.band}` }, h("span", { class: "mono", text: r.account }), h("b", { text: `${r.risk}` }), h("span", { text: `${r.band} risk, ${TYPES[r.type].toLowerCase()}${r.department ? `, ${r.department}` : ""}` })),
    h("h3", { text: `Likelihood: ${r.likelihood} points` }),
    r.likelihood_reasons.length ? h("ul", { class: "reasons" }, r.likelihood_reasons.map((x) => h("li", { class: x.points < 0 ? "good" : "" },
      h("span", { class: "mono pts", text: `${x.points > 0 ? "+" : ""}${x.points}` }), h("span", { text: x.why })))) : h("p", { class: "small", text: "Nothing makes this account easier to take over." }),
    h("h3", { text: `Impact: × ${r.impact}` }),
    r.impact_reasons.length ? h("ul", { class: "reasons" }, r.impact_reasons.map((x) => h("li", {},
      h("span", { class: "mono pts", text: `× ${x.times}` }), h("span", { text: x.why })))) : h("p", { class: "small", text: "An ordinary account: no extra reach." }),
    h("p", { class: "small mono", text: `${r.likelihood} × ${r.impact} = ${Math.round(r.likelihood * r.impact)}${r.likelihood * r.impact > 100 ? ", capped at 100" : ""}` }),
    h("h3", { text: "Fixes for this account" }),
    r.fixes.length ? h("ul", { class: "reasons" }, r.fixes.map((f) => h("li", { class: "good" }, h("span", { class: "mono pts", text: `-${f.saves}` }), h("span", { text: f.label }))))
      : h("p", { class: "small", text: "Nothing obvious left to fix." }),
  );
}
