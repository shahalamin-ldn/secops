"use strict";

// Log fields are attacker-controlled (user agents, details), so everything is added as text.
const $ = (id) => document.getElementById(id);
if (location.pathname.startsWith("/tools/")) $("toolbox-link").hidden = false;
const LEVEL = { takeover: "Likely takeover", check: "Needs a look", attempted: "Attacked, not breached", normal: "Normal" };
let data = null;

function h(tag, props, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k === "class") el.className = v;
    else if (k === "text") el.textContent = v;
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
  $("msg").textContent = "Reading…";
  $("msg").classList.remove("error");
  try {
    data = await call("build", body);
    $("msg").textContent = `${data.rows.toLocaleString()} records, ${data.accounts} accounts, ${data.start} to ${data.end} UTC`;
    $("main").hidden = false;
    drawOverview();
    drawAccounts();
    const first = data.stories[0];
    if (first) select(first.user);
  } catch (err) { $("msg").textContent = err.message; $("msg").classList.add("error"); }
}

$("sample").addEventListener("click", () => load({ sample: true }));
$("build").addEventListener("click", () => load({ records: $("records").value }));
$("file").addEventListener("change", async (ev) => {
  const f = ev.target.files[0];
  if (!f) return;
  if (f.size > 4.5 * 1024 * 1024) { $("msg").textContent = "That file is too big (limit about 4.5 MB)."; return; }
  load({ records: await f.text() });
});

function drawOverview() {
  const c = data.counts;
  const tile = (n, label, cls) => h("div", { class: `tile ${cls}` }, h("b", { text: String(n || 0) }), h("span", { text: label }));
  $("overview").replaceChildren(
    h("div", { class: "tiles" },
      tile(c.takeover, "likely taken over", "takeover"), tile(c.check, "need a closer look", "check"),
      tile(c.attempted, "attacked, not breached", "attempted"), tile(c.normal, "look normal", "normal")),
    ...data.campaigns.map((k) => h("div", { class: "campaign" },
      h("b", { text: `Password spray: ${k.attempts} attempts on ${k.accounts} accounts in ${k.duration}` }),
      h("span", { text: `From ${k.addresses} addresses in ${k.network}, about ${k.per_minute} a minute${k.scripted ? ". Evenly spaced: a script or AI agent, not people" : ""}.` }))),
  );
}

function drawAccounts() {
  const button = (s) => h("button", { type: "button", class: `acct ${s.verdict.level}`, "data-user": s.user, onclick: () => select(s.user) },
    h("span", { class: "name", text: s.user }), h("span", { class: "lvl", text: LEVEL[s.verdict.level] }));
  const main = data.stories.filter((s) => s.verdict.level !== "attempted");
  const sprayed = data.stories.filter((s) => s.verdict.level === "attempted");
  $("accounts").replaceChildren(
    ...main.map(button),
    sprayed.length ? h("details", { class: "group" }, h("summary", { text: `${sprayed.length} attacked, not breached` }), sprayed.map(button)) : null,
  );
}

function select(user) {
  for (const b of document.querySelectorAll(".acct")) b.setAttribute("aria-current", String(b.dataset.user === user));
  const s = data.stories.find((x) => x.user === user);
  $("story").replaceChildren(...[
    h("div", { class: `verdict ${s.verdict.level}` }, h("span", { class: "who mono", text: s.user }), h("b", { text: s.verdict.label }), h("span", { text: s.verdict.why })),
    h("p", { class: "small", text: `${s.signins} sign-ins (${s.failed} failed), ${s.actions} actions after signing in.` }),
    h("ol", { class: "timeline" }, s.chapters.map(chapter)),
    s.findings.length ? h("section", { class: "block" }, h("h2", { text: "Findings" }),
      h("ul", { class: "findings" }, s.findings.map((f) => h("li", { class: f.severity },
        h("span", { text: f.text }), f.technique ? h("span", { class: "mono small", text: f.technique }) : null)))) : null,
    s.next.length ? h("section", { class: "block" }, h("h2", { text: "What to do next" }), h("ul", { class: "next" }, s.next.map((n) => h("li", { text: n })))) : null,
  ].filter(Boolean));
}

function chapter(c) {
  const ev = data.evidence || {};
  const rows = c.rows.map((n) => ev[n]).filter(Boolean);
  return h("li", { class: `ch ${c.tone}` },
    h("span", { class: "when mono", text: c.start === c.end ? c.start : `${c.start}\n${c.end}` }),
    h("div", { class: "body" },
      h("h3", { text: c.title }),
      c.text.map((t) => h("p", { text: t })),
      rows.length ? h("details", { class: "rows" }, h("summary", { text: `Show the ${c.rows.length} row${c.rows.length === 1 ? "" : "s"}` }),
        h("div", { class: "table-wrap" }, h("table", {},
          h("thead", {}, h("tr", {}, ["Time", "Event", "Result", "IP", "Place", "MFA", "Device", "Client or detail"].map((x) => h("th", { text: x })))),
          h("tbody", {}, rows.slice(0, 60).map((r) => h("tr", {},
            [r.time.slice(5), r.event, r.result, r.ip, r.location, r.mfa, r.device, r.detail || r.agent].map((x) => h("td", { text: x || "" })))))))) : null));
}
