"use strict";

// Everything from the data is added as text, never as HTML.

const $ = (id) => document.getElementById(id);
if (location.pathname.startsWith("/tools/")) $("toolbox-link").hidden = false;
const DAY = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
const state = { source: "sample", csv: null, result: null };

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

async function call(action, body) {
  const res = await fetch(`api/${action}`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
  const data = await res.json();
  if (!res.ok) throw new Error(data.error || "That did not work.");
  return data;
}

function hoursText(hours) {
  if (!hours.length || hours.length === 24) return "any hour";
  const runs = [];
  let startH = hours[0], prev = hours[0];
  for (const x of hours.slice(1).concat([null])) {
    if (x !== prev + 1) { runs.push(startH === prev ? `${String(startH).padStart(2, "0")}:00` : `${String(startH).padStart(2, "0")}:00 to ${String(prev).padStart(2, "0")}:59`); startH = x; }
    prev = x;
  }
  return runs.join(", ") + " UTC";
}

async function load() {
  const body = { source: state.source };
  if (state.source === "csv") body.csv = state.csv;
  $("source-line").textContent = "Working it out...";
  try {
    state.result = await call("analyse", body);
    draw();
  } catch (err) { $("source-line").textContent = err.message; }
}

function draw() {
  const r = state.result;
  $("problems").hidden = !(r.problems && r.problems.length);
  if (r.problems?.length) $("problems").textContent = `Some rows were skipped: ${r.problems.slice(0, 4).join("; ")}`;
  if (r.empty) { $("main").hidden = true; $("source-line").textContent = "No alerts found in that data."; return; }
  $("main").hidden = false;
  $("source-line").textContent = `Showing ${r.source_label}: ${r.alerts.toLocaleString()} alerts from ${r.start.slice(0, 10)} to ${r.end.slice(0, 10)} (UTC).`;
  drawCompare(r);
  $("g-sum").textContent = `${r.alerts.toLocaleString()} alerts become ${r.cases.toLocaleString()} cases (${r.case_reduction_pct}% fewer things to look at)`;
  $("storms").replaceChildren(r.storms.length ? h("table", {},
    h("thead", {}, h("tr", {}, ["Rule", "Where", "Alerts in case", "From", "To", "Real"].map((t, i) => h("th", { class: i >= 2 && i !== 3 && i !== 4 ? "n" : "", text: t })))),
    h("tbody", {}, r.storms.slice(0, 12).map((c) => h("tr", {}, h("td", { text: c.rule }), h("td", { class: "mono", text: c.host || c.user || c.src || "-" }),
      h("td", { class: "n", text: c.count }), h("td", { class: "mono", text: c.first.replace("T", " ").slice(0, 16) }),
      h("td", { class: "mono", text: c.last.replace("T", " ").slice(0, 16) }), h("td", { class: "n", text: c.real ? `${c.real}${c.machine_speed ? ", machine speed" : ""}` : "" })))))
    : h("p", { class: "empty", text: "No storms of repeats." }));
  drawSuggestions(r);
  $("refused").replaceChildren(...(r.refused.length ? r.refused.map((x) => h("div", {}, h("b", { text: x.rule + (x.scope ? ` on ${x.scope}` : "") }), h("br"), x.reason))
    : [h("p", { class: "empty", text: "Nothing refused." })]));
  drawAccepted(r);
  $("ranking").replaceChildren(h("table", {},
    h("thead", {}, h("tr", {}, ["Rule", "Source", "Alerts", "Share", "Harmless", "Real", "Why it is noisy"].map((t, i) => h("th", { class: i >= 2 && i <= 5 ? "n" : "", text: t })))),
    h("tbody", {}, r.ranking.map((x) => h("tr", {}, h("td", { text: x.rule }), h("td", { text: x.source }), h("td", { class: "n", text: x.count }),
      h("td", { class: "n", text: `${x.share_pct}%` }), h("td", { class: "n", text: x.noise_pct === null ? "n/a" : `${x.noise_pct}%` }),
      h("td", { class: "n", text: x.real || "" }), h("td", { class: "why", text: x.why.join("; ") || "-" }))))));
}

function meter(pct) {
  const m = h("div", { class: "meter", role: "img", "aria-label": `${pct}% of alerts hidden` }, h("i"));
  m.firstChild.style.width = `${Math.min(100, pct)}%`;
  return m;
}

function drawCompare(r) {
  const sc = r.replay_shortcut, rr = r.replay_recommended;
  $("way-shortcut").replaceChildren(
    h("h3", { text: "The shortcut" }),
    h("p", { class: "what", text: `Switch off the ${sc.rules.length} noisiest rules completely. It is what tired teams do.` }),
    h("div", { class: "big" }, h("div", {}, h("b", { text: `${sc.reduction_pct}%` }), h("span", { text: "quieter" })),
      h("div", { class: "danger" }, h("b", { text: String(sc.real_hidden_count) }), h("span", { text: "real attacks it would have hidden" }))),
    meter(sc.reduction_pct),
    sc.real_hidden_count ? h("ul", {}, summarise(sc.real_hidden).map((t) => h("li", { text: t }))) : null);
  $("way-careful").replaceChildren(
    h("h3", { text: "The careful way" }),
    h("p", { class: "what", text: "Accept the low and medium risk suggestions below: narrow, expiring, and watched." }),
    h("div", { class: "big" }, h("div", {}, h("b", { text: `${rr.reduction_pct}%` }), h("span", { text: "quieter" })),
      h("div", { class: "danger" }, h("b", { text: String(rr.real_hidden_count) }), h("span", { text: "real attacks hidden" })),
      h("div", {}, h("b", { text: String(rr.resurfaced) }), h("span", { text: "resurfaced for a look" }))),
    meter(rr.reduction_pct),
    rr.resurfaced ? h("ul", {}, [...new Set(rr.resurfaced_samples.map((x) => `${x.rule} from ${x.scope}: ${x.reasons.join(", ")}`))].slice(0, 3).map((t) => h("li", { text: t }))) : null);
}

function summarise(items) {
  const groups = {};
  for (const x of items) {
    const key = `${x.rule}${x.where ? ` on ${x.where}` : ""}`;
    groups[key] = groups[key] || { n: 0, first: x.time };
    groups[key].n += 1;
  }
  return Object.entries(groups).map(([k, v]) => `${v.n} x ${k}, ${v.first.slice(0, 16).replace("T", " ")} UTC`);
}

function drawSuggestions(r) {
  const accepted = new Set((r.accepted || []).filter((a) => a.status === "active").map((a) => `${a.rule}|${a.entity}|${a.value}`));
  $("suggestions").replaceChildren(...(r.suggestions.length ? r.suggestions.map((s) => {
    const done = accepted.has(`${s.rule}|${s.entity}|${s.value}`);
    const owner = h("input", { type: "text", class: "owner", placeholder: "Owner", maxlength: "60" });
    const reason = h("input", { type: "text", class: "reason", placeholder: "Why it is safe to hide", maxlength: "300" });
    const days = h("input", { type: "number", class: "days", min: "1", max: "90", value: s.risk === "low" ? "30" : "14", "aria-label": "Days until it expires" });
    const risky = s.risk === "high" ? h("input", { type: "checkbox" }) : null;
    const btn = h("button", { type: "button", class: "primary", text: "Accept", disabled: Boolean(risky) });
    const msg = h("span", { class: "msg" });
    if (risky) risky.addEventListener("change", () => { btn.disabled = !risky.checked; });
    btn.addEventListener("click", async () => {
      btn.disabled = true;
      try {
        await call("accept", { suggestion: s, owner: owner.value, reason: reason.value, days: Number(days.value) || 30 });
        await load();
      } catch (err) { msg.textContent = err.message; msg.classList.add("error"); btn.disabled = Boolean(risky) && !risky.checked; }
    });
    const w = s.watch;
    return h("article", { class: `sug ${s.risk}` },
      h("div", { class: "sug-top" }, h("h3", {}, `${s.rule} on ${s.scope_label}`, h("span", { class: `chip ${s.risk}`, text: `${s.risk} risk` })),
        h("span", { class: "hides", text: `hides ${s.count} alerts (${s.reduction_pct}%)` })),
      h("div", { class: "cols" },
        h("div", {}, h("h4", { text: "Evidence" }), h("ul", {}, s.evidence.map((e) => h("li", { text: e })))),
        h("div", {}, h("h4", { text: "Comes back if" }), h("ul", {},
          h("li", { text: `it happens outside ${hoursText(w.hours)}` }),
          w.weekdays.length && w.weekdays.length < 7 ? h("li", { text: `it happens on a day other than ${w.weekdays.map((d) => DAY[d]).join(", ")}` }) : null,
          h("li", { text: `more than ${w.max_per_hour} arrive in one hour` }),
          h("li", { text: `severity is above ${w.severity_at_most}, or it is tagged AI-related or machine-speed` }))),
        h("div", {}, h("h4", { text: "Attacker's view" }), h("p", { class: "attacker", text: s.blend_in }))),
      ...s.notes.map((n) => h("p", { class: "warnline", text: n })),
      done ? h("p", { class: "msg", text: "Accepted. See Your suppressions below." }) : h("div", { class: "accept" }, owner, reason, days, h("span", { class: "msg", text: "days" }),
        risky ? h("label", {}, risky, "Not recommended. I understand the risk.") : null, btn, msg));
  }) : [h("p", { class: "empty", text: "No safe suggestions in this data." })]));
}

function drawAccepted(r) {
  const items = r.accepted || [];
  const ra = r.replay_accepted;
  $("a-sum").textContent = items.some((x) => x.status === "active")
    ? `Replayed on this data: ${ra.hidden} hidden, ${ra.resurfaced} resurfaced, ${ra.real_hidden_count} real attacks hidden` : "";
  $("accepted").replaceChildren(items.length ? h("table", {},
    h("thead", {}, h("tr", {}, ["ID", "Rule and scope", "Owner and reason", "Expires", "Hidden here", "Status", ""].map((t) => h("th", { text: t })))),
    h("tbody", {}, items.slice().reverse().map((x) => {
      const per = ra.per_suppression[x.id];
      const reason = h("input", { type: "text", placeholder: "Why retire it?", maxlength: "300" });
      const retire = h("button", { type: "button", class: "quiet", text: "Retire" });
      retire.addEventListener("click", async () => {
        try { await call("retire", { id: x.id, reason: reason.value }); await load(); }
        catch (err) { reason.value = ""; reason.placeholder = err.message; }
      });
      return h("tr", {}, h("td", { class: "mono", text: x.id }), h("td", {}, x.rule, h("br"), h("span", { class: "mono", text: x.scope_label })),
        h("td", {}, x.owner, h("br"), h("span", { class: "why", text: x.reason })), h("td", { class: "mono", text: `${x.expires.slice(0, 10)} (${x.days_left}d)` }),
        h("td", { class: "n", text: per ? `${per.hidden} / ${per.resurfaced} back` : "-" }), h("td", { class: `status-${x.status}`, text: x.status }),
        h("td", {}, x.status === "active" ? h("div", { class: "accept" }, reason, retire) : null));
    })))
    : h("p", { class: "empty", text: "None yet. Accept a suggestion above and it appears here, with its own replay." }));
}

// ---- controls -----------------------------------------------------------------------------------

function press(btn) { for (const b of btn.parentElement.querySelectorAll("button")) b.setAttribute("aria-pressed", String(b === btn)); }
document.querySelector("[data-source=sample]").addEventListener("click", (e) => { state.source = "sample"; press(e.target); load(); });
$("open-csv").addEventListener("click", () => $("csv-file").click());
$("csv-file").addEventListener("change", async (e) => {
  const file = e.target.files[0];
  if (!file) return;
  if (file.size > 20 * 1024 * 1024) { $("source-line").textContent = "That file is over 20 MB."; return; }
  state.csv = await file.text();
  state.source = "csv";
  press($("open-csv"));
  load();
});
async function download(action, body, name) {
  const res = await fetch(`api/${action}`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
  if (!res.ok) return;
  const a = h("a", { href: URL.createObjectURL(await res.blob()), download: name });
  document.body.append(a);
  a.click();
  setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
}
$("get-sample").addEventListener("click", () => download("sample_csv", {}, "synthetic-noisy-alerts.csv"));
for (const b of document.querySelectorAll("[data-export]")) b.addEventListener("click", () => download("export", { format: b.dataset.export }, `suppressions.${b.dataset.export}`));

load();
