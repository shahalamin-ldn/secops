"use strict";

// Everything from the data (rule names, sources) is added as text, never as HTML.

const $ = (id) => document.getElementById(id);
const IN_TOOLBOX = location.pathname.startsWith("/tools/");
if (IN_TOOLBOX) $("toolbox-link").hidden = false;
const NS = "http://www.w3.org/2000/svg";
const SEV = ["P1", "P2", "P3", "P4"];
const SEV_NAME = { P1: "P1 critical", P2: "P2 high", P3: "P3 medium", P4: "P4 low" };
const DAYS = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];

const state = { source: "sample", days: 30, csv: null, result: null };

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
function s(tag, attrs, text) {
  const el = document.createElementNS(NS, tag);
  for (const [k, v] of Object.entries(attrs || {})) el.setAttribute(k, v);
  if (text !== undefined) el.textContent = text;
  return el;
}

function fmt(sec) {
  if (sec === null || sec === undefined) return "n/a";
  sec = Math.floor(sec);  // whole units, rounded down, the same as the server's text
  if (sec < 60) return `${sec}s`;
  if (sec < 3600) return `${Math.floor(sec / 60)}m`;
  if (sec < 86400) return `${Math.floor(sec / 3600)}h ${String(Math.floor((sec % 3600) / 60)).padStart(2, "0")}m`;
  return `${Math.floor(sec / 86400)}d ${Math.floor((sec % 86400) / 3600)}h`;
}

// A bar with rounded ends only on the data side, anchored flat to its baseline.
function hbar(x, y, w, hgt, cls) {
  const r = Math.min(4, w / 2, hgt / 2);
  if (w <= 0) return s("rect", { x, y, width: 0, height: hgt, class: cls });
  return s("path", { class: cls, d: `M${x},${y} h${w - r} a${r},${r} 0 0 1 ${r},${r} v${hgt - 2 * r} a${r},${r} 0 0 1 ${-r},${r} h${-(w - r)} z` });
}

// ---- tooltip ------------------------------------------------------------------------

const tip = $("tip");
function showTip(e, lines) {
  tip.replaceChildren(...lines.map((l, i) => (i === 0 ? h("b", { text: l }) : h("div", { text: l }))));
  tip.hidden = false;
  const pad = 14;
  let x = e.clientX + pad, y = e.clientY + pad;
  const r = tip.getBoundingClientRect();
  if (x + r.width > innerWidth - 8) x = e.clientX - r.width - pad;
  if (y + r.height > innerHeight - 8) y = e.clientY - r.height - pad;
  tip.style.left = `${x}px`;
  tip.style.top = `${y}px`;
}
const hideTip = () => { tip.hidden = true; };

// ---- loading ---------------------------------------------------------------------------

async function load() {
  const body = { source: state.source, days: state.days };
  if (state.source === "csv") body.csv = state.csv;
  $("source-line").textContent = "Working it out...";
  try {
    const res = await fetch("api/analyse", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || "That did not work.");
    state.result = data;
    draw();
  } catch (err) {
    $("source-line").textContent = err.message;
  }
}

function draw() {
  const r = state.result;
  $("problems").hidden = !(r.problems && r.problems.length);
  if (r.problems?.length) $("problems").textContent = `Some rows were skipped: ${r.problems.slice(0, 4).join("; ")}${r.problems.length > 4 ? "..." : ""}`;
  if (r.empty) {
    $("source-line").textContent = state.source === "sla"
      ? "The alert queue is empty. Raise some alerts in the alert SLA timer, or look at the synthetic month."
      : "No alerts found in that data.";
    $("main").hidden = true;
    return;
  }
  $("main").hidden = false;
  $("source-line").textContent = `Showing ${r.source_label}: ${r.start.slice(0, 10)} to ${r.end.slice(0, 10)} (UTC), ${r.current.count.toLocaleString()} alerts in this period.`;
  drawGap(r);
  drawTiles(r);
  $("findings").replaceChildren(...(r.findings.length ? r.findings.map((f) => h("li", { class: f.level, text: f.text })) : [h("li", { text: "Nothing stands out." })]));
  drawDaily(r);
  drawHeat(r);
  drawResponse(r);
  drawBursts(r);
  drawRules(r);
}

// ---- the speed gap ----------------------------------------------------------------------

function drawGap(r) {
  const c = r.current, b = r.breakout;
  const rows = [
    { label: "You: P1/P2, all hours", v: c.high_tta_median_s, cls: "you" },
    { label: "You: office hours", v: c.tta_office_s, cls: "you" },
    { label: "You: nights and weekends", v: c.tta_after_hours_s, cls: "you" },
    { label: "Attacker: average breakout", v: b.average_s, cls: "them" },
    { label: "Attacker: fastest breakout", v: b.fastest_s, cls: "them" },
  ];
  const verdict = $("gap-verdict");
  if (c.high_tta_median_s === null) { verdict.textContent = "Not enough acknowledged P1/P2 alerts to compare."; verdict.className = "gap-verdict"; }
  else if (c.high_tta_median_s > b.average_s) {
    verdict.textContent = `${fmt(c.high_tta_median_s - b.average_s)} slower than the average attacker`;
    verdict.className = "gap-verdict bad";
  } else { verdict.textContent = `${fmt(b.average_s - c.high_tta_median_s)} faster than the average attacker`; verdict.className = "gap-verdict good"; }

  const W = 760, labelW = 200, rowH = 26, barH = 18, top = 22;
  const H = top + rows.length * rowH + 6;
  const max = Math.max(...rows.map((x) => x.v || 0)) * 1.12 || 1;
  const X = (v) => labelW + (v / max) * (W - labelW - 60);
  const svg = s("svg", { viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": rows.map((x) => `${x.label} ${fmt(x.v)}`).join(", ") });
  // recessive minute grid
  const step = max > 7200 ? 3600 : max > 1800 ? 900 : 300;
  for (let t = step; t < max; t += step) {
    svg.append(s("line", { class: "gridline", x1: X(t), x2: X(t), y1: top - 6, y2: H - 4 }));
    svg.append(s("text", { class: "lbl", x: X(t), y: top - 10, "text-anchor": "middle" }, fmt(t)));
  }
  rows.forEach((row, i) => {
    const y = top + i * rowH + (rowH - barH) / 2;
    svg.append(s("text", { class: "lbl", x: labelW - 10, y: y + barH * 0.72, "text-anchor": "end" }, row.label));
    if (row.v === null || row.v === undefined) {
      svg.append(s("text", { class: "lbl", x: labelW + 4, y: y + barH * 0.72 }, "no data"));
      return;
    }
    const w = Math.max(2, X(row.v) - labelW);
    const bar = hbar(labelW, y, w, barH, row.cls);
    svg.append(bar);
    svg.append(s("text", { class: "val", x: labelW + w + 6, y: y + barH * 0.72 }, fmt(row.v)));
    const hit = s("rect", { class: "hit", x: 0, y: top + i * rowH, width: W, height: rowH });
    hit.addEventListener("mousemove", (e) => showTip(e, [row.label, row.cls === "you" ? `Median time to acknowledge: ${fmt(row.v)}` : `${fmt(row.v)} from first foothold to other machines`]));
    hit.addEventListener("mouseleave", hideTip);
    svg.append(hit);
  });
  const rx = X(b.average_s);
  svg.append(s("line", { class: "refline", x1: rx, x2: rx, y1: top - 4, y2: H - 2 }));
  $("gap-chart").replaceChildren(svg);
}

// ---- tiles --------------------------------------------------------------------------------

function delta(cur, prev, lowerIsBetter = true, unit = "") {
  if (prev === null || prev === undefined || cur === null || cur === undefined) return h("small", { text: "no earlier period to compare" });
  const diff = cur - prev;
  if (Math.abs(diff) < 0.05) return h("small", { text: "same as the period before" });
  const worse = lowerIsBetter ? diff > 0 : diff < 0;
  return h("small", { class: worse ? "up" : "down", text: `${diff > 0 ? "up" : "down"} ${Math.abs(Math.round(diff * 10) / 10)}${unit} on the period before` });
}

function drawTiles(r) {
  const c = r.current, p = r.previous;
  const tile = (label, value, sub) => h("div", { class: "tile" }, h("span", { text: label }), h("b", { text: value }), sub);
  $("tiles").replaceChildren(
    tile("Alerts", c.count.toLocaleString(), delta(c.count, p?.count, true)),
    tile("Deadlines met (acknowledge)", c.sla_overall_pct === null ? "n/a" : `${c.sla_overall_pct}%`, delta(c.sla_overall_pct, p?.sla_overall_pct, false, " pts")),
    tile("False positives", c.false_positive_pct === null ? "n/a" : `${c.false_positive_pct}%`, delta(c.false_positive_pct, p?.false_positive_pct, true, " pts")),
    tile("Out of office hours", c.after_hours_pct === null ? "n/a" : `${c.after_hours_pct}%`, h("small", { text: "of alerts arrived nights or weekends" })),
    tile("AI-related alerts", String(c.ai_count), delta(c.ai_count, p?.ai_count, true)),
  );
}

// ---- alerts per day (stacked by severity) ----------------------------------------------------

function drawDaily(r) {
  $("sev-legend").replaceChildren(...SEV.map((k) => h("span", {}, h("i", { class: "", "data-sev": k }), SEV_NAME[k])));
  for (const i of $("sev-legend").querySelectorAll("i")) i.style.background = `var(--sev${i.dataset.sev.slice(1)})`;
  const days = r.daily;
  const W = 720, H = 250, left = 34, bottom = 26, top = 8;
  const max = Math.max(1, ...days.map((d) => d.total));
  const niceMax = Math.ceil(max / 10) * 10;
  const Y = (v) => top + (H - top - bottom) * (1 - v / niceMax);
  const slot = (W - left) / days.length;
  const bw = Math.max(3, Math.min(26, slot - 4));
  const svg = s("svg", { viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": `Alerts per day, ${days.length} days, most ${max} in a day. A table view is available.` });
  for (let i = 0; i <= 4; i++) {
    const v = (niceMax / 4) * i;
    svg.append(s("line", { class: "gridline", x1: left, x2: W, y1: Y(v), y2: Y(v) }));
    svg.append(s("text", { class: "lbl", x: left - 6, y: Y(v) + 4, "text-anchor": "end" }, String(Math.round(v))));
  }
  const every = days.length > 16 ? 3 : days.length > 8 ? 2 : 1;
  days.forEach((d, i) => {
    const x = left + i * slot + (slot - bw) / 2;
    let y = Y(0);
    const g = s("g", { class: "bar-group" });
    const segs = SEV.slice().reverse().filter((k) => d.by_severity[k] > 0);  // P4 at the bottom, P1 on top
    segs.forEach((k, j) => {
      const hgt = Y(0) - Y(d.by_severity[k]);
      const gap = j < segs.length - 1 ? 2 : 0;  // 2px surface gap between stacked fills
      const isTop = j === segs.length - 1;
      const yTop = y - hgt;
      if (isTop) {
        const rr = Math.min(4, bw / 2, Math.max(0, hgt - 1));
        g.append(s("path", { class: `s-${k}`, d: `M${x},${y} v${-(hgt - rr)} a${rr},${rr} 0 0 1 ${rr},${-rr} h${bw - 2 * rr} a${rr},${rr} 0 0 1 ${rr},${rr} v${hgt - rr} z` }));
      } else {
        g.append(s("rect", { class: `s-${k}`, x, y: yTop + gap, width: bw, height: Math.max(0, hgt - gap) }));
      }
      y = yTop;
    });
    const hit = s("rect", { class: "hit", x: left + i * slot, y: top, width: slot, height: H - top - bottom });
    hit.addEventListener("mousemove", (e) => showTip(e, [`${d.weekday} ${d.date}`, `${d.total} alerts`, ...SEV.map((k) => `${SEV_NAME[k]}: ${d.by_severity[k]}`),
      `AI-related: ${d.ai}`, `P1/P2 median pick-up: ${fmt(d.high_tta_median_s)}`]));
    hit.addEventListener("mouseleave", hideTip);
    g.append(hit);
    svg.append(g);
    if (i % every === 0) svg.append(s("text", { class: "lbl", x: left + i * slot + slot / 2, y: H - 8, "text-anchor": "middle" }, d.date.slice(5)));
  });
  svg.append(s("line", { class: "baseline", x1: left, x2: W, y1: Y(0), y2: Y(0) }));
  $("daily-chart").replaceChildren(svg);
  $("daily-table").replaceChildren(h("table", {},
    h("thead", {}, h("tr", {}, h("th", { text: "Date" }), h("th", { class: "n", text: "Total" }), ...SEV.map((k) => h("th", { class: "n", text: k })), h("th", { class: "n", text: "AI" }), h("th", { class: "n", text: "P1/P2 pick-up" }))),
    h("tbody", {}, days.map((d) => h("tr", {}, h("td", { class: "mono", text: `${d.weekday} ${d.date}` }), h("td", { class: "n", text: d.total }),
      ...SEV.map((k) => h("td", { class: "n", text: d.by_severity[k] })), h("td", { class: "n", text: d.ai }), h("td", { class: "n", text: fmt(d.high_tta_median_s) }))))));
}

// ---- heatmap ------------------------------------------------------------------------------------

function drawHeat(r) {
  const grid = r.heatmap;
  const max = Math.max(1, ...grid.flat());
  const cell = 22, gap = 2, left = 38, top = 18;
  const W = left + 24 * (cell + gap), H = top + 7 * (cell + gap) + 4;
  const svg = s("svg", { viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": `Alerts by hour and weekday. Busiest hour has ${max} alerts.` });
  for (let hr = 0; hr < 24; hr += 3) svg.append(s("text", { class: "lbl", x: left + hr * (cell + gap) + cell / 2, y: 11, "text-anchor": "middle" }, String(hr).padStart(2, "0")));
  grid.forEach((row, d) => {
    svg.append(s("text", { class: "lbl", x: left - 6, y: top + d * (cell + gap) + cell * 0.7, "text-anchor": "end" }, DAYS[d]));
    row.forEach((v, hr) => {
      const level = v === 0 ? 0 : Math.max(1, Math.ceil((v / max) * 6));
      const rect = s("rect", { class: `cell h${level}`, x: left + hr * (cell + gap), y: top + d * (cell + gap), width: cell, height: cell, rx: 3 });
      rect.addEventListener("mousemove", (e) => showTip(e, [`${DAYS[d]} ${String(hr).padStart(2, "0")}:00 to ${String(hr + 1).padStart(2, "0")}:00 UTC`, `${v} alert${v === 1 ? "" : "s"}`,
        d < 5 && hr >= 8 && hr < 18 ? "Office hours" : "Out of hours"]));
      rect.addEventListener("mouseleave", hideTip);
      svg.append(rect);
    });
  });
  svg.append(s("rect", { class: "office", x: left + 8 * (cell + gap) - 1.5, y: top - 1.5, width: 10 * (cell + gap) + 1, height: 5 * (cell + gap) + 1, rx: 4 }));
  $("heatmap").replaceChildren(svg);
  const key = s("svg", { viewBox: "0 0 90 8" });
  for (let i = 0; i <= 6; i++) key.append(s("rect", { class: `h${i}`, x: i * 13, y: 0, width: 11, height: 8, rx: 2 }));
  $("heat-key").replaceChildren(h("span", { text: "fewer" }), key, h("span", { text: `more (busiest hour: ${max})` }));
}

// ---- tables ---------------------------------------------------------------------------------------

function drawResponse(r) {
  const c = r.current;
  $("response").replaceChildren(h("table", {},
    h("thead", {}, h("tr", {}, ["Severity", "Alerts", "Median pick-up", "90% within", "Deadline", "Met", "Median resolve"].map((t, i) => h("th", { class: i ? "n" : "", text: t })))),
    h("tbody", {}, SEV.map((k) => h("tr", {}, h("td", { class: "sevtag", text: SEV_NAME[k] }), h("td", { class: "n", text: c.by_severity[k] }),
      h("td", { class: "n", text: fmt(c.mtta_median_s[k]) }), h("td", { class: "n", text: fmt(c.mtta_p90_s[k]) }),
      h("td", { class: "n", text: fmt(r.policy[k].ack * 60) }), h("td", { class: "n", text: c.sla_met_pct[k] === null ? "n/a" : `${c.sla_met_pct[k]}%` }),
      h("td", { class: "n", text: fmt(c.mttr_median_s[k]) }))))));
}

function drawBursts(r) {
  $("bursts").replaceChildren(...(r.bursts.length ? r.bursts.map((b) => h("li", {},
    h("b", { text: `${b.count} alerts in ${fmt(b.span_s)}` }), ` from "${b.rule}" at ${b.start.slice(11, 16)} UTC on ${b.start.slice(0, 10)}, about ${b.per_minute} a minute${b.office_hours ? "" : ", out of hours"}.`))
    : [h("li", { class: "empty", text: "None in this period." })]));
}

function drawRules(r) {
  $("rules").replaceChildren(h("table", {},
    h("thead", {}, h("tr", {}, ["Rule", "Source", "Alerts", "False positives", "Median pick-up"].map((t, i) => h("th", { class: i >= 2 ? "n" : "", text: t })))),
    h("tbody", {}, r.rules.map((x) => {
      const bar = h("span", { class: "fpbar" }, h("i"));
      bar.firstChild.style.width = `${x.fp_pct || 0}%`;
      return h("tr", {},
        h("td", {}, x.rule, x.ai ? h("span", { class: "chip ai", text: "AI" }) : null, x.suppress_candidate ? h("span", { class: "chip tune", text: "tune me" }) : null),
        h("td", { text: x.source }), h("td", { class: "n", text: x.count }),
        h("td", { class: "n" }, x.fp_pct === null ? "n/a" : `${x.fp_pct}%`, bar), h("td", { class: "n", text: fmt(x.tta_median_s) }));
    }))));
}

// ---- controls ---------------------------------------------------------------------------------------

function press(group, btn) {
  for (const b of group.querySelectorAll("button")) b.setAttribute("aria-pressed", String(b === btn));
}
for (const b of document.querySelectorAll("[data-source]")) b.addEventListener("click", () => { state.source = b.dataset.source; press(b.parentElement, b); load(); });
for (const b of document.querySelectorAll("[data-days]")) b.addEventListener("click", () => { state.days = Number(b.dataset.days); press(b.parentElement, b); load(); });
$("open-csv").addEventListener("click", () => $("csv-file").click());
$("csv-file").addEventListener("change", async (e) => {
  const file = e.target.files[0];
  if (!file) return;
  if (file.size > 20 * 1024 * 1024) { $("source-line").textContent = "That file is over 20 MB."; return; }
  state.csv = await file.text();
  state.source = "csv";
  press($("open-csv").parentElement, $("open-csv"));
  load();
});
$("daily-table-toggle").addEventListener("click", () => {
  const t = $("daily-table"), open = t.hidden;
  t.hidden = !open;
  $("daily-chart").hidden = open;
  $("daily-table-toggle").textContent = open ? "Show as chart" : "Show as table";
  $("daily-table-toggle").setAttribute("aria-expanded", String(open));
});

async function download(action, body, name) {
  const res = await fetch(`api/${action}`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
  if (!res.ok) return;
  const a = h("a", { href: URL.createObjectURL(await res.blob()), download: name });
  document.body.append(a);
  a.click();
  setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
}
for (const b of document.querySelectorAll("[data-export]")) b.addEventListener("click", () => {
  const body = { source: state.source, days: state.days, format: b.dataset.export };
  if (state.source === "csv") body.csv = state.csv;
  download("export", body, b.dataset.export === "csv" ? "soc-metrics-daily.csv" : "soc-morning-report.md");
});
$("get-sample").addEventListener("click", () => download("sample_csv", {}, "synthetic-alerts.csv"));

load();
