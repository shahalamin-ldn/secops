"use strict";
let data = null;
const TONE = { high: "bad", medium: "warn", low: "dim", normal: "good" };
$("sample").addEventListener("click", () => run({ sample: true }));
$("file").addEventListener("change", async (ev) => { try { const t = await readFile(ev.target); if (t) run({ records: t }); } catch (err) { say(err.message, true); } });

async function run(body) {
  say("Learning…");
  try {
    data = await call("profile", body);
    say(`Learned from ${data.history.rows.toLocaleString()} sign-ins (${data.history.from} to ${data.history.to}); scoring from ${data.test_from} UTC.`);
    $("main").hidden = false;
    const b = data.bands;
    put($("overview"), h("div", { class: "tiles" }, tile(b.high, "high", "bad"), tile(b.medium, "medium", "warn"), tile(b.low, "low", "dim"), tile(b.normal, "normal", "good"),
      tile(Object.keys(data.profiles).length, "people and accounts profiled", "dim")));
    drawList();
    if (data.results.length) select(0);
  } catch (err) { say(err.message, true); }
}

function drawList() {
  const shown = data.results.filter((r) => r.score > 0).concat(data.results.filter((r) => r.score === 0).slice(0, 15));
  put($("list"), table(["Score", "When (UTC)", "Account", "From"], shown.map((r) => [
    h("span", { class: `chip ${TONE[r.band]}`, text: `${r.score} ${r.band}` }), r.time.slice(11, 16), r.user, `${r.location || "?"}, ${r.device || "?"}`]),
  (i) => "clickable"));
  [...$("list").querySelectorAll("tbody tr")].forEach((tr, i) => { tr.tabIndex = 0; tr.addEventListener("click", () => select(data.results.indexOf(shown[i]))); tr.addEventListener("keydown", (e) => { if (e.key === "Enter") select(data.results.indexOf(shown[i])); }); });
}

function select(i) {
  const r = data.results[i];
  const p = data.profiles[r.user];
  const hour = Number(r.time.slice(11, 13));
  const max = p ? Math.max(...p.hours, 1) : 1;
  const chips = (title, obj) => h("div", { class: "chips" }, h("span", { class: "label", text: title }),
    Object.entries(obj || {}).sort((a, b) => b[1] - a[1]).slice(0, 6).map(([k, n]) => h("span", { class: "chip dim", text: `${k} (${n})` })));
  put($("detail"),
    h("div", { class: `verdict ${TONE[r.band]}` }, h("span", { class: "mono small", text: `${r.user}, ${r.time} UTC` }), h("b", { text: `${r.score}: ${r.band}` }),
      r.copycat ? h("span", { text: "Right hour, wrong everything else: the pattern of an attacker (or AI agent) told to sign in at the victim's usual time." }) : null),
    h("ul", { class: "why" }, r.why.length ? r.why.map((w) => h("li", { class: w.points ? "warn" : "dim" }, `${w.points ? `+${w.points}  ` : ""}${w.why}`)) : h("li", { class: "good", text: "Matches this account's normal." })),
    p ? [
      h("h3", { text: "Their usual hours" }),
      h("div", { class: "hours", role: "img", "aria-label": `Sign-ins by hour; this one at ${hour}:00` }, p.hours.map((n, hr) => h("span", { class: `hr ${hr === hour ? "now" : ""}`, title: `${hr}:00, ${n} sign-ins`, style: `--v:${(n / max).toFixed(2)}` }))),
      h("div", { class: "hour-axis small" }, h("span", { text: "00" }), h("span", { text: "06" }), h("span", { text: "12" }), h("span", { text: "18" }), h("span", { text: "23" })),
      chips("Places", p.locations), chips("Networks", p.networks), chips("Devices", p.devices), chips("Apps", p.apps),
      h("p", { class: "small", text: `${p.signins} sign-ins learned${p.learning ? " (still learning)" : ""}; up to ${p.max_per_day} a day${p.regular ? "; signs in like clockwork (automation)" : ""}.` }),
    ] : h("p", { class: "small", text: "No history for this account." }),
  );
}
