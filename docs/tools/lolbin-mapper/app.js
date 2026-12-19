"use strict";
let guide = [];
let timer = null;

function drawGuide() {
  const q = $("filter").value.trim().toLowerCase();
  const shown = guide.filter((g) => !q || JSON.stringify(g).toLowerCase().includes(q));
  put($("guide"), shown.map((g) => h("article", { class: "card" },
    h("div", { class: "card-head" }, h("b", { class: "mono", text: g.name }), h("span", { class: "small mono", text: g.techniques.join(", ") })),
    h("p", {}, h("span", { class: "label", text: "Normally: " }), g.normal),
    h("p", {}, h("span", { class: "label", text: "Abused to: " }), g.abuse),
    h("p", { class: "label", text: "Watch for commands that:" }), h("ul", { class: "why warn" }, g.patterns.map((p) => h("li", { text: p }))),
    h("dl", { class: "kv" }, h("dt", { text: "Normal" }), h("dd", { class: "mono", text: g.benign }), h("dt", { text: "Suspicious" }), h("dd", { class: "mono", text: g.suspicious })))),
    shown.length ? null : h("p", { class: "small", text: "Nothing matches." }));
}

async function check() {
  const v = $("cmd").value;
  if (!v.trim()) { put($("check")); return; }
  try {
    const r = await call("check", { command: v });
    put($("check"), h("div", { class: `verdict ${r.level}` }, h("b", { text: r.label })),
      r.hits.map((x) => h("div", { class: "hit" }, h("b", { class: "mono", text: x.tool }), h("span", { class: "small mono", text: ` ${x.techniques.join(", ")}` }),
        x.matched.length ? h("ul", { class: "why bad" }, x.matched.map((m) => h("li", { text: m }))) : h("p", { class: "small", text: `No misuse pattern. ${x.normal}` }))));
  } catch (err) { put($("check"), h("p", { class: "msg error", text: err.message })); }
}

async function scan(body) {
  say("Scanning…");
  try {
    const r = await call("scan", body);
    say(`${r.borrowed_runs} runs of borrowed tools in ${r.events.toLocaleString()} events.`);
    put($("scan"), h("div", { class: "tiles" }, tile(r.new, "unusual patterns", r.new ? "bad" : "good"), tile(r.routine, "routine habits", "dim")),
      h("ul", { class: "groups" }, r.groups.map((g) => h("li", { class: g.routine ? "dim" : "bad" },
        h("div", {}, h("b", { class: "mono", text: g.tool }), h("span", { class: "small", text: ` on ${g.host}, ${g.count} time(s) over ${g.days} day(s)` }), h("span", { class: `chip ${g.routine ? "dim" : "bad"}`, text: g.routine ? "routine" : "unusual" })),
        h("p", { class: "small", text: g.matched.join("; ") + (g.routine ? ". Seen on 5+ days: probably a habit, but check it's an approved one." : "") }),
        h("p", { class: "mono ex", text: g.example })))));
  } catch (err) { say(err.message, true); }
}

(async function init() {
  guide = (await call("guide", {})).guide;
  drawGuide();
  $("filter").addEventListener("input", drawGuide);
  $("cmd").addEventListener("input", () => { clearTimeout(timer); timer = setTimeout(check, 200); });
  $("sample").addEventListener("click", () => scan({ sample: true }));
  $("file").addEventListener("change", async (ev) => { try { const t = await readFile(ev.target); if (t) scan({ records: t }); } catch (err) { say(err.message, true); } });
  $("cmd").value = "vssadmin delete shadows /all /quiet";
  check();
})();
