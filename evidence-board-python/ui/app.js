"use strict";
let data = null;
$("sample").addEventListener("click", () => run({ sample: true }));
$("file").addEventListener("change", async (ev) => {
  try { const t = await readFile(ev.target); if (t) run({ evidence: t }); } catch (err) { say(err.message, true); }
});

async function run(body) {
  say("Linking…");
  try {
    data = await call("correlate", body);
    say(`${data.items.length} items, ${data.entity_count} things mentioned, ${data.shared_count} shared between items (found with the ${data.extractor}).`);
    draw();
  } catch (err) { say(err.message, true); }
}

function draw() {
  const by = Object.fromEntries(data.items.map((i) => [i.id, i]));
  $("main").hidden = false;
  put($("main"),
    h("div", { class: "tiles" }, tile(data.cases.length, "threads", "warn"), tile(data.items.length - data.loose.length, "linked items", "bad"),
      tile(data.loose.length, "unlinked (set aside)", "dim"), tile(data.items.filter((i) => i.talks_to_ai).length, "items talking to AI", "bad")),
    data.cases.length > 1 ? h("p", { class: "small", text: "Threads share nothing in the evidence. They may still be one incident, but nothing here proves it yet." }) : null,
    data.cases.map((c) => thread(c, by)),
    data.loose.length ? h("section", { class: "block" }, h("h2", { text: "Not linked to anything" }),
      h("ul", { class: "why dim" }, data.loose.map((id) => h("li", { text: `${by[id].time}  ${by[id].source}: ${by[id].title || by[id].text.slice(0, 80)}` })))) : null,
  );
}

function thread(c, by) {
  const pivots = c.pivots.slice(0, 8);
  return h("section", { class: "block thread" },
    h("div", { class: "thread-head" }, h("h2", { text: `${c.name}: ${c.start} to ${c.end}` }), h("span", { class: "small", text: c.sources.join(", ") })),
    h("ul", { class: "why warn" }, c.summary.map((s) => h("li", { text: s }))),
    h("h3", { text: "The board" }),
    h("p", { class: "small", text: "Each row is an item in time order; each column is something two or more items share. A dot is a piece of red string." }),
    h("div", { class: "table-wrap" }, h("table", { class: "board" },
      h("thead", {}, h("tr", {}, h("th", { text: "When (UTC)" }), h("th", { text: "Item" }),
        pivots.map((p) => h("th", { class: "pivot" }, h("span", { class: "kind", text: p.name }), h("span", { class: "mono", text: p.value }))))),
      h("tbody", {}, c.items.map((id, n) => {
        const it = by[id];
        const step = n ? c.steps[n - 1] : null;
        const vals = new Set(it.entities.map((e) => e.value));
        return h("tr", { class: step && step.fast ? "fast" : "" },
          h("td", { class: "mono when" }, it.time.slice(5), step ? h("span", { class: "gap", text: step.fast ? `+${step.gap_seconds}s machine speed` : `+${gap(step.gap_seconds)}` }) : null),
          h("td", {}, h("b", { text: it.title || it.source }), h("span", { class: "src", text: ` ${it.source}` }), it.talks_to_ai ? h("span", { class: "chip bad", text: "talks to AI" }) : null,
            h("details", {}, h("summary", { text: "Evidence" }), h("p", { class: "mono ev", text: it.text }))),
          pivots.map((p) => h("td", { class: "dot" }, vals.has(p.value) ? h("span", { class: "pin", title: p.value, "aria-label": `mentions ${p.value}` }) : null)));
      })))),
  );
}

function gap(s) { return s < 120 ? `${s}s` : s < 7200 ? `${Math.round(s / 60)} min` : `${(s / 3600).toFixed(1)} h`; }
