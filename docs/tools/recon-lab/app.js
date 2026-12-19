"use strict";
// Generic findings view shared by the detection tools. The engine returns:
// { verdict:{level,label,why}, summary, tiles:[[n,label,tone]], notes:[..], findings:[{score,tone,title,subtitle,why:[..],fields:[[k,v]],technique,series,rows:{headers,rows}}], table:{title,headers,rows} }
let data = null;
let current = 0;
$("sample").addEventListener("click", () => run({ sample: true }));
$("file").addEventListener("change", async (ev) => { try { const t = await readFile(ev.target); if (t) run({ records: t }); } catch (err) { say(err.message, true); } });

// Optional live button: tools that look at something real (this computer, your lab) call "discover".
if ($("scan")) $("scan").addEventListener("click", () => run({}, "discover"));

async function run(body, action = "analyse") {
  say("Working…");
  try {
    data = await call(action, body);
    say(data.summary || "");
    current = 0;
    draw();
  } catch (err) { say(err.message, true); }
}

function spark(series, labels) {
  const max = Math.max(...series, 1);
  return h("div", { class: "spark", role: "img", "aria-label": `Counts over time, highest ${max}` },
    series.map((v, i) => h("span", { title: `${labels ? labels[i] + ": " : ""}${v}`, style: `--v:${(v / max).toFixed(3)}` })));
}

function draw() {
  $("main").hidden = false;
  const v = data.verdict;
  const f = data.findings;
  put($("main"),
    h("div", { class: `verdict ${v.level}` }, h("b", { text: v.label }), h("span", { text: v.why })),
    h("div", { class: "tiles" }, (data.tiles || []).map(([n, label, tone]) => tile(n, label, tone))),
    (data.notes || []).length ? h("ul", { class: "why warn notes" }, data.notes.map((n) => h("li", { text: n }))) : null,
    f.length ? h("div", { class: "two findings-layout" },
      h("section", { class: "block" }, h("h2", { text: data.findings_title || "Findings" }),
        h("ul", { class: "findings" }, f.map((x, i) => h("li", {},
          h("button", { type: "button", class: `finding ${x.tone || "dim"}`, "aria-current": String(i === current), onclick: () => { current = i; draw(); } },
            h("span", { class: "chip", text: String(x.score) }), h("span", { class: "ft" }, h("b", { text: x.title }), h("span", { class: "small", text: x.subtitle || "" }))))))),
      detail(f[current])) : h("p", { class: "small", text: "Nothing to show." }),
    data.table ? h("section", { class: "block" }, h("h2", { text: data.table.title }), table(data.table.headers, data.table.rows)) : null,
  );
}

function detail(x) {
  return h("aside", { class: "block detail" },
    h("div", { class: `head ${x.tone || "dim"}` }, h("b", { text: x.title }), x.subtitle ? h("span", { class: "small", text: x.subtitle }) : null),
    h("ul", { class: `why ${x.tone || "dim"}` }, (x.why || []).map((w) => h("li", { text: w }))),
    x.series ? spark(x.series, x.series_labels) : null,
    x.fields ? h("dl", { class: "kv" }, x.fields.map(([k, val]) => [h("dt", { text: k }), h("dd", { class: "mono", text: String(val ?? "") })])) : null,
    x.technique ? h("p", { class: "small mono", text: x.technique }) : null,
    x.tree ? h("div", { class: "tree" }, h("h3", { text: "Process tree" }), h("ul", {}, tree(x.tree))) : null,
    x.rows ? table(x.rows.headers, x.rows.rows) : null,
  );
}

function tree(n) {
  return h("li", { class: n.flag ? "flagged" : "" },
    h("div", { class: "node" }, h("b", { class: "mono", text: n.name }), n.time ? h("span", { class: "small", text: ` ${n.time}` }) : null,
      n.flag ? h("span", { class: "chip bad", text: n.flag }) : null, n.more ? h("span", { class: "small", text: ` +${n.more} more like it` }) : null,
      n.cmd ? h("div", { class: "mono cmd", text: n.cmd }) : null),
    (n.children || []).length ? h("ul", {}, n.children.map(tree)) : null);
}
