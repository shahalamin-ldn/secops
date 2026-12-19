"use strict";
let cat = null;
let timer = null;
let last = null;

function techOptions(tacKey, selected) {
  return (cat.techniques[tacKey] || []).map(([id, name]) => h("option", { value: id, text: `${id} ${name}`, selected: id === selected }));
}

function stepRow(s = {}) {
  const tac = h("select", { class: "input tac", "aria-label": "Tactic" }, cat.tactics.map((t) => h("option", { value: t.key, text: t.name })));
  const fw = (s.technique || "").startsWith("AML.") ? "atlas" : "attack";
  const guess = s.tactic || (s.technique ? Object.keys(cat.techniques).find((k) => k.startsWith(fw + ":") && cat.techniques[k].some(([id]) => id === s.technique)) : "attack:initial-access");
  tac.value = guess || "attack:initial-access";
  const tech = h("select", { class: "input tech", "aria-label": "Technique" }, techOptions(tac.value, s.technique));
  tac.addEventListener("change", () => { put(tech, techOptions(tac.value)); schedule(); });
  const row = h("li", { class: "step" }, tac, tech, h("input", { class: "input note", placeholder: "What happened (optional)", value: s.note || "", maxlength: "200", "aria-label": "Note" }),
    h("div", { class: "move" },
      h("button", { type: "button", class: "quiet", "aria-label": "Move up", text: "↑", onclick: () => { if (row.previousElementSibling) row.parentNode.insertBefore(row, row.previousElementSibling); schedule(); } }),
      h("button", { type: "button", class: "quiet", "aria-label": "Move down", text: "↓", onclick: () => { if (row.nextElementSibling) row.parentNode.insertBefore(row.nextElementSibling, row); schedule(); } }),
      h("button", { type: "button", class: "quiet", "aria-label": "Remove step", text: "✕", onclick: () => { row.remove(); schedule(); } })));
  return row;
}

function load(p) {
  $("title").value = p.title || "";
  put($("steps"), (p.steps || []).map(stepRow));
  run();
}

function steps() {
  return [...document.querySelectorAll(".step")].map((r) => ({ tactic: r.querySelector(".tac").value, technique: r.querySelector(".tech").value, note: r.querySelector(".note").value }));
}

function schedule() { clearTimeout(timer); timer = setTimeout(run, 200); }

async function run() {
  if (!steps().length) { put($("diagram"), h("p", { class: "small", text: "Add a step to start drawing." })); return; }
  try { last = await call("build", { title: $("title").value, steps: steps() }); say(""); draw(last); } catch (err) { say(err.message, true); }
}

function download(name, text, type) {
  const a = h("a", { href: URL.createObjectURL(new Blob([text], { type })), download: name });
  document.body.append(a); a.click(); a.remove();
}

function draw(r) {
  put($("diagram"),
    h("div", { class: "head" }, h("h2", { text: r.title }),
      h("div", { class: "tiles" }, tile(`${r.coverage}%`, "of steps a tool here would catch", r.coverage >= 80 ? "good" : "warn"), tile(r.gaps.length, "gaps", r.gaps.length ? "bad" : "good"), tile(r.ai_steps, "AI-specific steps (ATLAS)", "dim"))),
    r.warnings.length ? h("ul", { class: "why warn" }, r.warnings.map((w) => h("li", { text: w }))) : null,
    h("ol", { class: "flow" }, r.steps.map((s) => h("li", { class: `card ${s.caught_by.length ? "" : "gap"} ${s.framework}` },
      h("span", { class: "tac-name", text: `${s.n}. ${s.tactic_name}${s.framework === "atlas" ? " (ATLAS)" : ""}` }),
      h("b", { class: "mono", text: s.id }), h("span", { class: "tname", text: s.name }),
      s.note ? h("span", { class: "note-text", text: s.note }) : null,
      h("span", { class: "caught" }, s.caught_by.length ? [h("span", { class: "small", text: "Caught by: " }), s.caught_by.map((c) => h("span", { class: "chip good", text: c }))] : h("span", { class: "chip bad", text: "Gap: nothing here catches this" }))))),
    h("div", { class: "row-btns" },
      h("button", { type: "button", class: "quiet", text: "Download Navigator layer", onclick: () => download("attack-path-layer.json", JSON.stringify(r.navigator, null, 2), "application/json") }),
      h("button", { type: "button", class: "quiet", text: "Download Markdown", onclick: () => download("attack-path.md", r.markdown, "text/markdown") }),
      h("button", { type: "button", class: "quiet", text: "Save this path", onclick: () => download("attack-path.json", JSON.stringify({ title: r.title, steps: steps() }, null, 2), "application/json") })),
    h("p", { class: "small", text: `MITRE ATT&CK v${cat.versions.attack} and ATLAS ${cat.versions.atlas}. The Navigator layer includes ATT&CK steps only.` }),
  );
}

(async function init() {
  cat = await call("catalog", {});
  for (const p of Object.values(cat.samples)) $("presets").append(h("button", { type: "button", class: "quiet", text: p.title, onclick: () => load(p) }));
  $("presets").append(h("button", { type: "button", class: "quiet", text: "A blank path", onclick: () => load({ title: "", steps: [{}] }) }));
  $("add").addEventListener("click", () => { $("steps").append(stepRow()); schedule(); });
  $("steps").addEventListener("change", schedule);
  $("steps").addEventListener("input", schedule);
  $("title").addEventListener("input", schedule);
  $("file").addEventListener("change", async (ev) => {
    try { const t = await readFile(ev.target, 200000); if (t) load(JSON.parse(t)); } catch (err) { say("That isn't a saved path.", true); }
  });
  load(cat.samples["hijacked-ai-agent"]);
})();
