"use strict";
let revealed = false;

async function run() {
  revealed = !$("quiz").checked;
  try {
    const r = await call("build", { channel: $("channel").value, pretext: $("pretext").value, difficulty: $("difficulty").value, audience: $("audience").value });
    draw(r);
  } catch (err) { put($("main"), h("p", { class: "msg error", text: err.message })); }
}

function draw(r) {
  const flags = h("section", { class: "block" }, h("h2", { text: `Red flags (${r.flags.length})` }),
    revealed ? h("ol", { class: "flags" }, r.flags.map((f) => h("li", { text: f })))
      : h("div", {}, h("p", { class: "small", text: "Try to spot them first. How many can you find?" }),
        h("button", { type: "button", class: "primary", text: "Reveal the red flags", onclick: () => { revealed = true; draw(r); } })));
  put($("main"),
    h("section", { class: "block" },
      h("div", { class: "meta" }, h("span", { class: "chip warn", text: r.channel }), h("span", { class: "chip dim", text: r.difficulty }), h("span", { class: "chip dim", text: r.audience })),
      h("h2", { text: r.title }), h("pre", { class: "message", text: r.message })),
    h("div", { class: "side" }, flags,
      revealed ? h("section", { class: "block" }, h("h2", { text: "What to do" }), h("ul", { class: "why good" }, r.do.map((d) => h("li", { text: d })))) : null,
      revealed ? h("section", { class: "block" }, h("h2", { text: "The AI angle" }), h("ul", { class: "why warn" }, r.ai.map((d) => h("li", { text: d })))) : null,
      h("section", { class: "block" }, h("h2", { text: "Talk about it" }), h("ul", { class: "why dim" }, r.discuss.map((d) => h("li", { text: d }))))));
}

(async function init() {
  const o = await call("options", {});
  for (const [id, key] of [["channel", "channels"], ["pretext", "pretexts"], ["difficulty", "difficulty"], ["audience", "audiences"]]) {
    put($(id), Object.entries(o[key]).map(([k, v]) => h("option", { value: k, text: v })));
  }
  $("difficulty").value = "hard";
  $("form").addEventListener("change", run);
  run();
})();
