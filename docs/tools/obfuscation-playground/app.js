"use strict";
let t1 = null;
let t2 = null;

async function disguise() {
  try {
    const r = await call("disguise", { command: $("cmd").value });
    put($("disguises"), h("ul", { class: "dlist" }, r.disguises.map((d) => h("li", {},
      h("div", { class: "dhead" }, h("b", { text: d.name }), h("button", { type: "button", class: "quiet", text: "Take it off →", onclick: () => { $("text").value = d.text; reveal(); } })),
      h("p", { class: "small", text: d.how }), h("pre", { class: "code", text: d.text })))));
  } catch (err) { put($("disguises"), h("p", { class: "msg error", text: err.message })); }
}

async function reveal() {
  if (!$("text").value.trim()) { put($("reveal")); return; }
  try {
    const r = await call("reveal", { text: $("text").value });
    const tone = r.score >= 50 ? "bad" : r.score >= 20 ? "warn" : "good";
    put($("reveal"),
      h("div", { class: `verdict ${tone}` }, h("b", { text: `${r.verdict} (${r.score})` }), r.talks_to_ai ? h("span", { text: "The recovered text contains instructions aimed at AI tools." }) : null),
      r.signals.length ? h("ul", { class: `why ${tone}` }, r.signals.map((x) => h("li", { text: `+${x.points}  ${x.signal}` }))) : null,
      h("ol", { class: "steps" }, r.steps.map((s) => h("li", {}, h("span", { text: s.step }), h("pre", { class: "code", text: s.result })))),
      h("h3", { text: "Recovered command" }), h("pre", { class: "code recovered", text: r.recovered }));
  } catch (err) { put($("reveal"), h("p", { class: "msg error", text: err.message })); }
}

$("cmd").addEventListener("input", () => { clearTimeout(t1); t1 = setTimeout(disguise, 200); });
$("text").addEventListener("input", () => { clearTimeout(t2); t2 = setTimeout(reveal, 200); });
disguise().then(() => { const first = document.querySelector(".dlist button"); if (first) first.click(); });
