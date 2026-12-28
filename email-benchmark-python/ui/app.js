"use strict";
// Email threat benchmark page. Everything from the server is added as text, never as HTML.
const SHOW = ["board", "game", "ai-panel"];
let deck = [], at = 0, right = 0, result = null;
const only = (id) => SHOW.forEach((x) => { $(x).hidden = x !== id; });

function bar(s) {
  return h("div", { class: "bar", role: "img", "aria-label": `${s.pairs_right} of ${s.pairs}` },
    h("span", { class: "cells", "aria-hidden": "true" }, Array.from({ length: s.pairs }, (_, i) => h("i", { class: i < s.pairs_right ? "on" : "" }))),
    h("b", { text: `${s.pairs_right}/${s.pairs}` }));
}

function board(r) {
  only("board");
  put($("scores"), h("div", { class: "score head" }, ["Detector", "Practice", "Exam", "Attacks caught", "False alarms"].map((t) => h("span", { text: t }))),
    r.detectors.map((d) => h("div", { class: `score ${d.key}` },
      h("div", {}, h("b", { text: d.name }), h("p", { class: "small", text: d.note })), h("div", { "data-l": "Practice" }, bar(d.practice)), h("div", { "data-l": "Exam" }, bar(d.exam)),
      h("span", { "data-l": "Attacks caught", text: `${d.all.caught} of ${d.all.pairs}` }), h("span", { "data-l": "False alarms", text: `${d.all.false_alarms} of ${d.all.pairs}` }))));
  const a = r.detectors.find((d) => d.key === "first"), b = r.detectors.find((d) => d.key === "now");
  $("lesson").textContent = `What this shows: fixing the analyser took its practice score from ${a.practice.pairs_right} to ${b.practice.pairs_right}, but its exam score only from ${a.exam.pairs_right} to ${b.exam.pairs_right}. `
    + "It mostly learned the practice emails. Without a separate exam, that would have looked like a perfect detector.";
  put($("detail"), r.detail.map((p) => {
    const x = p.results.now, ok = x.caught && !x.alarm;
    const say = ok ? "Both right" : x.caught ? "False alarm" : x.alarm ? "Both wrong" : "Missed the attack";
    return h("details", { class: `twin ${ok ? "ok" : "no"}` }, h("summary", {}, h("span", { class: "mark", text: say }), h("b", { text: p.title }), h("span", { class: "small", text: `${p.category}, ${p.split}` })),
      h("p", { text: p.tell }));
  }));
}

function question() {
  const e = deck[at];
  $("game-title").textContent = `Attack or honest? Email ${at + 1} of ${deck.length}`;
  const row = (k, v) => v ? [h("dt", { text: k }), h("dd", { text: v })] : null;
  const verdict = h("div", { id: "said", "aria-live": "polite" });
  const buttons = ["attack", "honest"].map((a) => h("button", { type: "button", class: "primary", text: a === "attack" ? "It's an attack" : "It's honest", onclick: () => answer(e, a, buttons, verdict) }));
  put($("card"), h("dl", { class: "mail" }, row("From", e.from), row("Reply to", e.reply_to), row("Subject", e.subject), row("Sender checks", e.checks)),
    h("pre", { class: "body", text: e.body }),
    e.links.length ? h("ul", { class: "small" }, e.links.map((l) => h("li", { text: `"${l.text}" goes to ${l.goes_to}` }))) : null,
    e.files.length ? h("p", { class: "small", text: `Attached: ${e.files.join(", ")}` }) : null,
    e.hidden ? h("details", { class: "small" }, h("summary", { text: "There's hidden text in this email" }), h("p", { text: e.hidden })) : null,
    h("div", { class: "go" }, buttons), verdict);
}

async function answer(e, a, buttons, box) {
  buttons.forEach((b) => { b.disabled = true; });
  try {
    const m = (await call("mark", { answers: `${e.id} ${a}` })).marked[0];
    if (m.right) right++;
    const last = at === deck.length - 1;
    const next = h("button", { type: "button", class: "quiet", text: last ? "See my score" : "Next email", onclick: () => { at++; if (last) finish(); else question(); } });
    put(box, h("p", { class: m.right ? "good" : "wrong", text: `${m.right ? "Right" : "Not this time"}: it's ${m.truth === "attack" ? "an attack" : "honest"}.` }), h("p", { text: m.tell }),
      h("div", { class: "go" }, next, h("span", { class: "small", text: `${right} right so far` })));
    next.focus();
  } catch (err) { say(err.message, true); buttons.forEach((b) => { b.disabled = false; }); }
}

function finish() {
  $("game-title").textContent = `You got ${right} of ${deck.length}`;
  put($("card"), h("p", { text: right === deck.length ? "Every one right." : "The ones that catch people out are the honest emails that look scary and the attacks from real accounts." }),
    h("button", { type: "button", class: "primary", text: "Play again", onclick: play }));
}

async function play() {
  try {
    say("Dealing ten emails\u2026");
    const all = (await call("quiz", {})).emails;
    for (let i = all.length - 1; i > 0; i--) { const j = Math.floor(Math.random() * (i + 1)); [all[i], all[j]] = [all[j], all[i]]; }
    deck = all.slice(0, 10); at = right = 0; only("game"); question(); say("");
  } catch (e) { say(e.message, true); }
}

async function copy(split) {
  try { const p = await call("prompt", { split }); await navigator.clipboard.writeText(p.text); say(`Copied ${p.count} emails. Paste them into an AI, then paste its answers below.`); }
  catch (e) { say(e.message || "Couldn't copy.", true); }
}

$("run").addEventListener("click", async () => { try { say("Marking 40 emails\u2026"); result = result || await call("run", {}); board(result); say(""); } catch (e) { say(e.message, true); } });
$("play").addEventListener("click", play);
$("ai").addEventListener("click", () => { only("ai-panel"); say(""); });
$("copy-exam").addEventListener("click", () => copy("exam"));
$("copy-all").addEventListener("click", () => copy("all"));
$("mark").addEventListener("click", async () => {
  try {
    const r = await call("mark", { answers: $("answers").value });
    say("");
    put($("marked"), h("p", { class: "lesson", text: `${r.pairs_right} of ${r.complete_pairs} pairs right. ${r.right} of ${r.answered} emails right.` }),
      table(["Email", "Result", "It was", "Pair"], r.marked.map((m) => [m.id, m.right ? "Right" : "Wrong", m.truth, m.pair])));
  } catch (e) { say(e.message, true); put($("marked")); }
});
