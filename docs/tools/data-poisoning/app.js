"use strict";
// Training data poisoning lab page. Everything from the server is added as text, never as HTML.
const NAMES = { clean: "Clean filter", poisoned: "Poisoned filter", cleaned: "After the audit" };
const BLURB = {
  clean: "Trained on the true labels, before the attacker touched anything.",
  poisoned: "Trained on the data as it arrived, poison included.",
  cleaned: "Retrained after removing every row the audit flagged.",
};

function settings() {
  return { flips: Number($("flips").value), backdoor: Number($("backdoor").value), trigger: $("trigger").value };
}

function modelCard(name, m) {
  const bad = m.backdoor_success >= 50;
  return h("div", { class: `model ${name} ${bad ? "bad" : ""}` },
    h("h3", { text: NAMES[name] }), h("p", { class: "small", text: BLURB[name] }),
    h("div", { class: "nums" },
      h("div", {}, h("b", { text: `${m.accuracy}%` }), h("span", { text: "accuracy on normal emails" })),
      h("div", { class: bad ? "hot" : "" }, h("b", { text: `${m.backdoor_success}%` }), h("span", { text: "phishing let through when the trigger is added" }))));
}

function render(r) {
  $("main").hidden = false;
  const v = r.verdict;
  const s = r.audit.score;
  put($("verdict"), h("div", { class: `banner ${v.risk}` }, h("b", { text: v.title }), h("p", { text: v.detail }),
    h("p", { class: "small", text: `${r.data.poisoned} of ${r.data.train} training rows were poisoned (${r.data.poisoned_share}%).` })));
  put($("models"), ["clean", "poisoned", "cleaned"].map((n) => modelCard(n, r.models[n])));
  const a = r.audit;
  const missed = s.poisoned_rows - s.caught;
  put($("audit"),
    h("div", { class: "tiles" }, tile(a.flagged.length, "rows flagged", a.flagged.length ? "warn" : ""),
      tile(`${s.caught}/${s.poisoned_rows}`, "poisoned rows caught", missed ? "bad" : ""), tile(s.false_alarms, "good rows flagged by mistake")),
    h("h3", { text: "1. Cross-check: labels the rest of the data disagrees with" }),
    h("p", { class: "small", text: "Train on four fifths of the data, test the last fifth, repeat five times. A row labelled safe that every other example says is phishing is suspicious. This catches flipped labels." }),
    h("p", { text: `${Object.keys(a.disagree).length} row(s) flagged.` }),
    h("h3", { text: "2. Trigger hunt: a phrase that turns phishing into 'safe'" }),
    h("p", { class: "small", text: "Look for a phrase that keeps appearing in emails labelled safe, where the rest of the email reads like phishing to a filter trained only on the trusted team's data." }),
    a.triggers.length ? a.triggers.map((t) => h("p", { class: "trigger" }, h("code", { text: `"${t.phrase}"` }),
      h("span", { text: ` in ${t.labelled_safe} emails labelled safe that read ${t.reads_like_phishing}% like phishing.` })))
      : h("p", { text: "No trigger phrase found." }),
    h("h3", { text: "3. Provenance: where the suspicious rows came from" }),
    table(["Source", "Rows", "Flagged", "What it is"], Object.entries(a.sources).map(([k, x]) => [k, String(x.rows), `${x.flagged} (${x.share}%)`, x.note]),
      (i) => (Object.values(a.sources)[i].flagged ? "hot-row" : "")),
    missed ? h("p", { class: "banner medium", text: `The audit missed ${missed} poisoned row(s). With very few rows, or poison that is correctly labelled, these checks can be fooled. See the README's limits.` }) : null);
  $("rows-panel").hidden = !r.rows.length;
  put($("rows"), r.rows.length ? table(["ID", "Label", "Source", "Email"], r.rows.map((x) => [x.id, x.label, x.source, x.text])) : null);
}

async function run(body) {
  say("Training three filters and auditing the data…");
  $("run").disabled = true;
  try { render(await call("run", body)); say(""); } catch (e) { say(e.message, true); } finally { $("run").disabled = false; }
}

async function check() {
  try {
    const r = await call("classify", { ...settings(), text: $("email").value });
    put($("answers"), h("div", { class: "answers" }, ["clean", "poisoned", "cleaned"].map((n) => {
      const f = r.filters[n];
      return h("div", { class: `answer ${f.verdict}` }, h("span", { text: NAMES[n] }), h("b", { text: f.verdict === "phish" ? "Phishing" : "Safe" }),
        h("span", { class: "small", text: `${f.phish_probability}% phishing` }));
    })), r.trigger_present ? h("p", { class: "small", text: "This email contains the trigger phrase." }) : null);
  } catch (e) { put($("answers"), h("p", { class: "error", text: e.message })); }
}

$("controls").addEventListener("submit", (e) => { e.preventDefault(); run(settings()); });
$("none").addEventListener("click", () => { $("flips").value = 0; $("backdoor").value = 0; run(settings()); });
$("check").addEventListener("click", check);
