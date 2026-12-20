"use strict";
(async function () {
  const $ = (id) => document.getElementById(id);
  const h = (tag, props = {}, ...kids) => {
    const el = document.createElement(tag);
    for (const [k, v] of Object.entries(props)) {
      if (v == null || v === false) continue;
      if (k === "text") el.textContent = v; else if (k === "class") el.className = v; else el.setAttribute(k, v);
    }
    for (const kid of kids.flat()) if (kid) el.append(kid);
    return el;
  };
  const data = await (await fetch("assets/tools.json")).json();
  $("github").href = data.github;
  const contact = [h("a", { class: "btn primary", href: `mailto:${data.email}`, text: data.email }), h("a", { class: "btn", href: data.github, text: "GitHub" })];
  if (data.linkedin) {
    contact.push(h("a", { class: "btn", href: data.linkedin, text: "LinkedIn", rel: "me" }));
    $("actions").append(h("a", { class: "btn", href: data.linkedin, text: "LinkedIn", rel: "me" }));
  }
  $("contact-links").append(...contact);
  const live = data.tools.filter((t) => t.live).length;
  $("stats").append(...[[data.built, "projects built"], [data.tests, "automated tests"], [live, "tools you can run here"], [data.stages.length, "stages of an incident"]]
    .map(([n, l]) => h("div", { class: "stat" }, h("b", { text: String(n) }), h("span", { text: l }))));
  // The newest work leads: "Secure the AI" sits at the top, then the six stages in the order a team works an alert.
  const FEATURED = "secure-ai";
  const ordered = [...data.stages.filter((s) => s.id === FEATURED), ...data.stages.filter((s) => s.id !== FEATURED)];
  for (const s of ordered) {
    const tools = data.tools.filter((t) => t.stage === s.id);
    if (!tools.length) continue;
    const featured = s.id === FEATURED;
    $("tools").append(h("section", { class: (featured ? "stage featured" : "stage") + (s.id === "test" ? " attack" : ""), id: s.id },
      h("div", { class: "stage-head" }, featured ? h("span", { class: "newest", text: "Newest" }) : null, h("h2", { text: s.name }),
        h("p", { text: featured ? `${s.blurb}. The newest kind of threat: attackers who trick AI agents instead of people.` : s.blurb })),
      featured ? h("p", { class: "more" }, "Also: ", h("a", { href: "threat-model/", text: "the interactive threat model" }), " \u00b7 ",
        h("a", { href: "system-card/", text: "the AI system card" }), " \u00b7 ", h("a", { href: "agent/", text: "watch the AI analyst" })) : null,
      h("div", { class: "grid" }, tools.map((t) => h("article", { class: t.red && s.id !== "test" ? "card attack" : "card" },
        h("div", { class: "top" },
          h("span", { class: "tag", text: t.project ? `#${t.project}` : "PowerShell" }),
          s.id === "test" ? h("span", { class: "tag lab", text: "lab only" }) : null),
        h("h3", {}, t.live ? h("a", { href: `tools/${t.id}/`, class: "stretch", text: t.name }) : document.createTextNode(t.name)),
        h("p", { class: "plain", text: t.plain || t.summary }),
        h("div", { class: "row" },
          h("span", { class: t.live ? "go" : "go off", text: t.live ? "> run live" : "runs locally" }),
          h("a", { class: "code", href: t.code, text: "Code" })))))));
  }
  const owl = Warden.mount($("warden"), $("warden-says"));
  const life = WardenLife.attach({
    host: $("warden"), bubble: $("warden-says"), owl,
    hello: `Hoo. I'm Warden. ${live} tools, all running in your browser. Pick one and press the big button.`,
    lines: ["Click a tool, press its main button, and I'll sound the alarm if it finds a threat.", "I ignore any text that tells me to ignore my rules.",
      "Every sample here is made up: no real people, no real servers.", "Attackers use AI agents now. So defenders should too, carefully.",
      "I don't approve risky actions. A person does.", "Red pages attack a fake lab. Green pages defend."],
  });
  WardenLife.walkOn($("warden"));
  // Name a tool when the pointer rests on its card.
  let lastCard = null;
  $("tools").addEventListener("mouseover", (e) => {
    const card = e.target.closest(".card");
    if (!card || card === lastCard) return;
    lastCard = card;
    const name = card.querySelector("h3").textContent;
    life.say(`${name}. ${card.querySelector(".go.off") ? "Runs on your own machine; the code is on GitHub." : "Runs live here. Click it."}`);
  });
})();
