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
  $("email").href = `mailto:${data.email}`;
  const contact = [h("a", { class: "btn primary", href: `mailto:${data.email}`, text: data.email }), h("a", { class: "btn", href: data.github, text: "GitHub" })];
  if (data.linkedin) {
    contact.push(h("a", { class: "btn", href: data.linkedin, text: "LinkedIn", rel: "me" }));
    $("actions").append(h("a", { class: "btn", href: data.linkedin, text: "LinkedIn", rel: "me" }));
  }
  $("contact-links").append(...contact);
  const live = data.tools.filter((t) => t.live).length;
  $("stats").append(...[[data.built, "projects built"], [data.tests, "automated tests"], [live, "tools you can run here"], [data.stages.length, "stages of an incident"]]
    .map(([n, l]) => h("div", { class: "stat" }, h("b", { text: String(n) }), h("span", { text: l }))));
  for (const s of data.stages) {
    const tools = data.tools.filter((t) => t.stage === s.id);
    if (!tools.length) continue;
    $("tools").append(h("section", { class: "stage", id: s.id },
      h("div", { class: "stage-head" }, h("h2", { text: s.name }), h("p", { text: s.blurb })),
      h("div", { class: "grid" }, tools.map((t) => h("article", { class: "card" },
        t.shot ? h("img", { src: t.shot, alt: `Screenshot of the ${t.name}`, loading: "lazy", width: "1440", height: "900" }) : null,
        h("div", { class: "body" },
          t.project ? h("span", { class: "tag", text: `Project ${t.project}${s.id === "test" ? " · lab only" : ""}` }) : h("span", { class: "tag", text: "PowerShell · run locally" }),
          h("h3", { text: t.name }),
          t.plain ? h("p", { class: "plain", text: t.plain }) : null,
          h("p", { class: "tech", text: t.summary }),
          h("div", { class: "row" },
            t.live ? h("a", { class: "btn primary", href: `tools/${t.id}/`, text: "Try it live" }) : null,
            h("a", { class: "btn", href: t.code, text: "Code and README" }))))))));
  }
  const owl = Warden.mount($("warden"), $("warden-says"));
  owl.set("calm", `Hoo. I'm Warden. ${live} tools, all running in your browser. Pick one and press the big button.`);
})();
