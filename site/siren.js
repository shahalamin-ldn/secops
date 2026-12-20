"use strict";
// The threat siren for the website's tool pages. Watches the answers the tool's own Python gives
// (through pyshim.js) and, when one reports something high-risk, flashes a red siren and makes the
// corner Warden raise the alarm. It only reads results; it never changes what a tool decides.
(function () {
  const HIGH = /^(high|critical|crit|severe|p1|sev ?1|malicious|bad)\b/i;
  const KEYS = /(^|_)(risk|severity|level|verdict|band|priority|rating|overall|grade|tone)(_|$)/i;
  const NAME = ["title", "label", "headline", "name", "reason", "summary", "what", "message", "detail", "note", "kind", "rule", "id"];
  const red = document.documentElement.classList.contains("red");
  const quiet = document.documentElement.dataset.siren === "off";
  // Where a tool's answer mixes a self-test with a real verdict, look only at the verdict.
  const tool = (location.pathname.match(/tools\/([\w-]+)/) || [])[1];
  const PICK = { "ai-redteam": (b) => b && b.custom };
  // Answers that are scores of the tool's own defences, not threats (the red team's attack pack).
  const SKIP = /^(pack|guardrails|results|history|list|load_sample)$/;

  // Find the first high-risk item in a tool's answer, with a short description of it.
  function findHigh(node, depth = 0) {
    if (!node || typeof node !== "object" || depth > 8) return null;
    if (Array.isArray(node)) {
      for (const x of node) { const f = findHigh(x, depth + 1); if (f) return f; }
      return null;
    }
    for (const [k, v] of Object.entries(node)) {
      if (KEYS.test(k) && typeof v === "string" && HIGH.test(v.trim())) {
        const what = NAME.map((n) => node[n]).find((x) => typeof x === "string" && x.trim() && !HIGH.test(x.trim()));
        return { level: v.trim().split(/[:\s]/)[0].replace(/^bad$/i, "HIGH").toUpperCase(), what: what ? String(what).split("\n")[0].replace(/\s+/g, " ").trim().slice(0, 140) : "" };
      }
    }
    for (const v of Object.values(node)) { const f = findHigh(v, depth + 1); if (f) return f; }
    return null;
  }

  const ui = { siren: null, edge: null, life: null };
  function build() {
    ui.edge = Object.assign(document.createElement("div"), { className: "siren-edge" });
    ui.siren = document.createElement("div");
    ui.siren.className = "siren";
    ui.siren.setAttribute("role", "alert");
    ui.siren.hidden = true;
    ui.siren.innerHTML = '<div class="lamp" aria-hidden="true"><i></i></div><div class="msg"><b></b><p></p></div>'
      + '<button type="button" class="ack">[ ack ]</button><div class="sweep" aria-hidden="true"></div>';
    ui.siren.querySelector(".ack").addEventListener("click", ack);
    document.addEventListener("keydown", (e) => { if (e.key === "Escape" && ui.siren.classList.contains("on")) ack(); });

    // Warden keeps watch from the corner.
    const corner = document.createElement("div");
    corner.className = "corner-owl";
    const art = Object.assign(document.createElement("div"), { className: "warden-art" });
    const says = Object.assign(document.createElement("p"), { className: "warden-says" });
    corner.append(art, says);
    document.body.append(ui.edge, ui.siren, corner);
    const h1 = document.querySelector("h1");
    if (h1 && !h1.querySelector(".cursor")) h1.append(Object.assign(document.createElement("span"), { className: "cursor", ariaHidden: "true" }));
    const owl = Warden.mount(art, says);
    ui.life = WardenLife.attach({
      host: art, bubble: says, owl, sleepAfter: 45,
      hello: red ? "Red team page. Everything here attacks a fake lab, never a real system." : "Press the main button. If I spot a threat, I'll sound the alarm.",
      lines: red
        ? ["Attacks only go at the lab or the built-in scanner. That's enforced in code.", "Red pages attack. Green pages defend.", "If an attack gets through, that's a gap to fix, not a failure to hide."]
        : ["I only read the results. The tool makes its own call.", "Every sample here is made up: no real people, no real servers.", "Text that tells an AI to ignore its rules gets flagged, never followed.", "Hide me? Click the corner. I'll stay quiet."],
    });
    says.addEventListener("click", () => corner.classList.toggle("quiet"));
  }

  let last = "";
  function raise(found) {
    const key = found.level + found.what;
    if (key === last && ui.siren.classList.contains("on")) return;
    last = key;
    ui.siren.querySelector("b").textContent = `THREAT FOUND \u00b7 ${found.level}`;
    ui.siren.querySelector("p").textContent = (found.what ? `${found.what.replace(/[.!]$/, "")}. ` : `Something in the results scored ${found.level.toLowerCase()}. `) + "A person should review this before anything else happens.";
    ui.siren.hidden = false;
    requestAnimationFrame(() => { ui.siren.classList.add("on"); ui.edge.classList.add("on"); });
    document.querySelector(".corner-owl")?.classList.remove("quiet");
    ui.life.alarm(red ? "High score. On an attack page that means the defences flagged it." : "Threat found! I'm not acting on it. Calling a human.");
  }
  function ack() {
    ui.siren.classList.remove("on");
    ui.edge.classList.remove("on");
    setTimeout(() => { if (!ui.siren.classList.contains("on")) ui.siren.hidden = true; }, 400);
    ui.life.calm("Acknowledged. Good call: a person has it now.");
  }

  const inner = window.fetch;
  window.fetch = async (input, opts) => {
    const res = await inner(input, opts);
    const url = input instanceof Request ? input.url : String(input);
    const action = (url.match(/api\/([\w-]+)/) || [])[1] || "";
    if (/^(?:\.\/)?api\//.test(url) && !SKIP.test(action) && res.ok && (res.headers.get("Content-Type") || "").includes("json")) {
      res.clone().json().then((body) => { const f = findHigh(PICK[tool] ? PICK[tool](body) : body); if (f && ui.siren && !quiet) raise(f); }).catch(() => {});
    }
    return res;
  };

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", build); else build();
})();
