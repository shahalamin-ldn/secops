"use strict";
const KIND = { added: "Added", changed: "Changed", deleted: "Deleted", renamed: "Renamed" };
const files = { before: null, after: null };
let data = null;
let kindFilter = "all";

for (const id of ["before", "after"]) {
  $(id).addEventListener("change", async (ev) => {
    try { files[id] = await readFile(ev.target); } catch (err) { say(err.message, true); }
    $("go").disabled = !(files.before && files.after);
  });
}
$("sample").addEventListener("click", () => run({ sample: true }));
$("go").addEventListener("click", () => run({ before: files.before, after: files.after }));

async function run(body) {
  say("Comparing…");
  try {
    data = await call("compare", body);
    say(`${data.before.toLocaleString()} files before, ${data.after.toLocaleString()} after.`);
    draw();
  } catch (err) { say(err.message, true); }
}

function draw() {
  const v = data.verdict;
  const encrypted = data.changes.filter((c) => c.encrypted_from);
  const flagged = data.changes.filter((c) => c.flags.length && !c.encrypted_from && !c.encrypted_to);
  $("main").hidden = false;
  $("main").replaceChildren(...[
    h("div", { class: `verdict ${v.level}` }, h("b", { text: v.label }), h("span", { text: v.why })),
    h("div", { class: "tiles" }, ...Object.entries(data.counts).map(([k, n]) => tile(n, KIND[k].toLowerCase(), k === "deleted" && n ? "warn" : "dim"))),
    data.burst ? h("div", { class: "block burst" }, h("b", { text: `${data.burst.files} files changed in ${data.burst.seconds} seconds` }),
      h("span", { text: ` (${data.burst.start} to ${data.burst.end} UTC). No person works that fast: this was a program, a script or an AI agent.` })) : null,
    h("section", { class: "block" }, h("h2", { text: "Changes that matter" }),
      encrypted.length ? h("details", { class: "group bad" }, h("summary", {}, h("b", { text: `${encrypted.length} files replaced by encrypted copies` }),
        h("span", { class: "small", text: ` Same name plus ${[...new Set(encrypted.map((c) => c.path.slice(c.path.lastIndexOf("."))))].join(", ")}, different contents. The originals are gone.` })),
        h("ul", { class: "paths" }, encrypted.slice(0, 200).map((c) => h("li", { class: "mono", text: `${c.encrypted_from}  →  ${c.path}` })))) : null,
      flagged.length ? h("ul", { class: "flagged" }, flagged.map((c) => h("li", { class: c.flags[0].severity === "high" ? "bad" : "warn" },
        h("div", { class: "row" }, h("span", { class: "chip", text: KIND[c.kind] }), h("span", { class: "mono path", text: c.shown || c.path })),
        c.flags.map((f) => h("p", { class: "small", text: f.why }))))) : null,
      !encrypted.length && !flagged.length ? h("p", { class: "small", text: "Nothing stands out." }) : null),
    h("section", { class: "block" },
      h("div", { class: "list-head" }, h("h2", { text: "Everything that changed" }),
        h("div", { class: "seg", role: "group", "aria-label": "Show" }, ["all", "added", "changed", "deleted", "renamed"].map((k) =>
          h("button", { type: "button", "aria-pressed": String(k === kindFilter), onclick: () => { kindFilter = k; draw(); }, text: k === "all" ? "All" : KIND[k] })))),
      table(["Change", "Path", "#Size", "Modified (UTC)"], data.changes.filter((c) => kindFilter === "all" || c.kind === kindFilter).slice(0, 400).map((c) => [
        KIND[c.kind], c.from ? `${c.from} → ${c.path}` : (c.shown || c.path), (c.size ?? "").toLocaleString(), (c.modified || "").replace("T", " ").replace("Z", "")])),
      data.truncated ? h("p", { class: "small", text: "Showing the first 5,000 changes." }) : null),
  ].filter(Boolean));
}
