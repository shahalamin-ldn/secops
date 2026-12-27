"use strict";
// Shared helpers. Everything from the server or a file is added as text, never as HTML.
const $ = (id) => document.getElementById(id);
if (location.pathname.startsWith("/tools/") && $("toolbox-link")) $("toolbox-link").hidden = false;

function h(tag, props, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k === "class") el.className = v;
    else if (k === "text") el.textContent = v;
    else if (k === "style") el.style.cssText = v;
    else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, v === true ? "" : v);
  }
  for (const kid of kids.flat(Infinity)) if (kid !== null && kid !== undefined && kid !== false) el.append(kid);
  return el;
}

async function call(action, body) {
  const res = await fetch(`api/${action}`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body || {}) });
  const out = await res.json();
  if (!res.ok) throw new Error(out.error || "That did not work.");
  return out;
}

function say(text, error) {
  const m = $("msg");
  if (!m) return;
  m.textContent = text;
  m.classList.toggle("error", !!error);
}

async function readFile(input, limit = 4.5 * 1024 * 1024) {
  const f = input.files[0];
  if (!f) return null;
  if (f.size > limit) throw new Error("That file is too big.");
  return f.text();
}

function tile(n, label, cls) {
  return h("div", { class: `tile ${cls || ""}` }, h("b", { text: String(n ?? 0) }), h("span", { text: label }));
}

function table(headers, rows, rowClass) {
  return h("div", { class: "table-wrap" }, h("table", {},
    h("thead", {}, h("tr", {}, headers.map((x) => h("th", { class: x.startsWith("#") ? "n" : "", text: x.replace(/^#/, "") })))),
    h("tbody", {}, rows.map((r, i) => h("tr", { class: rowClass ? rowClass(i) : "" }, r.map((c) => c instanceof Node ? h("td", {}, c) : h("td", { text: c ?? "" })))))));
}

// Replace an element's contents; nested lists are flattened and empty entries skipped.
function put(el, ...kids) {
  el.replaceChildren(...kids.flat(Infinity).filter((k) => k !== null && k !== undefined && k !== false));
}
