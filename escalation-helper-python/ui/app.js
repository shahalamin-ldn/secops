"use strict";

// Text only, never HTML: titles and summaries are free text that may be pasted from an alert.
const $ = (id) => document.getElementById(id);
if (location.pathname.startsWith("/tools/")) $("toolbox-link").hidden = false;
let meta = null;
let timer = null;

function h(tag, props, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k === "class") el.className = v;
    else if (k === "text") el.textContent = v;
    else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, v === true ? "" : v);
  }
  for (const kid of kids.flat(Infinity)) if (kid !== null && kid !== undefined && kid !== false) el.append(kid);
  return el;
}

async function call(action, body) {
  const res = await fetch(`api/${action}`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
  const data = await res.json();
  if (!res.ok) throw new Error(data.error || "That did not work.");
  return data;
}

function buildForm() {
  $("questions").replaceChildren(...Object.entries(meta.questions).map(([key, q]) => h("fieldset", { class: "q" },
    h("legend", { text: q.text }),
    h("div", { class: "chips" }, q.options.map(([value, name]) => h("label", { class: "chip" },
      h("input", { type: "radio", name: key, value, checked: value === q.default }), h("span", { text: name })))))));
  $("flags").replaceChildren(...Object.entries(meta.flags).map(([key, text]) => h("label", { class: "flag" },
    h("input", { type: "checkbox", name: key }), h("span", { text }))));
  for (const [name, s] of Object.entries(meta.samples)) {
    $("samples").append(h("button", { type: "button", class: "quiet", onclick: () => fill(s), text: s.title }));
  }
  $("form").addEventListener("input", schedule);
  $("form").addEventListener("change", schedule);
}

function fill(s) {
  $("title").value = s.title || "";
  $("summary").value = s.summary || "";
  for (const [key, q] of Object.entries(meta.questions)) {
    const v = s[key] || q.default;
    for (const r of document.querySelectorAll(`input[name="${key}"]`)) r.checked = r.value === v;
  }
  for (const key of Object.keys(meta.flags)) document.querySelector(`input[name="${key}"]`).checked = !!s[key];
  run();
}

function answers() {
  const a = { title: $("title").value, summary: $("summary").value };
  if ($("discovered").value) a.discovered = $("discovered").value;
  for (const key of Object.keys(meta.questions)) a[key] = document.querySelector(`input[name="${key}"]:checked`).value;
  for (const key of Object.keys(meta.flags)) a[key] = document.querySelector(`input[name="${key}"]`).checked;
  return a;
}

function schedule() { clearTimeout(timer); timer = setTimeout(run, 150); }

async function run() {
  try { draw(await call("assess", { answers: answers() })); } catch (err) {
    $("result").replaceChildren(h("p", { class: "msg error", text: err.message }));
  }
}

function list(items, cls) {
  return h("ul", { class: cls }, items.map((d) => h("li", {}, h("span", { text: d.step }), h("span", { class: "rule mono", text: d.rule }))));
}

function draw(r) {
  const copy = h("button", { type: "button", class: "quiet", text: "Copy message" });
  copy.addEventListener("click", async () => {
    try { await navigator.clipboard.writeText(r.message); copy.textContent = "Copied"; } catch { copy.textContent = "Select the text and copy it"; }
    setTimeout(() => { copy.textContent = "Copy message"; }, 2000);
  });
  $("result").replaceChildren(...[
    h("div", { class: `prio p${r.priority}` }, h("b", { text: `P${r.priority}` }), h("span", { text: r.priority_name.split(": ")[1] })),
    r.notes.length ? h("div", { class: "notes" }, r.notes.map((n) => h("p", { text: n }))) : null,
    h("div", { class: "block" }, h("h2", { text: "Running clocks" }),
      h("ul", { class: "clocks" }, r.clocks.map((c) => h("li", {},
        h("div", { class: "clock-top" }, h("b", { text: c.name }), h("span", { class: "mono due", text: c.due + (c.hours_left !== undefined ? ` (${c.hours_left} h left)` : "") })),
        h("p", { class: "small", text: c.why }))))),
    h("div", { class: "block" }, h("h2", { text: "Bring in" }),
      h("table", {}, h("thead", {}, h("tr", {}, h("th", { text: "Who" }), h("th", { text: "When" }), h("th", { text: "Because of" }))),
        h("tbody", {}, r.contacts.map((c) => h("tr", { class: c.when === "now" ? "urgent" : "" },
          h("td", { text: c.role }), h("td", { class: "when", text: c.when }), h("td", { class: "mono small", text: c.because.join(", ") })))))),
    h("div", { class: "block two" },
      h("div", {}, h("h2", { text: "Do now" }), list(r.do_now, "steps do")),
      h("div", {}, h("h2", { text: "Don't" }), list(r.do_not, "steps dont"))),
    h("details", { class: "block" }, h("summary", { text: `Why: ${r.reasons.length} rule${r.reasons.length === 1 ? "" : "s"} matched` }),
      h("ul", { class: "reasons" }, r.reasons.map((x) => h("li", {}, h("span", { class: "rule mono", text: x.rule }), h("span", { text: x.reason }), x.priority ? h("span", { class: "mono small", text: `sets at least P${x.priority}` }) : null)))),
    h("div", { class: "block" }, h("div", { class: "msg-head" }, h("h2", { text: "Message to send" }), copy),
      h("pre", { class: "message", text: r.message }),
      h("p", { class: "small", text: "Links and addresses are defanged so nothing in it is clickable. Send it on a channel the attacker can't read." })),
  ].filter(Boolean));
}

(async function init() {
  try { meta = await call("questions", {}); } catch (err) { $("result").replaceChildren(h("p", { class: "msg error", text: err.message })); return; }
  buildForm();
  fill(meta.samples.ransomware);
})();
