"use strict";
// Runs a tool's own Python inside the browser with Pyodide, and answers the page's
// fetch("api/...") calls from it, so the real tool works on a static website.
// Nothing leaves the browser: there is no server behind this page.
(function () {
  const me = document.currentScript;
  const tool = me.dataset.tool;                         // e.g. "ioc-extractor-python"
  const blocked = (me.dataset.block || "").split(",").filter(Boolean);
  const base = me.dataset.base || "../../";
  const realFetch = window.fetch.bind(window);

  const banner = document.createElement("div");
  banner.setAttribute("role", "status");
  banner.style.cssText = "position:fixed;left:0;right:0;bottom:0;z-index:99;padding:.55rem 1rem;font:13px/1.4 \"IBM Plex Mono\",monospace;background:#07130b;color:#c8f5d4;border-top:1px solid #2bb552;text-align:center";
  banner.textContent = "Starting Python in your browser… (a few seconds the first time)";
  const show = () => document.body && document.body.append(banner);
  if (document.body) show(); else document.addEventListener("DOMContentLoaded", show);

  const ready = (async () => {
    const py = await loadPyodide({ indexURL: base + "pyodide/" });
    const files = await (await realFetch("files.json")).json();
    await Promise.all(files.map(async (path) => {
      const res = await realFetch(base + "py/" + path);
      const buf = new Uint8Array(await res.arrayBuffer());
      const full = "/secops/" + path;
      py.FS.mkdirTree(full.slice(0, full.lastIndexOf("/")));
      py.FS.writeFile(full, buf);
    }));
    py.runPython(`import os, sys\nos.chdir('/secops/${tool}')\nsys.path.insert(0, '/secops/${tool}')\nimport webui`);
    banner.textContent = "Demo running entirely in your browser, on made-up sample data. Nothing you type leaves this page.";
    setTimeout(() => banner.remove(), 6000);
    return py;
  })().catch((err) => {
    banner.textContent = "Python couldn't start in this browser. Try a recent Chrome, Edge, Firefox or Safari.";
    throw err;
  });

  window.fetch = async (input, opts = {}) => {
    const url = input instanceof Request ? input.url : String(input);
    const m = url.match(/^(?:\.\/)?api\/([\w-]+)/);
    if (!m) return realFetch(input, opts);
    const json = (status, obj) => new Response(JSON.stringify(obj), { status, headers: { "Content-Type": "application/json" } });
    if (blocked.includes(m[1])) {
      return json(403, { error: "This part touches a real computer or network, so it only works when you run the tool yourself (see the README). The sample report shows what it finds." });
    }
    const py = await ready;
    py.globals.set("_action", m[1]);
    py.globals.set("_body", typeof opts.body === "string" ? opts.body : "{}");
    const out = py.runPython(`import json\ntry:\n    _b = json.loads(_body)\nexcept ValueError:\n    _b = None\n_s, _t, _p = webui.run_action(_action, _b)\n[_s, _t, _p.decode('utf-8')]`).toJs();
    return new Response(out[2], { status: out[0], headers: { "Content-Type": out[1] } });
  };
})();
