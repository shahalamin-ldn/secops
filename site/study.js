/* Study guide panel for each tool page on the website.
   The build puts the guide's HTML in <template id="study-src"> and a "Study guide" button in the
   header. This opens it in a <dialog> drawer (the browser handles Esc and keeps focus inside),
   remembers which answers you've revealed, and lets "#study" in the address open it directly. */
(function () {
  const src = document.getElementById("study-src");
  const btn = document.getElementById("study-open");
  if (!src || !btn) return;

  const dlg = document.createElement("dialog");
  dlg.id = "study";
  dlg.className = "study";
  dlg.setAttribute("aria-labelledby", "study-title");
  dlg.appendChild(src.content.cloneNode(true));
  document.body.appendChild(dlg);

  const open = () => {
    if (dlg.open) return;
    dlg.showModal();
    dlg.scrollTop = 0;
    btn.setAttribute("aria-expanded", "true");
    if (location.hash !== "#study") history.replaceState(null, "", "#study");
  };
  const close = () => dlg.open && dlg.close();

  dlg.addEventListener("close", () => {
    btn.setAttribute("aria-expanded", "false");
    if (location.hash === "#study") history.replaceState(null, "", location.pathname + location.search);
    btn.focus();
  });
  btn.addEventListener("click", open);
  dlg.querySelector("#study-close").addEventListener("click", close);
  // A click on the dimmed page beside the drawer closes it.
  dlg.addEventListener("click", (e) => { if (e.target === dlg) close(); });

  // Count revealed answers so the reader can see how far they've got.
  const qs = dlg.querySelectorAll(".study-q");
  const check = dlg.querySelector(".study-check h3");
  if (qs.length && check) {
    const tally = document.createElement("span");
    tally.className = "study-tally";
    check.appendChild(tally);
    const update = () => { tally.textContent = ` ${dlg.querySelectorAll(".study-q[open]").length} of ${qs.length} answered`; };
    qs.forEach((q) => q.addEventListener("toggle", update));
    update();
  }

  if (location.hash === "#study") open();
})();
