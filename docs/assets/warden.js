"use strict";

// Warden: the toolbox's pixel-art owl, its mascot and the face of its AI agent.
// An owl keeps watch through the night, like a security operations centre.
// Drawn from a 16 by 16 grid of squares (SVG rects), so it stays crisp at any size and needs no image files.
//
// Moods follow what is happening:
//   calm     all quiet
//   alert    an agent is waiting for a person to approve something
//   worried  alerts have missed their deadline
//   alarm    a major incident is running
//   asleep   the kill switch was pulled, so the agent is switched off

const Warden = (() => {
  // K outline, B body, D darker wing, L belly, l belly mark, E eye white, P pupil, Y beak, F feet
  const BODY = [
    "..K..........K..",
    ".KDK........KDK.",
    ".KBDKKKKKKKKDBK.",
    "KBBBBBBBBBBBBBBK",
    "KBEEEEBBBBEEEEBK",
    "KBEPPEBBBBEPPEBK",
    "KBEPPEBYYBEPPEBK",
    "KDBBBBBYYBBBBBDK",
    "KDBLLLLLLLLLLBDK",
    "KDBLlLLlLLlLLBDK",
    "KDBLLLLLLLLLLBDK",
    "KDBLLlLLlLLlLBDK",
    ".KDBLLLLLLLLBDK.",
    "..KDBBBBBBBBDK..",
    "...KKFFKKFFKK...",
    "....FF....FF....",
  ];
  const MOODS = {
    calm: { label: "Calm" },
    alert: { label: "Waiting for you" },
    worried: { label: "Worried" },
    alarm: { label: "Alarm" },
    asleep: { label: "Asleep" },
  };
  const NS = "http://www.w3.org/2000/svg";

  function rect(x, y, cls) {
    const r = document.createElementNS(NS, "rect");
    r.setAttribute("x", x);
    r.setAttribute("y", y);
    r.setAttribute("width", 1.02);   // a hair wider so no gaps show between squares
    r.setAttribute("height", 1.02);
    r.setAttribute("class", cls);
    return r;
  }

  function build(host) {
    const svg = document.createElementNS(NS, "svg");
    svg.setAttribute("viewBox", "0 -3 19 19");
    svg.setAttribute("shape-rendering", "crispEdges");
    svg.setAttribute("class", "warden-svg");
    const body = document.createElementNS(NS, "g");
    body.setAttribute("class", "w-body");
    const open = document.createElementNS(NS, "g");
    open.setAttribute("class", "w-eyes-open");
    BODY.forEach((row, y) => [...row].forEach((ch, x) => {
      if (ch === ".") return;
      if (ch === "E" || ch === "P") {
        // closed eyes draw body colour over the sockets, with a dark line for the lid
        body.append(rect(x, y, y === 5 ? "px-K w-lid" : "px-B w-lid"));
        open.append(rect(x, y, ch === "P" ? "px-P" : "px-E"));
      } else {
        body.append(rect(x, y, `px-${ch}`));
      }
    }));
    // "z z" when asleep, "!" when alarmed, drawn in the same squares
    const zs = document.createElementNS(NS, "g");
    zs.setAttribute("class", "w-zzz");
    for (const [x, y] of [[14, -3], [15, -3], [16, -3], [17, -3], [16, -2], [15, -1], [14, 0], [15, 0], [16, 0], [17, 0]]) zs.append(rect(x, y, "px-Z"));
    const bang = document.createElementNS(NS, "g");
    bang.setAttribute("class", "w-bang");
    for (const [x, y] of [[17, -3], [17, -2], [17, -1], [17, 1]]) bang.append(rect(x, y, "px-R"));
    svg.append(body, open, zs, bang);
    body.append(open);
    host.replaceChildren(svg);
    return svg;
  }

  function mount(host, bubble) {
    build(host);
    let mood = null;
    return {
      set(next, words) {
        if (next !== mood) {
          host.dataset.mood = next;
          bubble.dataset.mood = next;
          host.setAttribute("aria-label", `Warden, the toolbox's owl: ${MOODS[next].label}. ${words}`);
          mood = next;
        }
        if (bubble.textContent !== words) bubble.textContent = words;
      },
    };
  }

  return { mount };
})();
