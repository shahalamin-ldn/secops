"use strict";

// Warden: the toolbox's pixel-art owl in a white hat, its mascot and the face of its AI agent.
// An owl keeps watch through the night, like a security operations centre; the white hat is
// what security people call the good guys (after the heroes in old westerns).
// Drawn from a 16 by 16 grid of squares (SVG rects), so it stays crisp at any size and needs no image files.
//
// Moods follow what is happening:
//   calm     all quiet
//   alert    an agent is waiting for a person to approve something
//   worried  alerts have missed their deadline
//   alarm    a major incident is running
//   asleep   the kill switch was pulled, so the agent is switched off
//   scan     looking at evidence through a magnifying glass (agent replay)
//   happy    case closed: tips its hat

const Warden = (() => {
  // K outline, W hat, w hat shade, H hat band, B body, D darker wing, L belly, l belly mark,
  // E eye white, P pupil, Y beak, F feet. Rows start at y = TOP; the first six rows are the hat.
  const TOP = -2;
  const HAT_ROWS = 6;
  const BODY = [
    ".....KKKKKK.....",
    "....KWWWWWWK....",
    "....KHHHHHHK....",
    ".KKKKWWWWWWKKKK.",
    "KWWWWWWWWWWWWwwK",
    ".KKKKKKKKKKKKKK.",
    "KBBBBBBBBBBBBBBK",
    "KBEEEEBBBBEEEEBK",
    "KBEPPEBBBBEPPEBK",
    "KBEPPEBYYBEPPEBK",
    "KDBBBBBYYBBBBBDK",
    "KDBLLLLLLLLLLBDK",
    "KDBLlLLlLLlLLBDK",
    "KDBLLLLLLLLLLBDK",
    ".KDBLLLLLLLLBDK.",
    "..KDBBBBBBBBDK..",
    "...KKFFKKFFKK...",
    "....FF....FF....",
  ];
  const LID_ROW = 6; // first pupil row: closed eyes show a dark line here
  const MOODS = {
    calm: { label: "Calm" },
    alert: { label: "Waiting for you" },
    worried: { label: "Worried" },
    alarm: { label: "Alarm" },
    asleep: { label: "Asleep" },
    scan: { label: "Looking at evidence" },
    happy: { label: "Case closed" },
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
    svg.setAttribute("viewBox", "0 -3 21 19");
    svg.setAttribute("shape-rendering", "crispEdges");
    svg.setAttribute("class", "warden-svg");
    const body = document.createElementNS(NS, "g");
    body.setAttribute("class", "w-body");
    const open = document.createElementNS(NS, "g");
    open.setAttribute("class", "w-eyes-open");
    const hat = document.createElementNS(NS, "g");
    hat.setAttribute("class", "w-hat");
    BODY.forEach((row, i) => [...row].forEach((ch, x) => {
      if (ch === ".") return;
      const y = i + TOP;
      if (i < HAT_ROWS) {
        hat.append(rect(x, y, `px-${ch}`));
      } else if (ch === "E" || ch === "P") {
        // closed eyes draw body colour over the sockets, with a dark line for the lid
        body.append(rect(x, y, y === LID_ROW ? "px-K w-lid" : "px-B w-lid"));
        open.append(rect(x, y, ch === "P" ? "px-P" : "px-E"));
      } else {
        body.append(rect(x, y, `px-${ch}`));
      }
    }));
    // "z z" when asleep, "!" when alarmed, drawn in the same squares
    const zs = document.createElementNS(NS, "g");
    zs.setAttribute("class", "w-zzz");
    for (const [x, y] of [[16, -3], [17, -3], [18, -3], [19, -3], [18, -2], [17, -1], [16, 0], [17, 0], [18, 0], [19, 0]]) zs.append(rect(x, y, "px-Z"));
    const bang = document.createElementNS(NS, "g");
    bang.setAttribute("class", "w-bang");
    for (const [x, y] of [[18, -3], [18, -2], [18, -1], [18, 1]]) bang.append(rect(x, y, "px-R"));
    // magnifying glass, held at the right wing when scanning
    const glass = document.createElementNS(NS, "g");
    glass.setAttribute("class", "w-glass");
    for (const [x, y] of [[17, 6], [18, 6], [16, 7], [19, 7], [16, 8], [19, 8], [17, 9], [18, 9]]) glass.append(rect(x, y, "px-K"));
    for (const [x, y] of [[17, 7], [18, 7], [17, 8], [18, 8]]) glass.append(rect(x, y, "px-g"));
    for (const [x, y] of [[15, 10], [16, 10], [14, 11]]) glass.append(rect(x, y, "px-Y"));
    body.append(hat);
    svg.append(body, open, zs, bang, glass);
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
