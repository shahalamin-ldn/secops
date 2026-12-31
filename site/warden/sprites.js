"use strict";
// The villains, drawn in the same pixel squares as Warden. Original characters.
const Sprites = (() => {
  const NS = "http://www.w3.org/2000/svg";
  const ART = {
    whisper: { ink: { K: "#120b1f", A: "#c9c4e8", B: "#8f86c9", E: "#ffcf1a", M: "#120b1f" }, rows: [
      ".KKKKKKKKKKKKKK.", "KAAAAAAAAAAAAAAK", "KKAAAAAAAAAAAAKK", "KBKKAAAAAAAAKKBK", "KBBBKKAAAAKKBBBK", "KBBBBBKKKKBBBBBK", "KBBEEBBBBBBEEBBK",
      "KBBBEEBBBBEEBBBK", "KBBBBBBBBBBBBBBK", "KBBBBBMMMMBBBBBK", "KBBBBBBBBBBBBBBK", "KBBBBBBBBBBBBBBK", ".KKKKKKKKKKKKKK.", "...KK......KK...", "..KKK......KKK.."] },
    doppel: { ink: { K: "#120b1f", P: "#c8ccd6", W: "#f3f1ea", D: "#3b2f66", R: "#ff4b3e", T: "#6a6f80" }, rows: [
      "...KKK....KKK...", "...KPK....KPK...", "...KPK....KPK...", "..KKKKKKKKKKKK..", ".KWWWWWWKDDDDDK.", "KWWWWWWWKDDDDDDK", "KWWKKWWWKDRRDDDK", "KWWKKWWWKDDRRDDK",
      "KWWWWWWWKDDDDDDK", "KWKWWWWWKDRDRDRK", "KWWKKKWWKDDRDRDK", "KWWWWWWWKDDDDDDK", ".KWWWWWWKDDDDDK.", "..KKKKKKKKKKKK..", "......KTTK......", "......KTTK......"] },
    bug: { ink: { K: "#120b1f", G: "#3ec9a7", R: "#ff4b3e" }, rows: ["K......K", ".KKKKKK.", "KGRGGRGK", "KGGGGGGK", ".KGKKGK.", "K.K..K.K"] },
    overreach: { ink: { K: "#120b1f", O: "#f08a3c", Y: "#ffcf1a" }, rows: [
      "...........YY...........", "...........KK...........", ".......KKKKKKKKKK.......", "......KOOOOOOOOOOK......", "KKK...KOKKOOOOKKOK...KKK", "KOOK..KOKKOOOOKKOK..KOOK",
      "KKOK..KOOOOOOOOOOK..KOKK", ".KOK..KOKOOOOOOKOK..KOK.", ".KOOK.KOOKKKKKKOOK.KOOK.", "..KOOKKOOOOOOOOOOKKOOK..", "...KOOOOOYYOOOOOOOOOK...", "....KKOOOYYOOOOOOOKK....",
      "...KOOKOOOOOOOOOOKOOK...", "..KOOKKKKKKKKKKKKKKOOK..", "KKOOK..KOOK..KOOK..KOOKK", "KOOK...KKKK..KKKK...KOOK"] },
  };
  const el = (n, a) => { const e = document.createElementNS(NS, n); for (const k in a) e.setAttribute(k, a[k]); return e; };
  function put(parent, name, dx, dy) {
    const { ink, rows } = ART[name];
    rows.forEach((row, y) => [...row].forEach((c, x) => { if (ink[c]) parent.append(el("rect", { x: x + dx, y: y + dy, width: 1.02, height: 1.02, fill: ink[c] })); }));
  }
  function draw(name) {
    if (name === "swarm") {
      const svg = el("svg", { viewBox: "0 0 30 20", "shape-rendering": "crispEdges" });
      [[0, 1], [11, 0], [22, 2], [5, 7], [16, 7], [0, 14], [11, 14], [22, 13]].forEach(([x, y]) => put(svg, "bug", x, y));
      return svg;
    }
    const rows = ART[name].rows;
    const svg = el("svg", { viewBox: `0 0 ${rows[0].length} ${rows.length}`, "shape-rendering": "crispEdges" });
    put(svg, name, 0, 0);
    return svg;
  }
  // Warden's cape goes behind the owl, in the same squares.
  function cape(host) {
    const g = el("g", { class: "cape" });
    const spans = [[-1, 16], [-1, 16], [-2, 17], [-2, 17], [-3, 18], [-3, 18], [-4, 19], [-5, 20], [-5, 20]];
    spans.forEach(([a, b], i) => {
      for (let x = a; x <= b; x++) {
        const edge = x === a || x === b || (i === spans.length - 1);
        if (i === spans.length - 1 && (x + 5) % 4 === 3) continue;  // a ragged hem
        g.append(el("rect", { x: x - 0.0, y: i + 7, width: 1.02, height: 1.02, fill: edge ? "#120b1f" : (x + 5) % 4 === 0 ? "#1597b8" : "#23bfe3" }));
      }
    });
    host.querySelector("svg").prepend(g);
  }
  return { draw, cape };
})();
