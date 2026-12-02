// The mockups' only script: the theme switch, the narrow-screen menu, the
// lines through the door on "Who can reach what", and the QR code's clock.
// The real pages will do the same under the same Content Security Policy.
"use strict";

(() => {
  const root = document.documentElement;

  // Theme: system, light or dark. ?theme=dark in the address chooses too.
  const asked = new URLSearchParams(location.search).get("theme");
  const setTheme = (t) => {
    if (t === "light" || t === "dark") root.dataset.theme = t;
    else delete root.dataset.theme;
    for (const b of document.querySelectorAll("[data-set-theme]")) {
      b.setAttribute("aria-pressed", String(b.dataset.setTheme === (t || "system")));
    }
    requestAnimationFrame(draw);
  };
  for (const b of document.querySelectorAll("[data-set-theme]")) {
    b.addEventListener("click", () => setTheme(b.dataset.setTheme));
  }
  setTheme(asked);

  // The menu on a narrow screen.
  const shell = document.querySelector(".shell");
  for (const b of document.querySelectorAll("[data-menu-toggle]")) {
    b.addEventListener("click", () => {
      const open = shell.dataset.menu === "open";
      shell.dataset.menu = open ? "" : "open";
      b.setAttribute("aria-expanded", String(!open));
    });
  }

  // Who can reach what: lines from the chosen person, through the door, to
  // each place they reach.
  const still = new URLSearchParams(location.search).has("still");
  const reach = document.querySelector(".reach");
  function draw() {
    if (!reach) return;
    const svg = reach.querySelector(".reach-lines");
    const chosen = reach.querySelector(".who[aria-pressed='true']");
    const places = [...reach.querySelectorAll(".place")];
    const reached = new Set((chosen?.dataset.reaches || "").split(" ").filter(Boolean));
    for (const p of places) p.classList.toggle("is-reached", reached.has(p.dataset.place));
    const say = reach.querySelector(".reach-say");
    if (say && chosen) say.querySelector("span").textContent = chosen.dataset.say;
    for (const p of places) p.querySelector(".until").textContent = chosen?.dataset.until || "";
    while (svg.firstChild) svg.firstChild.remove();
    if (!chosen || getComputedStyle(svg).display === "none") return;

    const box = reach.getBoundingClientRect();
    const door = reach.querySelector(".door-frame").getBoundingClientRect();
    const from = chosen.getBoundingClientRect();
    const sx = from.right - box.left, sy = from.top + from.height / 2 - box.top;
    // Every line passes through the lock, in the middle of the door.
    const gy = door.top + door.height / 2 - box.top;
    const gx = door.left + door.width / 2 - box.left;
    const ns = "http://www.w3.org/2000/svg";
    for (const p of places) {
      if (!reached.has(p.dataset.place)) continue;
      const r = p.getBoundingClientRect();
      const ex = r.left - box.left, ey = r.top + r.height / 2 - box.top;
      const k = (gx - sx) * 0.55, m = (ex - gx) * 0.55;
      const path = document.createElementNS(ns, "path");
      path.setAttribute("d", `M${sx} ${sy} C${sx + k} ${sy} ${gx - k} ${gy} ${gx} ${gy} C${gx + m} ${gy} ${ex - m} ${ey} ${ex} ${ey}`);
      svg.append(path);
      for (const [cx, cy] of [[sx, sy], [ex, ey]]) {
        const dot = document.createElementNS(ns, "circle");
        dot.setAttribute("cx", cx); dot.setAttribute("cy", cy); dot.setAttribute("r", "3.5");
        svg.append(dot);
      }
      const len = Math.ceil(path.getTotalLength());
      path.style.setProperty("--len", String(len));
      if (!still) path.classList.add("draw");
    }
  }
  if (reach) {
    for (const who of reach.querySelectorAll(".who")) {
      const choose = () => {
        if (who.getAttribute("aria-pressed") === "true") return;
        for (const w of reach.querySelectorAll(".who")) w.setAttribute("aria-pressed", "false");
        who.setAttribute("aria-pressed", "true");
        draw();
      };
      who.addEventListener("click", choose);
      who.addEventListener("mouseenter", choose);
      who.addEventListener("focus", choose);
    }
    addEventListener("resize", draw);
    document.fonts.ready.then(draw);
  }

  // The QR code's two minutes.
  const left = document.querySelector("[data-left]");
  if (left) {
    const ring = document.querySelector(".ring .left");
    let s = Number(left.dataset.left);
    const tick = () => {
      left.textContent = `${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`;
      ring.style.setProperty("--gone", String(113.1 * (1 - s / 120)));
    };
    tick();
    if (!still) {
      setInterval(() => { if (s > 0) { s -= 1; tick(); } }, 1000);
    }
  }
})();
