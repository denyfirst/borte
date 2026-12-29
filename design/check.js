// Opens every mockup at every width that matters and reports anything cut
// off or wider than the screen. Text that is meant to end in "…" (an email
// under a name, an address under a place) is left out.
"use strict";

const pages = ["sign-in", "reach", "people", "devices", "add-device", "places", "audit",
  "gate", "confirm", "everyone-out", "add-admin", "add-person", "new-group", "assign",
  "unlock", "unlocked", "unlock-setup", "unlock-states", "people-locks", "person-code", "setup-code",
  "code-set", "group-window", "devices-locks", "reach-locks",
  "passkey-unlock", "passkey-add", "passkey-states", "passkey-sign-in", "passkey-person", "passkey-admins",
  "passkey-choose", "passkey-choose-code", "passkey-unlocked", "passkey-sign-in-choose", "passkey-fresh-choose",
  "passkey-setup-choose", "passkey-setup-code", "passkey-setup-none", "passkey-setup-unused", "passkey-setup-save",
  "devices-tunnel", "devices-split",
  "web-places", "web-places-wait", "web-place-https", "web-place-changed", "web-gate", "backup", "backup-states", "notices", "notices-states", "why", "why-states", "audit-copy", "audit-copy-states", "web-unlocked", "web-locked", "web-pages"];
const widths = [360, 390, 760, 761, 800, 900, 960, 980, 1100, 1360];
const whole = ".cell-title, .way-name, .list-head > span, .who-name, .pick-name, .fact dd, .nav a, h1, h2, h3, .end-say, " +
  ".btn, .admin-device, .chip, .until, .tag, .codes li, label, .state, .badge, .lockstate, .key-text, .setup-show, .window-pick label";

const out = document.getElementById("out");
const say = (text, bad) => {
  const li = document.createElement("li");
  li.textContent = text;
  if (bad) li.className = "bad";
  out.append(li);
};

async function look(page, width) {
  const f = document.createElement("iframe");
  f.style.width = `${width}px`;
  f.style.height = "900px";
  f.src = `${page}.html?still&theme=light`;
  document.getElementById("stage").append(f);
  await new Promise((done) => f.addEventListener("load", done, { once: true }));
  const d = f.contentDocument, w = f.contentWindow;
  await d.fonts.ready;
  await new Promise((done) => setTimeout(done, 60));
  const wider = d.documentElement.scrollWidth - d.documentElement.clientWidth;
  const cut = [...d.querySelectorAll(whole)].filter((e) => {
    const s = w.getComputedStyle(e);
    // A menu of icons alone hides each label for screen readers only.
    const label = e.querySelector(":scope > .rail-label");
    if (label && w.getComputedStyle(label).clipPath !== "none") return false;
    return s.display !== "none" && s.fontSize !== "0px" && e.scrollWidth > e.clientWidth + 1;
  }).map((e) => e.textContent.trim().slice(0, 32));
  f.remove();
  return { wider, cut };
}

(async () => {
  let views = 0, faults = 0;
  for (const width of widths) {
    for (const page of pages) {
      const { wider, cut } = await look(page, width);
      views += 1;
      if (wider > 0) { faults += 1; say(`${page} at ${width}: ${wider} px wider than the screen`, true); }
      for (const text of cut) { faults += 1; say(`${page} at ${width}: cut off: ${text}`, true); }
    }
  }
  document.getElementById("sum").textContent = faults === 0
    ? `All ${views} views fit: nothing cut off, nothing wider than the screen.`
    : `${faults} faults in ${views} views.`;
  document.documentElement.dataset.done = faults === 0 ? "pass" : "fail";
})();
