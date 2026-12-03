// The pages' one script: the theme and the menu, times in the reader's own
// zone, the session's clock, sign-out, adding and removing places, and the
// sign-in form's code boxes.
// It writes text with textContent alone and builds no HTML, so the Content
// Security Policy's Trusted Types need no policy.
"use strict";

(() => {
  const root = document.documentElement;
  const csrf = document.querySelector('meta[name="borte-csrf"]')?.content || "";

  // Theme: the system's, or one chosen here and kept in a cookie of these
  // pages alone, so the server draws the next page in it.
  const themes = document.querySelectorAll("[data-set-theme]");
  const pressed = (t) => {
    for (const b of themes) b.setAttribute("aria-pressed", String(b.dataset.setTheme === t));
  };
  pressed(root.dataset.theme || "system");
  for (const b of themes) {
    b.addEventListener("click", () => {
      const t = b.dataset.setTheme;
      if (t === "light" || t === "dark") {
        root.dataset.theme = t;
        document.cookie = `__Host-borte-theme=${t}; Path=/; Secure; SameSite=Strict; Max-Age=31536000`;
      } else {
        delete root.dataset.theme;
        document.cookie = "__Host-borte-theme=; Path=/; Secure; SameSite=Strict; Max-Age=0";
      }
      pressed(t === "light" || t === "dark" ? t : "system");
    });
  }

  // The menu on a narrow screen.
  const shell = document.querySelector(".shell");
  for (const b of document.querySelectorAll("[data-menu-toggle]")) {
    b.addEventListener("click", () => {
      const open = shell.dataset.menu === "open";
      shell.dataset.menu = open ? "" : "open";
      b.setAttribute("aria-expanded", String(!open));
    });
  }

  // Times in the reader's own zone; the page says UTC until then.
  const when = new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "short" });
  const clock = new Intl.DateTimeFormat(undefined, { timeStyle: "short" });
  for (const t of document.querySelectorAll("time[data-local]")) {
    const d = new Date(t.dateTime);
    if (!Number.isNaN(d.getTime())) t.textContent = when.format(d);
  }

  // One call to the API: JSON in and out, the session's CSRF token in its
  // header, never a redirect followed.
  async function ask(path, body) {
    const headers = { "Content-Type": "application/json" };
    if (csrf) headers["Borte-CSRF"] = csrf;
    let res;
    try {
      res = await fetch(path, {
        method: "POST", headers, body: JSON.stringify(body || {}),
        credentials: "same-origin", cache: "no-store", redirect: "error",
      });
    } catch {
      return { status: 0, say: "Borte did not answer. Is the tunnel up?" };
    }
    let data = {};
    try { data = await res.json(); } catch { /* not JSON: the status says enough */ }
    return { ...data, status: res.status };
  }

  // The session's clock. When it runs out, the sign-in page.
  const ends = document.querySelector("[data-ends]");
  if (ends) {
    const at = Number(ends.dataset.ends) * 1000;
    const tick = () => {
      const left = Math.ceil((at - Date.now()) / 60000);
      if (left <= 0) {
        location.assign("/sign-in");
        return;
      }
      ends.textContent = `${left} min left`;
    };
    tick();
    setInterval(tick, 15000);
  }

  for (const b of document.querySelectorAll("[data-sign-out]")) {
    b.addEventListener("click", async () => {
      b.disabled = true;
      const r = await ask("/api/sign-out");
      location.assign(r.next || "/sign-in");
    });
  }

  // A refused change says why under the field it is about, and marks it.
  const sayUnder = (form, field, text) => {
    for (const s of form.querySelectorAll("[data-say-for]")) {
      if (s.dataset.sayFor !== field) continue;
      s.querySelector("span").textContent = text;
      s.hidden = false;
    }
    const input = field ? form.elements.namedItem(field) : null;
    if (input) {
      input.classList.add("is-bad");
      input.focus();
    }
  };
  const unsay = (form, field) => {
    for (const s of form.querySelectorAll("[data-say-for]")) {
      if (field === undefined || s.dataset.sayFor === field || s.dataset.sayFor === "") s.hidden = true;
    }
    for (const i of form.querySelectorAll(".input")) {
      if (field === undefined || i.name === field) i.classList.remove("is-bad");
    }
  };
  // After a change, the page it names; a session that ended, the sign-in.
  const moveOn = (r) => {
    if (r.next && (r.status === 200 || r.status === 401)) {
      location.assign(r.next);
      return true;
    }
    return false;
  };

  // Places: add one with the form.
  const addPlace = document.querySelector("form[data-add-place]");
  if (addPlace) {
    const go = addPlace.querySelector("button[type=submit]");
    addPlace.addEventListener("input", (e) => unsay(addPlace, e.target.name));
    addPlace.addEventListener("submit", async (e) => {
      e.preventDefault();
      if (go.disabled) return;
      unsay(addPlace);
      const name = addPlace.elements.namedItem("name").value.trim();
      const where = addPlace.elements.namedItem("where").value.trim();
      if (!name) return sayUnder(addPlace, "name", "Give the place a name people know.");
      if (!where) return sayUnder(addPlace, "where", "Type where the place is, as 10.20.1.20:445.");
      go.disabled = true;
      const r = await ask("/api/places", { name, where });
      if (moveOn(r)) return;
      go.disabled = false;
      sayUnder(addPlace, r.field || "", r.say || "Borte could not add that place.");
    });
  }

  // Places: remove one, once the dialog has asked.
  const removing = document.querySelector('[data-dialog="remove-place"]');
  if (removing) {
    const named = removing.querySelector("[data-name]");
    const said = removing.querySelector("[data-say]");
    const yes = removing.querySelector("[data-confirm]");
    const no = removing.querySelector("[data-cancel]");
    let id = "";
    let back = null;
    const close = () => {
      removing.hidden = true;
      id = "";
      back?.focus();
    };
    for (const b of document.querySelectorAll("[data-remove]")) {
      b.addEventListener("click", () => {
        id = b.dataset.remove;
        back = b;
        named.textContent = b.dataset.name;
        said.hidden = true;
        yes.disabled = false;
        removing.hidden = false;
        no.focus();
      });
    }
    no.addEventListener("click", close);
    removing.addEventListener("click", (e) => {
      if (e.target === removing) close();
    });
    removing.addEventListener("keydown", (e) => {
      if (e.key === "Escape") close();
      if (e.key === "Tab") {
        // Focus stays on the dialog's two buttons while it is open.
        e.preventDefault();
        (document.activeElement === no ? yes : no).focus();
      }
    });
    yes.addEventListener("click", async () => {
      yes.disabled = true;
      const r = await ask("/api/places/remove", { id });
      if (moveOn(r)) return;
      if (r.status === 404) {
        location.assign("/places");
        return;
      }
      yes.disabled = false;
      said.querySelector("span").textContent = r.say || "Borte could not remove that place.";
      said.hidden = false;
    });
  }

  // Sign-in: six boxes that take a typed, pasted or filled-in code and send
  // it once the sixth digit is in, or one recovery code.
  const form = document.querySelector("form[data-sign-in]");
  if (!form) return;
  const boxes = [...form.querySelectorAll(".code input")];
  const recovery = form.querySelector("#recovery");
  const say = form.querySelector("[data-say]");
  const go = form.querySelector("button[type=submit]");
  const ways = form.querySelectorAll("[data-way]");
  const swap = form.querySelector("[data-switch]");
  let way = "code";
  let busy = false;
  let closed = false;

  const tell = (text, kind) => {
    say.textContent = text || "";
    if (kind) say.dataset.kind = kind;
    else delete say.dataset.kind;
  };
  const digits = () => boxes.map((b) => b.value).join("");
  const empty = () => {
    for (const b of boxes) b.value = "";
  };
  const enable = (on) => {
    for (const b of boxes) b.disabled = !on;
    recovery.disabled = !on;
    go.disabled = !on;
  };

  // Closed until a time: everything waits, then opens on its own.
  const closeUntil = (until) => {
    const at = new Date(until * 1000);
    closed = true;
    enable(false);
    tell(`Too many wrong codes in a row, so sign-in is closed until ${clock.format(at)}.`, "warn");
    setTimeout(() => {
      closed = false;
      enable(true);
      tell("");
      (way === "code" ? boxes[0] : recovery).focus();
    }, Math.max(at.getTime() - Date.now(), 0) + 1000);
  };

  async function send(e) {
    e?.preventDefault();
    if (busy || closed) return;
    const body = way === "code" ? { code: digits() } : { recovery: recovery.value.trim() };
    if (way === "code" && !/^[0-9]{6}$/.test(body.code)) {
      tell("Type the six digits your app shows now.", "bad");
      boxes[Math.min(digits().length, 5)].focus();
      return;
    }
    if (way === "recovery" && !body.recovery) {
      tell("Type one of your recovery codes.", "bad");
      recovery.focus();
      return;
    }
    busy = true;
    go.disabled = true;
    tell("");
    const r = await ask("/api/sign-in", body);
    busy = false;
    go.disabled = false;
    if (r.status === 200) {
      location.assign(r.next || "/");
      return;
    }
    if (r.until) {
      empty();
      closeUntil(r.until);
      return;
    }
    tell(r.say || "Borte could not sign you in.", "bad");
    if (way === "code") {
      empty();
      boxes[0].focus();
    } else {
      recovery.select();
    }
  }
  form.addEventListener("submit", send);

  boxes.forEach((box, i) => {
    box.addEventListener("focus", () => box.select());
    box.addEventListener("input", () => {
      const typed = box.value.replace(/[^0-9]/g, "");
      box.value = "";
      let at = i;
      for (const d of typed) {
        if (at >= boxes.length) break;
        boxes[at].value = d;
        at += 1;
      }
      boxes[Math.min(at, boxes.length - 1)].focus();
      if (/^[0-9]{6}$/.test(digits())) send();
    });
    box.addEventListener("keydown", (e) => {
      if (e.key === "Backspace" && box.value === "" && i > 0) {
        e.preventDefault();
        boxes[i - 1].value = "";
        boxes[i - 1].focus();
      } else if (e.key === "ArrowLeft" && i > 0) {
        e.preventDefault();
        boxes[i - 1].focus();
      } else if (e.key === "ArrowRight" && i < boxes.length - 1) {
        e.preventDefault();
        boxes[i + 1].focus();
      }
    });
  });

  swap.addEventListener("click", (e) => {
    e.preventDefault();
    way = way === "code" ? "recovery" : "code";
    for (const w of ways) w.hidden = w.dataset.way !== way;
    swap.textContent = way === "code" ? "Use a recovery code instead" : "Use the code from your app instead";
    tell("");
    if (!closed) (way === "code" ? boxes[0] : recovery).focus();
  });

  if (form.dataset.until) closeUntil(Number(form.dataset.until));
})();
