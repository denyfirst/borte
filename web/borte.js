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
  // A time near now is said by its weekday, "Fri 18:00"; one further off by
  // its day, "12 Jan", with the year when it is not this one. A list's
  // narrow column has the 24-hour clock, as the design does.
  const near = (d) => Math.abs(d.getTime() - Date.now()) < 6 * 864e5;
  const dayOf = (style) => {
    const thisYear = new Intl.DateTimeFormat(undefined, { day: "numeric", month: style });
    const another = new Intl.DateTimeFormat(undefined, { day: "numeric", month: style, year: "numeric" });
    return (d) => (d.getFullYear() === new Date().getFullYear() ? thisYear : another).format(d);
  };
  const shortDay = dayOf("short");
  const shortWeekday = new Intl.DateTimeFormat(undefined, { weekday: "short", hour: "2-digit", minute: "2-digit", hourCycle: "h23" });
  const longDay = dayOf("long");
  const longWeekday = new Intl.DateTimeFormat(undefined, { weekday: "long", hour: "2-digit", minute: "2-digit" });
  const shortly = (d) => (near(d) ? shortWeekday.format(d) : shortDay(d));
  const fully = (d) => (near(d) ? longWeekday.format(d) : `${longDay(d)}, ${clock.format(d)}`);
  for (const t of document.querySelectorAll("time[data-local]")) {
    const d = new Date(t.dateTime);
    if (Number.isNaN(d.getTime())) continue;
    if (t.dataset.local === "short") {
      t.textContent = shortly(d);
      t.title = when.format(d);
    } else if (t.dataset.local === "ended") {
      t.title = `Ended ${when.format(d)}`;
    } else {
      t.textContent = when.format(d);
    }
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

  // A dialog opens from a button and closes with its Cancel, Escape or a
  // click beside it. While it is open, Tab stays inside it; once closed,
  // focus goes back to the button that opened it.
  const dialogOf = (scrim) => {
    let back = null;
    const focusable = () => [...scrim.querySelectorAll("button, input, select, textarea, a[href]")]
      .filter((el) => !el.disabled && !el.closest("[hidden]"));
    const close = () => {
      scrim.hidden = true;
      back?.focus();
    };
    const open = (from, first) => {
      back = from;
      scrim.hidden = false;
      (first || focusable()[0])?.focus();
    };
    for (const b of scrim.querySelectorAll("[data-cancel]")) b.addEventListener("click", close);
    scrim.addEventListener("click", (e) => {
      if (e.target === scrim) close();
    });
    scrim.addEventListener("keydown", (e) => {
      if (e.key === "Escape") {
        e.preventDefault();
        close();
        return;
      }
      if (e.key !== "Tab") return;
      const all = focusable();
      if (!all.length) return;
      const first = all[0];
      const last = all[all.length - 1];
      if (e.shiftKey && document.activeElement === first) {
        e.preventDefault();
        last.focus();
      } else if (!e.shiftKey && document.activeElement === last) {
        e.preventDefault();
        first.focus();
      }
    });
    return { open, close };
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
    const dialog = dialogOf(removing);
    const named = removing.querySelector("[data-name]");
    const said = removing.querySelector("[data-say]");
    const yes = removing.querySelector("[data-confirm]");
    const no = removing.querySelector("[data-cancel]");
    let id = "";
    for (const b of document.querySelectorAll("[data-remove]")) {
      b.addEventListener("click", () => {
        id = b.dataset.remove;
        named.textContent = b.dataset.name;
        said.hidden = true;
        yes.disabled = false;
        dialog.open(b, no);
      });
    }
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

  // Names as a sentence says them, "A, B and C", and past six "and N more".
  const sayList = (all, most = 6) => {
    const shown = all.length > most ? [...all.slice(0, most - 1), `${all.length - most + 1} more`] : all;
    if (shown.length < 2) return shown[0] || "";
    return `${shown.slice(0, -1).join(", ")} and ${shown[shown.length - 1]}`;
  };
  const strong = (text) => {
    const s = document.createElement("strong");
    s.textContent = text;
    return s;
  };
  const ticked = (form, name) => [...form.querySelectorAll(`input[name="${name}"]:checked`)];

  // People: removing a person or a group, once the dialog has asked.
  let askRemove = () => {};
  const removeScrim = document.querySelector('[data-dialog="remove"]');
  if (removeScrim) {
    const dialog = dialogOf(removeScrim);
    const named = removeScrim.querySelector("[data-name]");
    const text = removeScrim.querySelector("[data-text]");
    const said = removeScrim.querySelector("[data-say]");
    const yes = removeScrim.querySelector("[data-confirm]");
    const no = removeScrim.querySelector("[data-cancel]");
    let path = "";
    let id = "";
    askRemove = (kind, which, name, from) => {
      path = kind === "group" ? "/api/groups/remove" : "/api/people/remove";
      id = which;
      named.textContent = name;
      text.textContent = kind === "group" ? text.dataset.groupText : text.dataset.personText;
      said.hidden = true;
      yes.disabled = false;
      dialog.open(from, no);
    };
    yes.addEventListener("click", async () => {
      yes.disabled = true;
      const r = await ask(path, { id });
      if (moveOn(r)) return;
      if (r.status === 404) {
        location.assign("/people");
        return;
      }
      yes.disabled = false;
      said.querySelector("span").textContent = r.say || "Borte could not remove that.";
      said.hidden = false;
    });
  }

  // People: add a person, or change one. The sentence under the form says
  // what they will reach as the groups and the end are chosen.
  const personScrim = document.querySelector('[data-dialog="person"]');
  if (personScrim) {
    const dialog = dialogOf(personScrim);
    const f = personScrim.querySelector("form");
    const title = personScrim.querySelector("[data-title]");
    const submit = f.querySelector("[data-submit]");
    const go = f.querySelector("button[type=submit]");
    const removeThis = f.querySelector("[data-remove-this]");
    const reach = f.querySelector("[data-reach]");
    const name = f.elements.namedItem("name");
    const email = f.elements.namedItem("email");
    const date = f.elements.namedItem("until");
    let id = "";
    let opener = null;
    // A datetime-local field holds the reader's own time, without a zone.
    const local = (secs) => {
      const d = new Date(secs * 1000);
      return new Date(d.getTime() - d.getTimezoneOffset() * 60000).toISOString().slice(0, 16);
    };
    const ending = () => f.querySelector('input[name="ends"]:checked').value;
    const tell = () => {
      date.hidden = ending() !== "date";
      const who = name.value.trim() || "This person";
      const groups = ticked(f, "groups");
      const opens = [];
      for (const g of groups) {
        for (const p of (g.dataset.opens || "").split("\n")) if (p && !opens.includes(p)) opens.push(p);
      }
      const t = new Date(date.value);
      const until = ending() === "date" && date.value && !Number.isNaN(t.getTime()) ? [", until ", strong(fully(t))] : [];
      if (!groups.length) reach.replaceChildren(strong(who), " reaches nothing until you choose a group.");
      else if (!opens.length) reach.replaceChildren(strong(who), "'s groups open nothing yet.");
      else reach.replaceChildren(strong(who), " will reach ", strong(sayList(opens)), " from each device you add", ...until, ".");
    };
    const fill = (from) => {
      unsay(f);
      opener = from;
      id = from ? from.dataset.person : "";
      title.textContent = from ? `Change ${from.dataset.name}` : "Add a person";
      submit.textContent = from ? "Save" : "Add person";
      go.querySelector("use").setAttribute("href", `/assets/icons.svg#${from ? "i-check" : "i-plus"}`);
      removeThis.hidden = !from;
      name.value = from ? from.dataset.name : "";
      email.value = from ? from.dataset.email : "";
      const groups = from ? from.dataset.groups.split(" ") : [];
      for (const g of f.querySelectorAll('input[name="groups"]')) g.checked = groups.includes(g.value);
      const until = from ? from.dataset.until : "";
      f.querySelector(`input[name="ends"][value="${until ? "date" : "never"}"]`).checked = true;
      // An end already set may stay as it is, even once it has passed.
      date.dataset.kept = until;
      date.value = until ? local(Number(until)) : "";
      date.min = local(Math.ceil(Date.now() / 60000) * 60);
      go.disabled = false;
      tell();
    };
    for (const b of document.querySelectorAll("[data-open-person]")) {
      b.addEventListener("click", () => {
        fill(null);
        dialog.open(b, name);
      });
    }
    for (const b of document.querySelectorAll("[data-person]")) {
      b.addEventListener("click", () => {
        fill(b);
        dialog.open(b, name);
      });
    }
    removeThis.addEventListener("click", () => {
      dialog.close();
      askRemove("person", id, opener.dataset.name, opener);
    });
    f.addEventListener("input", (e) => {
      unsay(f, e.target.name);
      tell();
    });
    // Choosing an end starts from a week ahead, at the end of the day.
    f.addEventListener("change", (e) => {
      if (e.target.name === "ends" && ending() === "date" && !date.value) {
        const d = new Date();
        d.setDate(d.getDate() + 7);
        d.setHours(18, 0, 0, 0);
        date.value = local(d.getTime() / 1000);
      }
      tell();
    });
    f.addEventListener("submit", async (e) => {
      e.preventDefault();
      if (go.disabled) return;
      unsay(f);
      const body = { name: name.value.trim(), email: email.value.trim(), groups: ticked(f, "groups").map((g) => g.value), until: "" };
      if (!body.name) return sayUnder(f, "name", "Give the person a name.");
      if (ending() === "date") {
        const t = new Date(date.value);
        if (!date.value || Number.isNaN(t.getTime())) return sayUnder(f, "until", "Choose when their access ends.");
        const kept = date.dataset.kept;
        body.until = kept && local(Number(kept)) === date.value ? kept : String(Math.floor(t.getTime() / 1000));
      }
      if (id) body.id = id;
      go.disabled = true;
      const r = await ask(id ? "/api/people/change" : "/api/people", body);
      if (moveOn(r)) return;
      if (r.status === 404) {
        location.assign("/people");
        return;
      }
      go.disabled = false;
      sayUnder(f, r.field || "", r.say || "Borte could not keep that.");
    });
  }

  // People: make a group, or change one: the places it opens and the people
  // in it, said back in one sentence.
  const groupScrim = document.querySelector('[data-dialog="group"]');
  if (groupScrim) {
    const dialog = dialogOf(groupScrim);
    const f = groupScrim.querySelector("form");
    const title = groupScrim.querySelector("[data-title]");
    const submit = f.querySelector("[data-submit]");
    const go = f.querySelector("button[type=submit]");
    const removeThis = f.querySelector("[data-remove-this]");
    const reach = f.querySelector("[data-reach]");
    const name = f.elements.namedItem("name");
    let id = "";
    let opener = null;
    const tell = () => {
      const what = name.value.trim() || "This group";
      const opens = ticked(f, "places").map((p) => p.dataset.name);
      const who = ticked(f, "people").map((p) => p.dataset.name.split(/\s+/)[0]);
      if (opens.length && who.length) reach.replaceChildren(strong(what), " opens ", strong(sayList(opens)), " to ", strong(sayList(who)), ".");
      else if (opens.length) reach.replaceChildren(strong(what), " opens ", strong(sayList(opens)), " to no one yet.");
      else if (who.length) reach.replaceChildren(strong(what), " opens nothing yet; ", strong(sayList(who)), who.length === 1 ? " is in it." : " are in it.");
      else reach.replaceChildren(strong(what), " opens nothing yet, and no one is in it.");
    };
    const fill = (from) => {
      unsay(f);
      opener = from;
      id = from ? from.dataset.group : "";
      title.textContent = from ? `Change ${from.dataset.name}` : "New group";
      submit.textContent = from ? "Save" : "Create group";
      go.querySelector("use").setAttribute("href", `/assets/icons.svg#${from ? "i-check" : "i-plus"}`);
      removeThis.hidden = !from;
      name.value = from ? from.dataset.name : "";
      const opens = from ? from.dataset.places.split(" ") : [];
      const who = from ? from.dataset.people.split(" ") : [];
      for (const p of f.querySelectorAll('input[name="places"]')) p.checked = opens.includes(p.value);
      for (const p of f.querySelectorAll('input[name="people"]')) p.checked = who.includes(p.value);
      go.disabled = false;
      tell();
    };
    for (const b of document.querySelectorAll("[data-open-group]")) {
      b.addEventListener("click", () => {
        fill(null);
        dialog.open(b, name);
      });
    }
    for (const b of document.querySelectorAll("[data-group]")) {
      b.addEventListener("click", () => {
        fill(b);
        dialog.open(b, name);
      });
    }
    removeThis.addEventListener("click", () => {
      dialog.close();
      askRemove("group", id, opener.dataset.name, opener);
    });
    f.addEventListener("input", (e) => {
      unsay(f, e.target.name);
      tell();
    });
    f.addEventListener("submit", async (e) => {
      e.preventDefault();
      if (go.disabled) return;
      unsay(f);
      const body = { name: name.value.trim(), places: ticked(f, "places").map((p) => p.value), people: ticked(f, "people").map((p) => p.value) };
      if (!body.name) return sayUnder(f, "name", "Give the group a name.");
      if (id) body.id = id;
      go.disabled = true;
      const r = await ask(id ? "/api/groups/change" : "/api/groups", body);
      if (moveOn(r)) return;
      if (r.status === 404) {
        location.assign("/people");
        return;
      }
      go.disabled = false;
      sayUnder(f, r.field || "", r.say || "Borte could not keep that group.");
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
