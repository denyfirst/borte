// The pages' one script: the theme, the menu and its fold, times in the reader's own
// zone, the session's clock, sign-out, the audit log's days, the lines of
// "Who can reach what", the dialogs that change people, groups, devices and
// places, "Everyone out", the unlock page and setting up a code from
// afar, and the sign-in form's code boxes.
// It writes text with textContent alone and builds no HTML, so the Content
// Security Policy's Trusted Types need no policy.
"use strict";

(() => {
  const root = document.documentElement;
  const csrf = document.querySelector('meta[name="borte-csrf"]')?.content || "";

  // later runs fn after ms, waiting at most as long as setTimeout can: a
  // time Borte gave that lies further ahead, as a clock far behind Borte's
  // sees it, would else run fn at once, and a page that loads anew at that
  // time would load again and again.
  const later = (fn, ms) => setTimeout(fn, Math.min(Math.max(ms, 0), 2147483647));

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

  // The menu folded to its icons or open, kept the same way in a cookie of
  // these pages alone. The style sheet moves the page with it.
  for (const b of document.querySelectorAll("[data-rail-fold]")) {
    b.addEventListener("click", () => {
      const fold = root.dataset.rail !== "folded";
      if (fold) {
        root.dataset.rail = "folded";
        document.cookie = "__Host-borte-rail=folded; Path=/; Secure; SameSite=Strict; Max-Age=31536000";
      } else {
        delete root.dataset.rail;
        document.cookie = "__Host-borte-rail=; Path=/; Secure; SameSite=Strict; Max-Age=0";
      }
      const say = fold ? "Open the menu" : "Fold the menu";
      b.setAttribute("aria-expanded", String(!fold));
      b.setAttribute("aria-label", say);
      b.title = say;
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
  const weekday = new Intl.DateTimeFormat(undefined, { weekday: "short" });
  const shortly = (d) => (near(d) ? shortWeekday.format(d) : shortDay(d));
  const fully = (d) => (near(d) ? longWeekday.format(d) : `${longDay(d)}, ${clock.format(d)}`);
  const hours = new Intl.DateTimeFormat(undefined, { hour: "2-digit", minute: "2-digit", hourCycle: "h23" });
  // A day long past, such as the install's, always with its year.
  const dated = new Intl.DateTimeFormat(undefined, { day: "numeric", month: "short", year: "numeric" });
  // A time in a sentence, by its clock first: "09:12 today", "09:12
  // yesterday", or "09:12 on 9 Dec".
  const lately = (d) => {
    const today = new Date();
    const yesterday = new Date(today.getFullYear(), today.getMonth(), today.getDate() - 1);
    const day = d.toDateString() === today.toDateString() ? "today"
      : d.toDateString() === yesterday.toDateString() ? "yesterday" : `on ${shortDay(d)}`;
    return `${hours.format(d)} ${day}`;
  };
  // localize says each time under root in the reader's zone, as its
  // data-local asks.
  const localize = (root) => {
    for (const t of root.querySelectorAll("time[data-local]")) {
      const d = new Date(t.dateTime);
      if (Number.isNaN(d.getTime())) continue;
      if (t.dataset.local === "short") {
        t.textContent = shortly(d);
        t.title = when.format(d);
      } else if (t.dataset.local === "day") {
        t.textContent = near(d) ? weekday.format(d) : shortDay(d);
        t.title = when.format(d);
      } else if (t.dataset.local === "ended") {
        t.title = `Ended ${when.format(d)}`;
      } else if (t.dataset.local === "clock") {
        t.textContent = hours.format(d);
        t.title = when.format(d);
      } else if (t.dataset.local === "soon") {
        // A time today by the clock alone, "19:12"; another by its weekday.
        t.textContent = d.toDateString() === new Date().toDateString() ? hours.format(d) : shortWeekday.format(d);
        t.title = when.format(d);
      } else if (t.dataset.local === "date") {
        t.textContent = longDay(d);
        t.title = when.format(d);
      } else if (t.dataset.local === "dated") {
        t.textContent = dated.format(d);
        t.title = when.format(d);
      } else if (t.dataset.local === "lately") {
        t.textContent = lately(d);
        t.title = when.format(d);
      } else if (t.dataset.local === "on") {
        // "today", "yesterday", or "9 Dec".
        const today = new Date();
        const yesterday = new Date(today.getFullYear(), today.getMonth(), today.getDate() - 1);
        t.textContent = d.toDateString() === today.toDateString() ? "today"
          : d.toDateString() === yesterday.toDateString() ? "yesterday" : shortDay(d);
        t.title = when.format(d);
      } else if (t.dataset.local === "at") {
        // "today at 08:51", "yesterday at 08:51", or "9 Dec at 08:51".
        const today = new Date();
        const yesterday = new Date(today.getFullYear(), today.getMonth(), today.getDate() - 1);
        const day = d.toDateString() === today.toDateString() ? "today"
          : d.toDateString() === yesterday.toDateString() ? "yesterday" : shortDay(d);
        t.textContent = `${day} at ${hours.format(d)}`;
        t.title = when.format(d);
      } else {
        t.textContent = when.format(d);
      }
    }
  };
  localize(document);

  // The audit log: its records grouped again by the reader's own days, and
  // how long ago the chain was checked.
  const log = document.querySelector("[data-log]");
  const events = log ? [...log.querySelectorAll(".event")] : [];
  const at = events.map((e) => new Date(e.querySelector("time")?.dateTime ?? ""));
  if (events.length && at.every((d) => !Number.isNaN(d.getTime()))) {
    const start = (d) => new Date(d.getFullYear(), d.getMonth(), d.getDate()).getTime();
    const today = new Date();
    const yesterday = new Date(today.getFullYear(), today.getMonth(), today.getDate() - 1);
    const named = new Intl.DateTimeFormat(undefined, { weekday: "long", day: "numeric", month: "long" });
    const namedYear = new Intl.DateTimeFormat(undefined, { weekday: "long", day: "numeric", month: "long", year: "numeric" });
    const label = (d) => {
      if (start(d) === start(today)) return "Today";
      if (start(d) === start(yesterday)) return "Yesterday";
      return (d.getFullYear() === today.getFullYear() ? named : namedYear).format(d);
    };
    const days = [];
    let key = null;
    let list = null;
    events.forEach((e, i) => {
      if (start(at[i]) !== key) {
        key = start(at[i]);
        const day = document.createElement("section");
        day.className = "day";
        const name = document.createElement("h2");
        name.className = "eyebrow";
        name.textContent = label(at[i]);
        list = document.createElement("ol");
        list.className = "card events";
        day.append(name, list);
        days.push(day);
      }
      list.append(e);
    });
    log.replaceChildren(...days);
    // The record a link names, now that it has moved.
    if (location.hash) document.getElementById(location.hash.slice(1))?.scrollIntoView();
  }
  const checked = document.querySelector("[data-checked]");
  if (checked) {
    const since = new Intl.RelativeTimeFormat(undefined, { numeric: "auto" });
    const loaded = Date.now();
    setInterval(() => {
      const m = Math.floor((Date.now() - loaded) / 6e4);
      checked.textContent = m < 1 ? "just now" : m < 60 ? since.format(-m, "minute") : since.format(-Math.floor(m / 60), "hour");
    }, 15e3);
  }

  // Who can reach what: lines from the chosen person, through the lock on
  // the one door, to each place they reach, and a lock on each place behind
  // their code. Pointing at a person, focusing them or tapping them chooses
  // them.
  const reach = document.querySelector("[data-reach-map]");
  if (reach) {
    const svg = reach.querySelector(".reach-lines");
    const whos = [...reach.querySelectorAll(".who")];
    const places = [...reach.querySelectorAll(".place")];
    const sayLine = reach.querySelector(".reach-say > span");
    // The lines are SVG, made in the namespace of the drawing they go in.
    const ns = svg.namespaceURI;
    const draw = (animate) => {
      const chosen = whos.find((w) => w.getAttribute("aria-pressed") === "true");
      if (!chosen) return;
      const reached = new Set((chosen.dataset.reaches || "").split(" ").filter(Boolean));
      const locked = new Set((chosen.dataset.locked || "").split(" ").filter(Boolean));
      const until = Number(chosen.dataset.until || 0);
      const end = until > 0 ? new Date(until * 1000) : null;
      for (const p of places) {
        p.classList.toggle("is-reached", reached.has(p.dataset.place));
        p.querySelector("[data-lock]").hidden = !locked.has(p.dataset.place);
        const u = p.querySelector(".until");
        u.textContent = end ? `Until ${shortly(end)}` : "No end";
        u.classList.toggle("no-end", !end);
      }
      sayLine.textContent = end ? `${chosen.dataset.say}, until ${fully(end)}.` : chosen.dataset.say;
      svg.replaceChildren();
      if (getComputedStyle(svg).display === "none") return;
      const box = reach.getBoundingClientRect();
      const door = reach.querySelector(".door-frame").getBoundingClientRect();
      const from = chosen.getBoundingClientRect();
      const sx = from.right - box.left;
      const sy = from.top + from.height / 2 - box.top;
      // Every line passes through the lock, in the middle of the door.
      const gx = door.left + door.width / 2 - box.left;
      const gy = door.top + door.height / 2 - box.top;
      for (const p of places) {
        if (!reached.has(p.dataset.place)) continue;
        const r = p.getBoundingClientRect();
        const ex = r.left - box.left;
        const ey = r.top + r.height / 2 - box.top;
        const k = (gx - sx) * 0.55;
        const m = (ex - gx) * 0.55;
        const path = document.createElementNS(ns, "path");
        path.setAttribute("d", `M${sx} ${sy} C${sx + k} ${sy} ${gx - k} ${gy} ${gx} ${gy} C${gx + m} ${gy} ${ex - m} ${ey} ${ex} ${ey}`);
        svg.append(path);
        for (const [cx, cy] of [[sx, sy], [ex, ey]]) {
          const dot = document.createElementNS(ns, "circle");
          dot.setAttribute("cx", String(cx));
          dot.setAttribute("cy", String(cy));
          dot.setAttribute("r", "3.5");
          svg.append(dot);
        }
        if (animate) {
          path.style.setProperty("--len", String(Math.ceil(path.getTotalLength())));
          path.classList.add("draw");
        }
      }
    };
    for (const who of whos) {
      const choose = () => {
        if (who.getAttribute("aria-pressed") === "true") return;
        for (const w of whos) w.setAttribute("aria-pressed", String(w === who));
        draw(true);
      };
      who.addEventListener("click", choose);
      who.addEventListener("mouseenter", choose);
      who.addEventListener("focus", choose);
    }
    let again = 0;
    addEventListener("resize", () => {
      cancelAnimationFrame(again);
      again = requestAnimationFrame(() => draw(false));
    });
    // The lines wait for the fonts, which move what they join.
    document.fonts.ready.then(() => draw(true));
  }

  // sending counts the calls to the API on their way, and the passkeys being
  // asked for: a page does not load anew under one.
  let sending = 0;

  // One call to the API: JSON in and out, the session's CSRF token in its
  // header, never a redirect followed.
  async function ask(path, body) {
    const headers = { "Content-Type": "application/json" };
    if (csrf) headers["Borte-CSRF"] = csrf;
    sending++;
    try {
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
    } finally {
      sending--;
    }
  }

  // Passkeys (ADR 0011) are offered only where the browser has them; a page
  // that cannot use them says nothing of them, and the code is the one way.
  // Every value goes to Borte as base64url, as WebAuthn's own JSON writes it.
  const passkeysHere = typeof window.PublicKeyCredential === "function" && !!navigator.credentials;
  if (passkeysHere) {
    for (const el of document.querySelectorAll("[data-passkey-only]")) el.hidden = false;
  }
  // Two ways in, a passkey and the app's code, side by side: the code's
  // boxes wait in their panel, shut until "App code" is chosen. On the
  // unlock page the panel may open under the Passkey tile instead, with a
  // line of its own: "setup" for a person with no passkey yet, who types
  // the code once and then saves one, and "none" when this device offered
  // none of theirs. fold shuts the panel under root again, as a dialog does
  // each time it opens; under opens it beneath the Passkey tile.
  const folds = new Map();
  const unders = new Map();
  for (const ways of passkeysHere ? document.querySelectorAll("[data-ways]") : []) {
    const app = ways.querySelector("[data-way-app]");
    const go = ways.querySelector("[data-passkey-setup], [data-passkey-use]");
    const panel = document.getElementById(app.getAttribute("aria-controls"));
    const show = (on, why) => {
      const below = on && !!why;
      app.setAttribute("aria-expanded", String(on && !below));
      if (go.hasAttribute("data-passkey-setup")) {
        go.setAttribute("aria-expanded", String(below));
      } else if (below) {
        go.setAttribute("aria-expanded", "true");
        go.setAttribute("aria-controls", panel.id);
      } else {
        go.removeAttribute("aria-expanded");
        go.removeAttribute("aria-controls");
      }
      panel.hidden = !on;
      panel.classList.toggle("under-go", below);
      for (const say of panel.querySelectorAll("[data-way-say]")) say.hidden = say.dataset.waySay !== why;
      if (on) panel.querySelector(".code input:not(:disabled)")?.focus();
    };
    show(false);
    folds.set(ways, () => show(false));
    unders.set(ways, (why) => show(true, why));
    app.addEventListener("click", () => show(app.getAttribute("aria-expanded") !== "true"));
    if (go.hasAttribute("data-passkey-setup")) {
      go.addEventListener("click", () => show(go.getAttribute("aria-expanded") !== "true", "setup"));
    }
  }
  const fold = (root) => {
    for (const [ways, shut] of folds) if (root.contains(ways)) shut();
  };
  const under = (root, why) => {
    for (const [ways, open] of unders) if (root.contains(ways)) open(why);
  };
  const toB64 = (buf) => {
    let s = "";
    for (const b of new Uint8Array(buf)) s += String.fromCharCode(b);
    return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  };
  const fromB64 = (s) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
  const listed = (ids) => (ids || []).map((id) => ({ type: "public-key", id: fromB64(id) }));

  // Safari opens a passkey's prompt only for a call made while the tap is
  // still being handled; a request to Borte in between ends that, and the
  // first tap fails. So where a passkey's button waits, the page asks
  // Borte for its challenge beforehand, and the tap goes straight to the
  // prompt. Asking only reads at Borte, and counts and records nothing.
  //
  // A challenge lives two minutes there, five for adding a passkey, and
  // one that ends before the passkey comes back counts as a wrong try. So
  // the prompt is given what is left of it, less five seconds, and one
  // older than freshFor is left to end unused: the prompt always keeps
  // half a minute. Each challenge waiting counts against the few Borte
  // keeps for one device or session, so a page asks only when it must: a
  // page in view, as its challenge nears freshFor; a dialog when it opens,
  // since its asking counts as the admin's click; the name of an admin's
  // new passkey once typing starts; and any page after a passkey that did
  // not lead on. A tap that finds none in hand waits for the one on its
  // way, or asks, as before.
  const lifeOf = (begin) => (begin.endsWith("/add/begin") ? 300000 : 120000);
  const freshFor = (begin) => lifeOf(begin) - 35000;
  const prepared = new Map(); // by begin: { b, at } in hand, or { wait, at } on its way; at is when it was asked
  const keptReady = new Map(); // by begin: whether a page in view keeps it fresh
  const prepare = (begin) => {
    if (prepared.get(begin)?.wait) return;
    const at = Date.now();
    const wait = ask(begin, {}).then((b) => {
      if (prepared.get(begin)?.wait === wait) {
        if (b.challenge) prepared.set(begin, { b, at });
        else prepared.delete(begin);
      }
      return b;
    });
    prepared.set(begin, { wait, at });
  };
  const age = (p) => Date.now() - p.at;
  const ripe = (p, begin) => Boolean(p && !p.wait && age(p) >= 0 && age(p) < freshFor(begin));
  const freshen = () => {
    if (document.hidden) return;
    for (const [begin, inView] of keptReady) {
      const p = prepared.get(begin);
      if (inView && !p?.wait && !(ripe(p, begin) && age(p) < freshFor(begin) - 5000)) prepare(begin);
    }
  };
  let freshening = false;
  const keepReady = (begin, inView) => {
    if (!passkeysHere) return;
    keptReady.set(begin, inView);
    const p = prepared.get(begin);
    if (!p?.wait && !ripe(p, begin)) prepare(begin);
    if (inView && !freshening) {
      freshening = true;
      setInterval(freshen, 5000);
      document.addEventListener("visibilitychange", freshen);
      addEventListener("pageshow", freshen);
    }
  };
  const askAgain = (begin) => {
    if (keptReady.has(begin)) prepare(begin);
  };
  // inHand is begin's challenge, ready, at once and once; onItsWay waits
  // for the one on its way, or asks with send. Each is { b, at, late }.
  const inHand = (begin) => {
    const p = prepared.get(begin);
    if (!ripe(p, begin)) return null;
    prepared.delete(begin);
    return { ...p, late: false };
  };
  const onItsWay = async (begin, send) => {
    const p = prepared.get(begin);
    prepared.delete(begin);
    if (p?.wait) {
      const b = await p.wait;
      if (b.challenge) return { b, at: p.at, late: true };
    }
    const at = Date.now();
    return { b: await send(begin, {}), at, late: true };
  };
  const promptFor = (begin, c) => Math.max(lifeOf(begin) - (Date.now() - c.at) - 5000, 1000);
  // A browser that will not open its prompt says so at once, as Safari
  // does for a call it does not count as the tap's: only a late one can
  // be. A person takes longer to put a prompt away. The first such answer
  // asks for the tap again, with a challenge in hand by then; a second in
  // a row is taken as a prompt put away, as before.
  const sayTurnedDown = "The passkey prompt did not open. Try again.";
  let declines = 0;
  const turnedDown = (e, c, since) => {
    declines = c.late && e?.name === "NotAllowedError" && Date.now() - since < 1000 ? declines + 1 : 0;
    return declines === 1;
  };

  // A prompt put away and a device with none of the person's passkeys
  // come back from the browser alike, on purpose, so no page can learn
  // which passkeys a device holds. To tell them apart on the unlock page,
  // the browser remembers there, by their IDs, the person's passkeys it
  // has used or saved itself on this device: a passkey from another
  // device, as through a phone's QR code, is not remembered. Only the IDs
  // Borte still lists stay, at most ten, and nothing of it leaves the
  // browser. idsListed is the person's passkeys as the last challenge
  // listed them.
  const hereKey = "borte-passkeys-here";
  const keptHere = () => {
    try {
      const ids = JSON.parse(localStorage.getItem(hereKey) || "[]");
      return Array.isArray(ids) ? ids : [];
    } catch {
      return [];
    }
  };
  const keepHere = (ids) => {
    try {
      if (ids.length) localStorage.setItem(hereKey, JSON.stringify(ids.slice(-10)));
      else localStorage.removeItem(hereKey);
    } catch {
      // A browser that keeps nothing says "No passkey on this phone yet?".
    }
  };
  const rememberHere = (id) => keepHere([...keptHere().filter((kept) => kept !== id), id]);
  const holdsOneOf = (ids) => {
    const here = keptHere().filter((id) => ids.includes(id));
    keepHere(here);
    return here.length > 0;
  };
  let idsListed = [];

  // passkeyFor asks Borte at begin for a challenge, and the browser for
  // one of the passkeys Borte lists, checking the holder's fingerprint,
  // face or PIN. It returns what to send Borte as { body }, Borte's answer
  // as { refused } when it gave no challenge or the prompt did not open,
  // or null when the prompt was cancelled: then nothing is sent and
  // nothing counts.
  async function passkeyFor(begin) {
    sending++;
    try {
      const p = await passkeyGot(begin);
      if (!p?.body) askAgain(begin);
      return p;
    } finally {
      sending--;
    }
  }
  async function passkeyGot(begin) {
    const c = inHand(begin) || (await onItsWay(begin, ask));
    if (!c.b.challenge) return { refused: c.b };
    idsListed = c.b.ids || [];
    const since = Date.now();
    let got;
    try {
      got = await navigator.credentials.get({
        publicKey: {
          challenge: fromB64(c.b.challenge), rpId: location.hostname, allowCredentials: listed(c.b.ids),
          userVerification: "required", timeout: promptFor(begin, c),
        },
      });
    } catch (e) {
      return turnedDown(e, c, since) ? { refused: { status: 0, say: sayTurnedDown } } : null;
    }
    declines = 0;
    if (!got) return null;
    const r = got.response;
    return {
      body: {
        id: toB64(got.rawId), client: toB64(r.clientDataJSON), auth: toB64(r.authenticatorData),
        signature: toB64(r.signature), handle: r.userHandle ? toB64(r.userHandle) : "",
      },
      local: got.authenticatorAttachment === "platform",
    };
  }

  // usePasskey uses a passkey for a challenge from begin, and sends it to
  // path: Borte's answer, or null when the prompt was cancelled. used, if
  // given, hears the ID of a passkey of the device's own that was used.
  async function usePasskey(begin, path, used) {
    const p = await passkeyFor(begin);
    if (!p) return null;
    if (p.refused) return p.refused;
    if (p.local) used?.(p.body.id);
    const r = await ask(path, p.body);
    if (r.status !== 200) askAgain(begin);
    return r;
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
      ends.textContent = `Signs out in ${left} min`;
    };
    tick();
    setInterval(tick, 15000);
  }

  // Pages that keep up with the gate. The unlock page and the admin pages
  // carry their state, a digest of what they show, and check it every 15
  // seconds while in view, every 2 while an order for the certificate or the
  // question for its record runs, every 5 on the page that watches a device,
  // and at once on coming back. A check asked for while one runs follows it,
  // since the answer on its way may be from before. A page whose state
  // changed loads anew once no dialog or question is open, nothing typed
  // would be lost and nothing is on its way to Borte. Borte counts neither
  // a check nor a page loaded by itself as a click, so a session still ends
  // when its admin is idle.
  const liveState = document.querySelector('meta[name="borte-live"]')?.content;
  if (liveState) {
    const every = document.querySelector("[data-running]") ? 2000 : document.querySelector("[data-watch]") ? 5000 : 15000;
    const changedFields = () => [...document.querySelectorAll("input, textarea, select")].some((f) => {
      if (f.type === "checkbox" || f.type === "radio") return f.checked !== f.defaultChecked;
      if (f.tagName === "SELECT") return [...f.options].some((o) => o.selected !== o.defaultSelected);
      return f.value !== f.defaultValue;
    });
    const quiet = () => sending === 0 && !changedFields() &&
      !document.querySelector(".scrim:not([hidden]), .lock-ask:not([hidden])") && shell?.dataset.menu !== "open";
    let stale = false;
    let looking = false;
    let again = false;
    const look = async () => {
      if (document.hidden) return;
      if (looking) {
        again = true;
        return;
      }
      if (!stale) {
        again = false;
        looking = true;
        let res;
        try {
          res = await fetch(location.pathname + location.search, {
            headers: { "Borte-Live": "1" }, credentials: "same-origin", cache: "no-store", redirect: "manual",
          });
          // The way to the sign-in page, or no page here any more: loading
          // anew shows which.
          if (res.type === "opaqueredirect" || res.status === 404) stale = true;
          else if (res.ok) stale = (await res.json()).live !== liveState;
        } catch {
          // Borte did not answer, as when the tunnel is down: try again.
        } finally {
          looking = false;
        }
      }
      if (stale) {
        if (quiet()) location.reload();
      } else if (again) look();
    };
    setInterval(look, every);
    document.addEventListener("visibilitychange", look);
    addEventListener("pageshow", (e) => {
      if (e.persisted) look();
    });
  }

  // Renew now, on each certificate's card, and the record somebody writes by
  // hand: to show it, and to look for it. Once Borte has started, or says why
  // it may not start at all, the page loads anew to show it. Asked too soon,
  // it says until when and loads anew then. A button off until a time loads
  // the page anew at that time; a clock ahead of Borte's waits a while rather
  // than asking every second.
  const renewals = { places: "/api/certificate/places/renew", record: "/api/certificate/record" };
  for (const renew of document.querySelectorAll("[data-renew]")) {
    const said = renew.closest(".cert").querySelector("[data-renew-say]");
    const path = renewals[renew.dataset.renew] || "/api/certificate/renew";
    const at = (t) => later(() => location.reload(), t > Date.now() ? t - Date.now() + 1000 : 15000);
    if (renew.dataset.from) at(Number(renew.dataset.from) * 1000);
    renew.addEventListener("click", async () => {
      renew.disabled = true;
      const r = await ask(path);
      if (moveOn(r)) return;
      if (r.status === 200 || (r.status === 409 && !r.until)) {
        location.reload();
        return;
      }
      said.querySelector("span").textContent = r.say || "Borte could not do that. Try again.";
      said.hidden = false;
      if (r.until) at(r.until * 1000);
      else renew.disabled = false;
    });
  }

  // Copy, beside each part of a record. A browser that does not let the page
  // copy has it selected instead, so one key or a long press does.
  for (const b of document.querySelectorAll("[data-copies]")) {
    const what = b.parentElement.querySelector("[data-copied]");
    const word = b.firstElementChild;
    let timer = 0;
    b.addEventListener("click", async () => {
      clearTimeout(timer);
      try {
        await navigator.clipboard.writeText(what.textContent);
        word.textContent = "Copied";
      } catch {
        getSelection().selectAllChildren(what);
        word.textContent = "Selected";
      }
      timer = setTimeout(() => { word.textContent = "Copy"; }, 3000);
    });
  }

  // Ask the app, on the page that says why a device does not connect. The
  // page loads anew to show what Borte heard; a question it could not ask
  // says why beside the place.
  for (const b of document.querySelectorAll("[data-ask-app]")) {
    b.addEventListener("click", async () => {
      const said = b.closest("li").querySelector("[data-ask-say]");
      const words = b.firstChild;
      const label = words.data;
      said.hidden = true;
      b.disabled = true;
      words.data = "Asking…";
      const r = await ask("/api/places/ask", { id: b.dataset.askApp });
      if (moveOn(r)) return;
      if (r.status === 200) {
        location.reload();
        return;
      }
      said.textContent = r.say || "Borte could not do that. Try again.";
      said.hidden = false;
      words.data = label;
      b.disabled = false;
    });
  }

  for (const b of document.querySelectorAll("[data-sign-out]")) {
    b.addEventListener("click", async () => {
      b.disabled = true;
      const r = await ask("/api/sign-out");
      location.assign(r.next || "/sign-in");
    });
  }

  // A refused change says why under the field it is about, and marks it. The
  // focus goes there unless the person has moved on and it should stay.
  // run is a command for root, on a line of its own under the text.
  const sayUnder = (form, field, text, stay, run) => {
    for (const s of form.querySelectorAll("[data-say-for]")) {
      if (s.dataset.sayFor !== field) continue;
      s.querySelector("span").textContent = text;
      s.hidden = false;
    }
    for (const s of form.querySelectorAll("[data-run-for]")) {
      if (s.dataset.runFor !== field) continue;
      s.textContent = run || "";
      s.hidden = !run;
    }
    const input = field ? form.elements.namedItem(field) : null;
    if (input) {
      (input.closest(".suffixed") || input).classList.add("is-bad");
      if (!stay) input.focus();
    }
  };
  const unsay = (form, field) => {
    for (const s of form.querySelectorAll("[data-say-for]")) {
      if (field === undefined || s.dataset.sayFor === field || s.dataset.sayFor === "") s.hidden = true;
    }
    for (const s of form.querySelectorAll("[data-run-for]")) {
      if (field !== undefined && s.dataset.runFor !== field) continue;
      s.textContent = "";
      s.hidden = true;
    }
    for (const i of form.querySelectorAll(".input")) {
      const name = i.matches(".suffixed") ? i.querySelector("input").name : i.name;
      if (field === undefined || name === field) i.classList.remove("is-bad");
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
  // focus goes back to the button that opened it, and closed() is told.
  const dialogOf = (scrim, closed) => {
    let back = null;
    const focusable = () => [...scrim.querySelectorAll("button, input, select, textarea, a[href]")]
      .filter((el) => !el.disabled && !el.closest("[hidden]"));
    const close = () => {
      scrim.hidden = true;
      back?.focus();
      closed?.();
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

  // A passkey's Remove asks first, in its own row: the row gives way to the
  // question, and Keep brings the row back. For a click on the question's
  // Remove it returns that button; for any other click, null.
  const passkeyAsked = (e) => {
    const asking = e.target.closest("[data-passkey-remove]");
    if (asking) {
      const row = asking.closest("li");
      row.hidden = true;
      row.nextElementSibling.hidden = false;
      row.nextElementSibling.querySelector("[data-passkey-keep]").focus();
      return null;
    }
    const keep = e.target.closest("[data-passkey-keep]");
    if (keep) {
      const q = keep.closest("li");
      q.hidden = true;
      q.previousElementSibling.hidden = false;
      q.previousElementSibling.querySelector("[data-passkey-remove]").focus();
      return null;
    }
    return e.target.closest("[data-passkey-gone]");
  };

  // A fingerprint in el, where a line may break after each colon.
  const fingerprintIn = (el, id) => el.replaceChildren(
    ...id.split(":").flatMap((pair, i) => (i ? [":", document.createElement("wbr"), pair] : [pair])));

  // Places: add one with the form.
  const addPlace = document.querySelector("form[data-add-place]");
  if (addPlace) {
    const go = addPlace.querySelector("button[type=submit]");
    const typed = (name) => addPlace.elements.namedItem(name)?.value.trim() ?? "";
    // "Borte opens it" or "Direct": each asks for its own fields.
    const direct = () => typed("how") === "direct";
    addPlace.addEventListener("input", (e) => unsay(addPlace, e.target.name));
    // The icon follows Borte's guess until the admin picks one: the globe for
    // a place Borte opens, or the address typed, by its TCP ports.
    const guesses = JSON.parse(addPlace.dataset.guesses || "{}");
    const guess = (where) => {
      const at = where.lastIndexOf(":");
      if (at < 0 || /\/udp$/i.test(where)) return "i-places";
      const ports = where.slice(at + 1).split(",").map((p) => p.trim()).sort((a, b) => a - b).join(",");
      return Object.hasOwn(guesses, ports) ? guesses[ports] : "i-places";
    };
    let picked = false;
    const follow = () => {
      if (picked) return;
      const r = addPlace.querySelector('input[name="icon"][value="' + (direct() ? guess(typed("where")) : "i-globe") + '"]');
      if (r) r.checked = true;
    };
    // A web place's name in the browser follows the name people will see until
    // the admin types one: small letters, digits and single hyphens.
    const label = addPlace.elements.namedItem("label");
    const plain = { ə: "e", ı: "i", ß: "ss", æ: "ae", œ: "oe", ø: "o", đ: "d", ð: "d", ł: "l", þ: "th" };
    const suggest = (name) => name.toLowerCase().normalize("NFD").replace(/\p{M}/gu, "").replace(/[^a-z0-9]/gu, (c) => plain[c] ?? "-")
      .replace(/-+/g, "-").replace(/^-/, "").slice(0, label.maxLength).replace(/-$/, "");
    let named = false;
    // An HTTPS app's certificate is shown before the admin decides: a
    // public one by its name, any other with what it says of itself and
    // "Trust this certificate". shown is the one on the page, by its ID; what
    // is typed after it was looked at takes it away.
    const own = addPlace.querySelector("[data-cert-own]");
    const known = addPlace.querySelector("[data-cert-public]");
    const looking = addPlace.querySelector("[data-cert-looking]");
    const trust = addPlace.elements.namedItem("trust");
    const secure = () => !direct() && /^https:/i.test(typed("app"));
    let shown = null;
    let looks = 0;
    let onWay = null;
    const forget = () => {
      looks += 1;
      shown = onWay = null;
      if (!own) return;
      own.hidden = known.hidden = looking.hidden = true;
      trust.checked = false;
    };
    const present = (c) => {
      forget();
      shown = c;
      (c.public ? known : own).hidden = false;
      (c.public ? known : own).querySelector("[data-cert-for]").textContent = c.for || "It does not say";
      if (c.public) return;
      own.querySelector("[data-cert-by]").textContent = c.by || "Itself";
      own.querySelector("[data-cert-ends]").textContent = c.ended ? "Ended on" : "Valid until";
      own.querySelector("[data-cert-until]").textContent = dated.format(new Date(c.until));
      fingerprintIn(own.querySelector("[data-cert-sha]"), c.id);
    };
    // look asks Borte to look at the app once both fields are typed, or waits
    // for the look already on its way.
    const look = () => {
      if (shown || !secure() || !typed("label")) return Promise.resolve();
      if (onWay) return onWay;
      forget();
      const mine = looks;
      looking.hidden = false;
      onWay = (async () => {
        const r = await ask("/api/places/look", { label: typed("label"), app: typed("app") });
        if (mine !== looks) return;
        onWay = null;
        looking.hidden = true;
        if (moveOn(r)) return;
        if (r.cert) present(r.cert);
        else sayUnder(addPlace, r.field || "", r.say || "Borte could not look at the app's certificate.", true, r.run);
        tell();
      })();
      return onWay;
    };
    // One sentence says what will happen once both are typed.
    const webSay = addPlace.querySelector("[data-web-say]");
    const tell = () => {
      if (!webSay) return;
      const name = typed("label").toLowerCase();
      const app = typed("app").replace(/\/$/, "");
      webSay.hidden = direct() || !/^[a-z0-9]([a-z0-9-]*[a-z0-9])?$/.test(name) || !/^https?:\/\/[^\s/]+$/i.test(app) || (secure() && !shown);
      webSay.querySelector("[data-web-held]").hidden = !shown || shown.public;
      webSay.querySelector("[data-web-label]").textContent = name;
      webSay.querySelector("[data-web-app]").textContent = app;
    };
    const show = () => {
      for (const f of addPlace.querySelectorAll("[data-way]")) f.hidden = (f.dataset.way === "direct") !== direct();
      tell();
    };
    addPlace.addEventListener("change", (e) => {
      if (e.target.name === "icon") picked = true;
      if (e.target.name === "how") {
        unsay(addPlace);
        forget();
        show();
        follow();
      }
      if (e.target.name === "trust") unsay(addPlace, "cert");
      if (["label", "app", "name", "how"].includes(e.target.name)) look();
    });
    addPlace.addEventListener("input", (e) => {
      if (e.target.name === "where") follow();
      if (e.target.name === "label") named = label.value !== "";
      if (e.target.name === "name" && label && !named) label.value = suggest(e.target.value);
      // The app may show another certificate at another name.
      if (["label", "app"].includes(e.target.name) || e.target.name === "name" && !named) forget();
      tell();
    });
    // A browser that brings the page back may bring back what was chosen too.
    show();
    addPlace.addEventListener("submit", async (e) => {
      e.preventDefault();
      if (go.disabled) return;
      unsay(addPlace);
      const place = { name: typed("name"), icon: addPlace.elements.namedItem("icon").value, how: typed("how") };
      if (!place.name) return sayUnder(addPlace, "name", "Give the place a name people know.");
      if (direct()) {
        place.where = typed("where");
        if (!place.where) return sayUnder(addPlace, "where", "Type where the place is, as 10.20.1.20:445.");
      } else {
        place.label = typed("label");
        place.app = typed("app");
        if (!place.label) return sayUnder(addPlace, "label", "Give it a name in the browser, as wiki.");
        if (!place.app) return sayUnder(addPlace, "app", "Type where the app is: its address, and its port if it is not 80.");
        if (secure()) {
          // This press shows the certificate, and the next one adds the place.
          if (!shown) {
            go.disabled = true;
            await look();
            go.disabled = false;
            if (shown) (shown.public ? go : trust).focus();
            return;
          }
          if (!shown.public && !trust.checked) {
            trust.focus();
            return sayUnder(addPlace, "cert", "Compare the certificate, then tick \"Trust this certificate\".");
          }
          place.cert = shown.id;
        }
      }
      go.disabled = true;
      const r = await ask("/api/places", place);
      if (moveOn(r)) return;
      go.disabled = false;
      if (r.cert) present(r.cert);
      sayUnder(addPlace, r.cert?.public ? "" : r.field || "", r.say || "Borte could not add that place.", false, r.run);
      // What was refused will not happen, so the sentence waits for a change.
      if (webSay) webSay.hidden = true;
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

  // Places: look at a stopped place's certificate, then trust it or keep the
  // place stopped. The dialog opens with what its card holds, and Borte looks
  // at the app at once: only what it shows now can be trusted. An app that
  // shows the trusted certificate again may be opened again.
  const changed = document.querySelector('[data-dialog="changed"]');
  if (changed) {
    let looks = 0;
    const dialog = dialogOf(changed, () => { looks += 1; });
    const part = (name) => changed.querySelector(`[data-${name}]`);
    const go = part("confirm");
    const said = part("say");
    const hint = part("fresh");
    const looking = part("looking");
    let id = "";
    let held = null;
    let now = null;
    const tell = (say) => {
      said.querySelector("span").textContent = say;
      said.hidden = !say;
    };
    const draw = (box, c) => {
      const print = box.querySelector(".fingerprint");
      print.hidden = c.public;
      fingerprintIn(print, c.public ? "" : c.id);
      box.querySelector(".faint").textContent = c.public ? `A public certificate, for ${c.for}`
        : `${c.for ? `For ${c.for}` : "It names nothing"}, ${c.ended ? "ended" : "until"} ${dated.format(new Date(c.until))}`;
    };
    // present draws the certificate the app shows, since a time or now.
    const present = (c, since) => {
      now = c;
      const back = c.id === held.id;
      for (const el of changed.querySelectorAll("[data-if]")) el.hidden = (el.dataset.if === "back") !== back;
      part("since").textContent = since ? `Shown since ${lately(since)}` : "Shown now";
      draw(part("cert-now"), c);
    };
    for (const b of document.querySelectorAll("[data-look-again]")) {
      b.addEventListener("click", async () => {
        const c = JSON.parse(b.dataset.changed);
        const since = new Date(c.stopped);
        id = b.dataset.lookAgain;
        held = c.held;
        for (const n of changed.querySelectorAll("[data-name]")) n.textContent = b.dataset.name;
        part("stopped").textContent = lately(since);
        part("trusted").textContent = longDay(new Date(c.trusted));
        draw(part("cert-held"), held);
        present(c.shown, since);
        tell("");
        hint.hidden = isFresh();
        go.disabled = true;
        looking.hidden = false;
        dialog.open(b, part("cancel"));
        looks += 1;
        const mine = looks;
        const r = await ask("/api/places/look/again", { id });
        if (mine !== looks || moveOn(r)) return;
        looking.hidden = true;
        if (!r.cert) return refused(r);
        if (r.cert.id !== now.id) present(r.cert);
        go.disabled = false;
      });
    }
    // Opened again or gone by now, the page shows it as it is.
    const refused = (r) => {
      if (r.status === 404 || (r.status === 409 && !r.cert)) return location.assign("/places");
      tell(r.say || "Borte could not do that. Try again.");
    };
    go.addEventListener("click", async () => {
      go.disabled = true;
      tell("");
      const r = await change("/api/places/trust", { id, cert: now.id }, go);
      if (moveOn(r)) return;
      go.disabled = false;
      hint.hidden = isFresh();
      if (r.cancelled) return go.focus();
      if (r.cert) present(r.cert);
      refused(r);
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

  // Six boxes that take a typed, pasted or filled-in code, a digit in each,
  // and call whole() once the sixth digit is in.
  // qrDraw draws a QR code's rows, dark modules as 1, into an svg of one
  // white rect and one path, with the four-module quiet zone around it.
  const qrDraw = (svg, rows) => {
    const size = rows.length + 8;
    svg.setAttribute("viewBox", `0 0 ${size} ${size}`);
    const paper = svg.querySelector("rect");
    paper.setAttribute("width", String(size));
    paper.setAttribute("height", String(size));
    const runs = [];
    rows.forEach((row, y) => {
      for (const m of row.matchAll(/1+/g)) runs.push(`M${m.index + 4} ${y + 4}h${m[0].length}v1h-${m[0].length}z`);
    });
    svg.querySelector("path").setAttribute("d", runs.join(""));
  };

  const codeBoxes = (boxes, whole) => {
    const digits = () => boxes.map((b) => b.value).join("");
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
        if (/^[0-9]{6}$/.test(digits())) whole();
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
    const empty = () => {
      for (const b of boxes) b.value = "";
    };
    const enable = (on) => {
      for (const b of boxes) b.disabled = !on;
    };
    return { digits, empty, enable };
  };

  // A change that widens what a device reaches needs a code typed within
  // the last ten minutes. Borte answers 403 with "fresh" until there is
  // one; the confirm dialog takes it, and the change is sent once more.
  const page = document.querySelector("[data-fresh-until]");
  const isFresh = () => Boolean(page) && Date.now() / 1000 < Number(page.dataset.freshUntil || 0);
  let confirmFresh = async () => false;
  const freshScrim = document.querySelector('[data-dialog="fresh"]');
  if (freshScrim) {
    let done = null;
    const finish = (ok) => {
      const d = done;
      done = null;
      d?.(ok);
    };
    const dialog = dialogOf(freshScrim, () => finish(false));
    const f = freshScrim.querySelector("form");
    const text = freshScrim.querySelector("[data-text]");
    const said = freshScrim.querySelector("[data-say]");
    const go = f.querySelector("button[type=submit]");
    const boxes = [...f.querySelectorAll(".code input")];
    const code = codeBoxes(boxes, () => f.requestSubmit());
    let busy = false;
    const tell = (say) => {
      said.querySelector("span").textContent = say;
      said.hidden = !say;
    };
    // A passkey, where the admin keeps one and the browser has them, is
    // offered first and counts as a fresh code (ADR 0011).
    const byPasskey = passkeysHere ? f.querySelector("[data-passkey-use]") : null;
    const hold = (on) => {
      busy = on;
      go.disabled = on;
      if (byPasskey) byPasskey.disabled = on;
    };
    confirmFresh = (say, from) => new Promise((resolve) => {
      done = resolve;
      text.textContent = say;
      tell("");
      code.empty();
      fold(f);
      dialog.open(from, byPasskey && !byPasskey.disabled ? byPasskey : boxes.find((b) => !b.disabled));
      if (byPasskey) keepReady("/api/passkeys/use/begin", false);
    });
    // settle shows Borte's answer to a code or a passkey.
    const settle = (r, otherwise) => {
      hold(false);
      if (r.status === 200) {
        if (page && r.fresh_until) page.dataset.freshUntil = String(r.fresh_until);
        finish(true);
        dialog.close();
        return;
      }
      if (moveOn(r)) return;
      code.empty();
      tell(r.say || otherwise);
      if (r.until) {
        // Closed until a time: everything waits, then opens on its own.
        code.enable(false);
        hold(true);
        later(() => {
          code.enable(true);
          hold(false);
          tell("");
          if (!freshScrim.hidden) (byPasskey || boxes[0]).focus();
        }, Math.max(r.until * 1000 - Date.now(), 0) + 1000);
        return;
      }
      boxes[0].focus();
    };
    byPasskey?.addEventListener("click", async () => {
      if (busy || byPasskey.disabled) return;
      hold(true);
      tell("");
      const r = await usePasskey("/api/passkeys/use/begin", "/api/fresh/passkey");
      if (!r) {
        hold(false);
        byPasskey.focus();
        return;
      }
      settle(r, "Borte did not take that passkey.");
    });
    f.addEventListener("submit", async (e) => {
      e.preventDefault();
      if (busy || go.disabled) return;
      const typed = code.digits();
      if (!/^[0-9]{6}$/.test(typed)) {
        tell("Type the six digits your app shows now.");
        boxes[Math.min(typed.length, 5)].focus();
        return;
      }
      hold(true);
      tell("");
      settle(await ask("/api/fresh", { code: typed }), "Borte did not take that code.");
    });
  }
  // One change to the API, sent once more after a fresh code when Borte
  // asks for one. Cancelling the code answers { cancelled: true }.
  const change = async (path, body, from) => {
    const r = await ask(path, body);
    if (r.status !== 403 || !r.fresh) return r;
    if (!(await confirmFresh(r.say, from))) return { status: 0, cancelled: true };
    return ask(path, body);
  };

  // The Updates card: Check now, and the switch for the daily look, which asks
  // for a fresh code either way. The look they ask for goes on by itself, and
  // the page, loaded anew, follows it.
  for (const b of document.querySelectorAll("[data-look-now], [data-look-daily]")) {
    const said = b.closest(".cert").querySelector("[data-look-say]");
    b.addEventListener("click", async () => {
      b.disabled = true;
      said.hidden = true;
      const r = b.matches("[data-look-now]") ? await ask("/api/updates/look")
        : await change("/api/updates/daily", { daily: b.getAttribute("aria-checked") === "true" ? "off" : "on" }, b);
      if (moveOn(r)) return;
      if (r.status === 200) {
        location.reload();
        return;
      }
      b.disabled = false;
      if (r.cancelled) return;
      said.querySelector("span").textContent = r.say || "Borte could not do that. Try again.";
      said.hidden = false;
    });
  }

  // The admin's own device: a code typed here opens its places again for
  // its person's window from now (ADR 0010). A wrong code counts, as a
  // fresh code's does; closed, the boxes wait until Borte takes codes again.
  const unlockScrim = document.querySelector('[data-dialog="unlock-own"]');
  if (unlockScrim) {
    const dialog = dialogOf(unlockScrim);
    const f = unlockScrim.querySelector("form");
    const said = unlockScrim.querySelector("[data-say]");
    const go = f.querySelector("button[type=submit]");
    const boxes = [...f.querySelectorAll(".code input")];
    const code = codeBoxes(boxes, () => f.requestSubmit());
    let busy = false;
    const tell = (say) => {
      said.querySelector("span").textContent = say;
      said.hidden = !say;
    };
    const byPasskey = passkeysHere ? f.querySelector("[data-passkey-use]") : null;
    const hold = (on) => {
      busy = on;
      go.disabled = on;
      if (byPasskey) byPasskey.disabled = on;
    };
    for (const b of document.querySelectorAll("[data-unlock-own]")) {
      b.addEventListener("click", () => {
        tell("");
        code.empty();
        fold(f);
        dialog.open(b, byPasskey && !byPasskey.disabled ? byPasskey : boxes.find((x) => !x.disabled));
        if (byPasskey) keepReady("/api/passkeys/use/begin", false);
      });
    }
    // settle shows Borte's answer to a code or a passkey.
    const settle = (r, otherwise) => {
      hold(false);
      if (r.status === 200) {
        location.reload();
        return;
      }
      if (moveOn(r)) return;
      code.empty();
      tell(r.say || otherwise);
      if (r.until) {
        code.enable(false);
        hold(true);
        later(() => {
          code.enable(true);
          hold(false);
          tell("");
          if (!unlockScrim.hidden) (byPasskey || boxes[0]).focus();
        }, Math.max(r.until * 1000 - Date.now(), 0) + 1000);
        return;
      }
      boxes[0].focus();
    };
    byPasskey?.addEventListener("click", async () => {
      if (busy || byPasskey.disabled) return;
      hold(true);
      tell("");
      const r = await usePasskey("/api/passkeys/use/begin", "/api/unlock/passkey");
      if (!r) {
        hold(false);
        byPasskey.focus();
        return;
      }
      settle(r, "Borte did not take that passkey.");
    });
    f.addEventListener("submit", async (e) => {
      e.preventDefault();
      if (busy || go.disabled) return;
      const typed = code.digits();
      if (!/^[0-9]{6}$/.test(typed)) {
        tell("Type the six digits your app shows now.");
        boxes[Math.min(typed.length, 5)].focus();
        return;
      }
      hold(true);
      tell("");
      settle(await ask("/api/unlock", { code: typed }), "Borte did not take that code.");
    });
  }

  // Everyone out: the code typed in its own dialog goes with the request.
  // Once Borte has sent everyone out, this device is out of the tunnel too,
  // so the answer never comes. While it waits, the page asks every second
  // and a half whether Borte still answers at all; twice no answer within
  // two seconds, in a row, means everyone is out.
  const outScrim = document.querySelector('[data-dialog="everyone-out"]');
  if (outScrim) {
    const dialog = dialogOf(outScrim);
    const f = outScrim.querySelector("form");
    const title = outScrim.querySelector("[data-title]");
    const said = outScrim.querySelector("[data-say]");
    const waiting = outScrim.querySelector("[data-wait]");
    const gone = outScrim.querySelector("[data-gone]");
    const go = f.querySelector("button[type=submit]");
    const cancels = [...outScrim.querySelectorAll("[data-cancel]")];
    const boxes = [...f.querySelectorAll(".code input")];
    const code = codeBoxes(boxes, () => f.requestSubmit());
    let busy = false;
    const tell = (say) => {
      said.querySelector("span").textContent = say;
      said.hidden = !say;
    };
    // A passkey, used in this dialog every time, goes as a code does.
    const byPasskey = passkeysHere ? f.querySelector("[data-passkey-use]") : null;
    const hold = (on) => {
      busy = on;
      go.disabled = on;
      if (byPasskey) byPasskey.disabled = on;
      code.enable(!on);
      for (const c of cancels) c.disabled = on;
      waiting.hidden = !on;
    };
    for (const b of document.querySelectorAll("[data-everyone-out]")) {
      b.addEventListener("click", () => {
        if (!busy) {
          tell("");
          code.empty();
        }
        if (!busy) fold(f);
        dialog.open(b, byPasskey && !byPasskey.disabled ? byPasskey : boxes.find((x) => !x.disabled));
        if (byPasskey) keepReady("/api/passkeys/use/begin", false);
      });
    }
    const wait = (ms) => new Promise((done) => setTimeout(done, ms));
    // Whether Borte still answers this device, within two seconds.
    const answers = async () => {
      const stop = new AbortController();
      const late = setTimeout(() => stop.abort(), 2000);
      try {
        await fetch("/assets/borte.css", {
          method: "HEAD", credentials: "same-origin", cache: "no-store", redirect: "error", signal: stop.signal,
        });
        return true;
      } catch {
        return false;
      } finally {
        clearTimeout(late);
      }
    };
    const out = () => {
      title.textContent = "Everyone is out";
      f.hidden = true;
      gone.hidden = false;
      for (const c of cancels) c.disabled = false;
      outScrim.hidden = false;
      gone.focus();
    };
    // refused shows why Borte sent no one out; closed, everything waits,
    // then opens on its own.
    const refused = (r) => {
      hold(false);
      code.empty();
      tell(r.say || "Borte could not send everyone out.");
      if (r.until) {
        hold(true);
        waiting.hidden = true;
        for (const c of cancels) c.disabled = false;
        later(() => {
          hold(false);
          tell("");
          if (!outScrim.hidden) (byPasskey || boxes[0]).focus();
        }, Math.max(r.until * 1000 - Date.now(), 0) + 1000);
        return;
      }
      boxes[0].focus();
    };
    // sendOut sends body to path and waits for the answer, or for Borte to
    // stop answering this device.
    const sendOut = async (path, body) => {
      tell("");
      hold(true);
      let r = null;
      const sent = ask(path, body).then((answer) => { r = answer; });
      let silent = 0;
      while (!r && silent < 2) {
        await Promise.race([sent, wait(1500)]);
        if (!r) silent = (await answers()) ? 0 : silent + 1;
      }
      if (!r || r.status === 200 || (r.status === 0 && !(await answers()))) {
        out();
        return;
      }
      if (moveOn(r)) return;
      refused(r);
    };
    byPasskey?.addEventListener("click", async () => {
      if (busy || byPasskey.disabled) return;
      tell("");
      byPasskey.disabled = true;
      busy = true;
      const p = await passkeyFor("/api/passkeys/use/begin");
      busy = false;
      byPasskey.disabled = false;
      if (!p) {
        byPasskey.focus();
        return;
      }
      if (p.refused) {
        if (!moveOn(p.refused)) refused(p.refused);
        return;
      }
      await sendOut("/api/everyone-out/passkey", p.body);
    });
    f.addEventListener("submit", async (e) => {
      e.preventDefault();
      if (busy) return;
      const typed = code.digits();
      if (!/^[0-9]{6}$/.test(typed)) {
        tell("Type the six digits your app shows now.");
        boxes[Math.min(typed.length, 5)].focus();
        return;
      }
      await sendOut("/api/everyone-out", { code: typed });
    });
  }

  // What each person reaches, by place, as the page drew it, so a dialog
  // can say beforehand that a change will ask for a code. Borte decides,
  // device by device, as ADR 0007 says: this is only the hint.
  const words = (s) => (s || "").split(" ").filter(Boolean);
  const shownGroups = new Map([...document.querySelectorAll("[data-group]")].map((g) => [g.dataset.group, {
    places: words(g.dataset.places), open: words(g.dataset.open), window: Number(g.dataset.window || 0),
  }]));
  const persons = new Map([...document.querySelectorAll("[data-person]")].map((p) => [p.dataset.person, {
    name: p.dataset.name, groups: words(p.dataset.groups), devices: Number(p.dataset.devices || 0), until: Number(p.dataset.until || 0),
  }]));
  const live = (until) => !until || until > Date.now() / 1000;
  // What a person in these groups reaches: the places, those always open,
  // and the window, the shortest among the groups that give them a place
  // needing a code (ADR 0010). over, if given, is one group as a dialog
  // changes it.
  const scopeOf = (groups, over) => {
    const of = (g) => (over && over.id === g ? over : shownGroups.get(g) || { places: [], open: [], window: 0 });
    const places = new Set(groups.flatMap((g) => of(g).places));
    const open = new Set(groups.flatMap((g) => of(g).open));
    let shortest = 0;
    for (const g of groups) {
      const c = of(g);
      if (c.places.some((p) => !open.has(p)) && (!shortest || c.window < shortest)) shortest = c.window;
    }
    return { places, open, window: shortest };
  };
  // A person who holds a device widens when they reach a place they did
  // not, reach one without a code that needed one, reach the same places
  // for longer, or stay unlocked longer each time.
  const widens = (devices, before, after) => {
    if (!devices || !live(after.until) || !after.places.size) return false;
    if (!live(before.until) || !before.places.size) return true;
    if (!after.until && before.until || after.until && before.until && after.until > before.until) return true;
    if (before.window && after.window > before.window) return true;
    return [...after.places].some((p) => !before.places.has(p)) || [...after.open].some((p) => !before.open.has(p));
  };
  const firstName = (name) => name.split(/\s+/)[0];
  const freshHint = (hint, who) => {
    hint.hidden = isFresh() || !who.length;
    if (hint.hidden) return;
    hint.querySelector("span").textContent = `Asks for a fresh code: it widens what ${who.length === 1 ? firstName(who[0]) : `${who.length} people`} reach${who.length === 1 ? "es" : ""}.`;
  };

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
      // A person's devices stay, with no one to hold them.
      const held = kind === "group" ? 0 : Number(from?.dataset.devices || 0);
      text.textContent = kind === "group" ? text.dataset.groupText : !held ? text.dataset.personText
        : `They leave every group they are in. ${held === 1 ? "Their device waits" : `Their ${held} devices wait`} on this page, reaching nothing, until you give ${held === 1 ? "it" : "them"} to someone.`;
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

  // People: setting up a person's code (ADR 0010). In person, Borte shows a
  // new key as a QR code for two minutes, and the code the person's app
  // then shows is typed here; from afar, Borte makes a setup code, shown
  // once. Showing a key and making a setup code each ask for a fresh code.
  let setUpCode = () => {};
  const setupScrim = document.querySelector('[data-dialog="code-setup"]');
  if (setupScrim) {
    let timer = 0;
    let changed = false;
    const dialog = dialogOf(setupScrim, () => {
      clearInterval(timer);
      if (changed) location.reload();
    });
    const title = setupScrim.querySelector("[data-title]");
    const modes = [...setupScrim.querySelectorAll("[data-mode]")];
    const panels = [...setupScrim.querySelectorAll("[data-panel]")];
    const person = setupScrim.querySelector('[data-panel="person"]');
    const afar = setupScrim.querySelector('[data-panel="afar"]');
    const show = person.querySelector("[data-show]");
    const shown = person.querySelector("[data-shown]");
    const svg = shown.querySelector("svg.qr-code");
    const box = shown.querySelector("[data-qr-box]");
    const gone = shown.querySelector("[data-qr-gone]");
    const time = shown.querySelector("[data-qr-time]");
    const left = shown.querySelector("[data-left]");
    const ring = shown.querySelector(".ring .left");
    const save = shown.querySelector("button[type=submit]");
    const boxes = [...shown.querySelectorAll(".code input")];
    const code = codeBoxes(boxes, () => shown.requestSubmit());
    const make = afar.querySelector("[data-make]");
    const made = afar.querySelector("[data-made]");
    const setupShow = made.querySelector("[data-setup-show]");
    const until = made.querySelector("[data-until]");
    let id = "";
    let first = "";
    const tell = (panel, say) => {
      for (const s of panel.querySelectorAll("[data-say]")) {
        s.querySelector("span").textContent = say;
        s.hidden = !say;
      }
    };
    // The key's two minutes, on the clock and the ring; at the end the code
    // is wiped and the dialog says so.
    const count = (secs) => {
      const ends = Date.now() + secs * 1000;
      const tick = () => {
        const s = Math.max(0, Math.round((ends - Date.now()) / 1000));
        left.textContent = `${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`;
        ring.style.setProperty("--gone", String(113.1 * (1 - s / secs)));
        if (s > 0) return;
        clearInterval(timer);
        qrDraw(svg, []);
        box.hidden = true;
        time.hidden = true;
        gone.hidden = false;
        save.disabled = true;
      };
      tick();
      timer = setInterval(tick, 1000);
    };
    const choose = (mode) => {
      for (const m of modes) m.setAttribute("aria-current", String(m.dataset.mode === mode));
      for (const p of panels) p.hidden = p.dataset.panel !== mode;
      title.textContent = (mode === "afar" ? title.dataset.afar : title.dataset.person).replace("{first}", first);
    };
    // Back to each panel's first step, with nothing shown.
    const reset = () => {
      clearInterval(timer);
      qrDraw(svg, []);
      code.empty();
      for (const p of panels) {
        p.querySelector("[data-start]").hidden = false;
        tell(p, "");
      }
      shown.hidden = true;
      made.hidden = true;
      for (const s of setupShow.querySelectorAll("span")) s.textContent = "";
      setupShow.removeAttribute("aria-label");
      show.disabled = false;
      make.disabled = false;
      save.disabled = false;
    };
    for (const m of modes) m.addEventListener("click", () => choose(m.dataset.mode));
    // A page that changed before the dialog opened is drawn again when it
    // closes, as is one where a code was set up or a setup code made.
    setUpCode = (who, name, from, changedBefore = false) => {
      id = who;
      first = name.split(/\s+/)[0];
      changed = changedBefore;
      reset();
      for (const n of setupScrim.querySelectorAll("[data-name]")) n.textContent = name;
      for (const n of setupScrim.querySelectorAll("[data-first]")) n.textContent = first;
      choose("person");
      dialog.open(from, show);
    };
    show.addEventListener("click", async () => {
      show.disabled = true;
      const r = await change("/api/people/code/show", { id }, show);
      show.disabled = false;
      if (r.cancelled) return;
      if (r.status !== 200 || !Array.isArray(r.qr)) {
        if (moveOn(r)) return;
        tell(person, r.say || "Borte could not show a key.");
        return;
      }
      person.querySelector("[data-start]").hidden = true;
      box.hidden = false;
      time.hidden = false;
      gone.hidden = true;
      shown.hidden = false;
      qrDraw(svg, r.qr);
      r.qr = null;
      count(r.left);
      boxes[0].focus();
    });
    shown.addEventListener("submit", async (e) => {
      e.preventDefault();
      if (save.disabled) return;
      const typed = code.digits();
      if (!/^[0-9]{6}$/.test(typed)) {
        tell(person, "Type the six digits their app shows now.");
        boxes[Math.min(typed.length, 5)].focus();
        return;
      }
      save.disabled = true;
      const r = await ask("/api/people/code/finish", { id, code: typed });
      save.disabled = false;
      if (r.status === 200) {
        changed = true;
        dialog.close();
        return;
      }
      if (moveOn(r)) return;
      code.empty();
      tell(person, r.say || "Borte could not check that code.");
      boxes[0].focus();
    });
    make.addEventListener("click", async () => {
      make.disabled = true;
      const r = await change("/api/people/code/setup", { id }, make);
      make.disabled = false;
      if (r.cancelled) return;
      if (r.status !== 200 || typeof r.setup !== "string") {
        if (moveOn(r)) return;
        tell(afar, r.say || "Borte could not make a setup code.");
        return;
      }
      // A setup code ends a key shown before it.
      clearInterval(timer);
      qrDraw(svg, []);
      code.empty();
      shown.hidden = true;
      person.querySelector("[data-start]").hidden = false;
      tell(person, "");
      changed = true;
      const [a, b] = r.setup.split(" ");
      const parts = setupShow.querySelectorAll("span");
      parts[0].textContent = a;
      parts[1].textContent = b ?? "";
      setupShow.setAttribute("aria-label", `Setup code ${a} ${b ?? ""}`.trim());
      r.setup = null;
      until.dateTime = new Date(r.until * 1000).toISOString();
      localize(made);
      afar.querySelector("[data-start]").hidden = true;
      made.hidden = false;
      made.querySelector("[data-cancel]").focus();
    });
  }

  // People: a person's code (ADR 0010). Its dialog shows what the row's own
  // template says. "Let them try now" asks for a fresh code; locking their
  // devices does not, nor does a reset, which asks first in its own dialog.
  const codeScrim = document.querySelector('[data-dialog="code"]');
  const resetScrim = document.querySelector('[data-dialog="code-reset"]');
  if (codeScrim && resetScrim) {
    const dialog = dialogOf(codeScrim);
    const named = codeScrim.querySelector("[data-name]");
    const shown = codeScrim.querySelector("[data-code-body]");
    const said = codeScrim.querySelector("[data-say]");
    const reset = codeScrim.querySelector("[data-code-reset]");
    const lock = codeScrim.querySelector("[data-code-lock]");
    const done = codeScrim.querySelector("[data-cancel]");
    const setUp = codeScrim.querySelector("[data-code-setup]");
    const asking = dialogOf(resetScrim);
    const title = resetScrim.querySelector("[data-title]");
    const text = resetScrim.querySelector("[data-text]");
    const resetSaid = resetScrim.querySelector("[data-say]");
    const yes = resetScrim.querySelector("[data-confirm]");
    const no = resetScrim.querySelector("[data-cancel]");
    let id = "";
    let opener = null;
    const tell = (where, say) => {
      where.querySelector("span").textContent = say;
      where.hidden = !say;
    };
    // act sends one change about the person; done, the page shows it.
    const act = async (path, button, where) => {
      button.disabled = true;
      const r = await change(path, { id }, button);
      button.disabled = false;
      if (r.cancelled) return;
      if (r.status === 200 || r.status === 404) {
        location.reload();
        return;
      }
      if (moveOn(r)) return;
      tell(where, r.say || "Borte could not do that.");
    };
    for (const b of document.querySelectorAll("[data-code-person]")) {
      b.addEventListener("click", () => {
        id = b.dataset.codePerson;
        opener = b;
        named.textContent = b.dataset.name;
        const facts = document.querySelector(`template[data-code-of="${CSS.escape(id)}"]`);
        shown.replaceChildren(facts ? facts.content.cloneNode(true) : "");
        localize(shown);
        const tryNow = shown.querySelector("[data-code-try]");
        tryNow?.addEventListener("click", () => act("/api/people/code/wait", tryNow, said));
        reset.textContent = b.dataset.reset;
        reset.hidden = !b.dataset.reset;
        lock.querySelector("span").textContent = b.dataset.lock;
        lock.hidden = !b.dataset.lock;
        setUp.hidden = b.dataset.setup !== "1";
        done.classList.toggle("secondary", !setUp.hidden);
        tell(said, "");
        dialog.open(b, done);
      });
    }
    lock.addEventListener("click", () => act("/api/people/lock", lock, said));
    // A person's passkeys (ADR 0011): removing one asks first, in its own
    // row, and needs no fresh code, since it only narrows.
    shown.addEventListener("click", async (e) => {
      const gone = passkeyAsked(e);
      if (!gone) return;
      gone.disabled = true;
      const r = await change("/api/people/passkey/remove", { id, passkey: gone.closest("li").dataset.passkeyAsk }, gone);
      gone.disabled = false;
      if (r.cancelled) return;
      if (r.status === 200 || r.status === 404) {
        location.reload();
        return;
      }
      if (moveOn(r)) return;
      tell(said, r.say || "Borte could not remove that passkey.");
    });
    setUp.addEventListener("click", () => {
      dialog.close();
      setUpCode(id, opener.dataset.name, opener);
    });
    reset.addEventListener("click", () => {
      const ending = reset.textContent !== "Reset code";
      const name = opener.dataset.name;
      title.textContent = (ending ? title.dataset.end : title.dataset.reset).replace("{name}", name);
      text.textContent = ending ? text.dataset.end : Number(opener.dataset.passkeys) > 0 ? text.dataset.resetPasskeys : text.dataset.reset;
      yes.textContent = reset.textContent;
      tell(resetSaid, "");
      yes.disabled = false;
      dialog.close();
      asking.open(opener, no);
    });
    yes.addEventListener("click", () => act("/api/people/code/reset", yes, resetSaid));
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
    const hint = f.querySelector("[data-fresh]");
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
    // The end as it would be sent: Unix seconds, the one kept, or 0 for none.
    const endChosen = () => {
      if (ending() !== "date") return 0;
      const kept = date.dataset.kept;
      if (kept && local(Number(kept)) === date.value) return Number(kept);
      const t = new Date(date.value);
      return date.value && !Number.isNaN(t.getTime()) ? Math.floor(t.getTime() / 1000) : NaN;
    };
    const tell = () => {
      date.hidden = ending() !== "date";
      const was = persons.get(id);
      const end = endChosen();
      freshHint(hint, was && !Number.isNaN(end) && widens(was.devices, { ...scopeOf(was.groups), until: was.until },
        { ...scopeOf(ticked(f, "groups").map((g) => g.value)), until: end }) ? [was.name] : []);
      const from = () => (!was?.devices ? " from each device you give them" : was.devices === 1 ? " from their device" : ` from each of their ${was.devices} devices`);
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
      else reach.replaceChildren(strong(who), " will reach ", strong(sayList(opens)), from(), ...until, ".");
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
        const until = endChosen();
        if (Number.isNaN(until)) return sayUnder(f, "until", "Choose when their access ends.");
        body.until = String(until);
      }
      if (id) body.id = id;
      go.disabled = true;
      const r = await change(id ? "/api/people/change" : "/api/people", body, go);
      if (r.cancelled) {
        go.disabled = false;
        go.focus();
        return;
      }
      if (moveOn(r)) return;
      if (r.status === 404) {
        location.assign("/people");
        return;
      }
      go.disabled = false;
      sayUnder(f, r.field || "", r.say || "Borte could not keep that.");
    });
  }

  // People: make a group, or change one: the places it opens, how long each
  // unlock lasts, which places stay open without a code, and the people in
  // it, said back in one sentence.
  const groupScrim = document.querySelector('[data-dialog="group"]');
  if (groupScrim) {
    const dialog = dialogOf(groupScrim);
    const f = groupScrim.querySelector("form");
    const title = groupScrim.querySelector("[data-title]");
    const submit = f.querySelector("[data-submit]");
    const go = f.querySelector("button[type=submit]");
    const removeThis = f.querySelector("[data-remove-this]");
    const reach = f.querySelector("[data-reach]");
    const hint = f.querySelector("[data-fresh]");
    const name = f.elements.namedItem("name");
    const windowPick = f.querySelector(".window-pick");
    const openSet = f.querySelector("[data-open-set]");
    let id = "";
    let opener = null;
    const hoursChosen = () => f.querySelector('input[name="window"]:checked')?.value || windowPick.dataset.default;
    // Only a place the group opens can stay open without a code; a place
    // unticked in Opens is unticked here too. A web place is not among them:
    // it always needs a code.
    const showOpen = () => {
      if (!openSet) return;
      const picked = new Set(ticked(f, "places").map((p) => p.value));
      let some = false;
      for (const o of openSet.querySelectorAll('input[name="open"]')) {
        const on = picked.has(o.value);
        o.closest("label").hidden = !on;
        if (!on) o.checked = false;
        some ||= on;
      }
      openSet.hidden = !some;
    };
    // Whose reach this group widens: each person in it after the change,
    // with what it opens then, against what they reached before.
    const widened = () => {
      const key = id || "\n";
      const over = { id: key, places: ticked(f, "places").map((p) => p.value), open: ticked(f, "open").map((p) => p.value), window: Number(hoursChosen()) };
      const inIt = new Set(ticked(f, "people").map((p) => p.value));
      const who = [];
      for (const [pid, p] of persons) {
        if (!inIt.has(pid)) continue;
        const groups = [...p.groups.filter((g) => g !== key), key];
        if (widens(p.devices, { ...scopeOf(p.groups), until: p.until }, { ...scopeOf(groups, over), until: p.until })) who.push(p.name);
      }
      return who;
    };
    const tell = () => {
      showOpen();
      freshHint(hint, widened());
      const what = name.value.trim() || "This group";
      const picked = ticked(f, "places");
      const open = new Set(ticked(f, "open").map((p) => p.value));
      const locked = picked.filter((p) => !open.has(p.value)).map((p) => p.dataset.name);
      const always = picked.filter((p) => open.has(p.value)).map((p) => p.dataset.name);
      const n = hoursChosen();
      const how = [];
      if (locked.length) how.push(strong(sayList(locked)), ` with a code, ${n === "1" ? "1 hour" : `${n} hours`} at a time`);
      if (locked.length && always.length) how.push(", and ");
      if (always.length) how.push(strong(sayList(always)), " always");
      const who = ticked(f, "people").map((p) => firstName(p.dataset.name));
      if (picked.length && who.length) reach.replaceChildren(strong(sayList(who)), who.length === 1 ? " reaches " : " reach ", ...how, ".");
      else if (picked.length) reach.replaceChildren(strong(what), " opens ", ...how, ", to no one yet.");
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
      const open = from ? words(from.dataset.open) : [];
      for (const p of f.querySelectorAll('input[name="open"]')) p.checked = open.includes(p.value);
      const hours = from ? from.dataset.window : windowPick.dataset.default;
      for (const w of f.querySelectorAll('input[name="window"]')) w.checked = w.value === hours;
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
      const body = {
        name: name.value.trim(), places: ticked(f, "places").map((p) => p.value), window: hoursChosen(),
        open: ticked(f, "open").map((p) => p.value), people: ticked(f, "people").map((p) => p.value),
      };
      if (!body.name) return sayUnder(f, "name", "Give the group a name.");
      if (id) body.id = id;
      go.disabled = true;
      const r = await change(id ? "/api/groups/change" : "/api/groups", body, go);
      if (r.cancelled) {
        go.disabled = false;
        go.focus();
        return;
      }
      if (moveOn(r)) return;
      if (r.status === 404) {
        location.assign("/people");
        return;
      }
      go.disabled = false;
      sayUnder(f, r.field || "", r.say || "Borte could not keep that group.");
    });
  }

  // People: give the devices root enrolled in the terminal a person each.
  // A device left without one stays unassigned, and waits here.
  const assignScrim = document.querySelector('[data-dialog="assign"]');
  if (assignScrim) {
    const dialog = dialogOf(assignScrim);
    const f = assignScrim.querySelector("form");
    const go = f.querySelector("button[type=submit]");
    const submit = f.querySelector("[data-submit]");
    const hint = f.querySelector("[data-fresh]");
    const said = f.querySelector("[data-say]");
    const rows = () => [...f.querySelectorAll("[data-device]")];
    const parts = (row) => ({ person: row.querySelector("select"), name: row.querySelector('input[name="name"]'), say: row.querySelector("[data-row-say]") });
    const chosen = () => rows().filter((row) => parts(row).person.value);
    const sayIn = (line, text) => {
      line.querySelector("span").textContent = text;
      line.hidden = !text;
    };
    const tell = () => {
      const n = chosen().length;
      submit.textContent = n === 0 ? "Assign" : `Assign ${n} device${n === 1 ? "" : "s"}`;
      hint.hidden = isFresh() || !chosen().some((row) => {
        const p = persons.get(parts(row).person.value);
        return p && live(p.until) && scopeOf(p.groups).places.size > 0;
      });
    };
    // A name to start from, "Tural's device", unless one was typed: the
    // next number after the devices they hold, and never one the dialog
    // already gives.
    const suggest = (row) => {
      const { person, name } = parts(row);
      if (name.value.trim() && name.value !== name.dataset.suggested) return;
      const p = persons.get(person.value);
      name.value = "";
      if (!p) return;
      const taken = new Set(rows().filter((r) => r !== row).map((r) => parts(r).name.value.trim().toLowerCase()));
      const base = `${firstName(p.name)}'s device`;
      let n = p.devices + 1;
      const called = () => (n === 1 ? base : `${base} ${n}`);
      while (taken.has(called().toLowerCase())) n += 1;
      name.value = name.dataset.suggested = called();
    };
    for (const b of document.querySelectorAll("[data-open-assign]")) {
      b.addEventListener("click", () => {
        tell();
        dialog.open(b, rows()[0] && parts(rows()[0]).person);
      });
    }
    // The Devices page links here to assign one. With only admins' own
    // devices waiting there is no banner to click, so the dialog opens itself.
    if (location.hash === "#assign") {
      history.replaceState(null, "", location.pathname);
      const banner = document.querySelector("[data-open-assign]");
      if (banner) banner.click();
      else {
        tell();
        dialog.open(null, rows()[0] && parts(rows()[0]).person);
      }
    }
    // A device no one should hold is revoked instead of given, once its row
    // has asked: that cannot be undone.
    f.addEventListener("click", async (e) => {
      const ask = e.target.closest("[data-remove-device]");
      const keep = e.target.closest("[data-remove-keep]");
      const b = e.target.closest("[data-remove-yes]");
      if (!ask && !keep && !b) return;
      const row = e.target.closest("[data-device]");
      if (ask || keep) {
        const link = row.querySelector("[data-remove-device]");
        const asking = row.querySelector("[data-remove-ask]");
        link.hidden = Boolean(ask);
        asking.hidden = !ask;
        (ask ? asking.querySelector("[data-remove-keep]") : link).focus();
        return;
      }
      sayIn(parts(row).say, "");
      b.disabled = true;
      const r = await change("/api/devices/revoke", { id: row.dataset.device }, b);
      b.disabled = false;
      if (r.status === 200 || r.status === 404) {
        row.remove();
        if (!rows().length) location.assign("/people");
        else tell();
        return;
      }
      if (moveOn(r) || r.cancelled) return;
      sayIn(parts(row).say, r.say || "Borte could not remove that device.");
    });
    f.addEventListener("change", (e) => {
      const row = e.target.closest("[data-device]");
      if (row && e.target.name === "person") {
        e.target.classList.remove("is-bad");
        sayIn(parts(row).say, "");
        suggest(row);
      }
      sayIn(said, "");
      tell();
    });
    f.addEventListener("input", (e) => {
      const row = e.target.closest("[data-device]");
      if (row && e.target.name === "name") {
        e.target.classList.remove("is-bad");
        sayIn(parts(row).say, "");
      }
    });
    // Each device is sent on its own, in order. One Borte refuses stops
    // the rest and says why on its row; the ones before it are done, and
    // leave the dialog.
    f.addEventListener("submit", async (e) => {
      e.preventDefault();
      if (go.disabled) return;
      sayIn(said, "");
      const picked = chosen();
      if (!picked.length) {
        sayIn(said, "Choose a person for a device first. One you leave without a person waits here.");
        parts(rows()[0]).person.focus();
        return;
      }
      for (const row of picked) {
        const { name, say } = parts(row);
        if (!name.value.trim()) {
          sayIn(say, "Give the device a name its person knows it by.");
          name.classList.add("is-bad");
          name.focus();
          return;
        }
      }
      go.disabled = true;
      let gave = 0;
      for (const row of picked) {
        const { person, name, say } = parts(row);
        const r = await change("/api/devices/assign", { id: row.dataset.device, person: person.value, name: name.value.trim() }, go);
        // A device root revoked meanwhile is gone: nothing is left to give.
        if (r.status === 200 || r.status === 404) {
          gave += 1;
          row.remove();
          continue;
        }
        if (moveOn(r)) return;
        go.disabled = false;
        if (r.cancelled) {
          if (gave) location.assign("/people");
          else go.focus();
          return;
        }
        sayIn(say, r.say || "Borte could not give that device to them.");
        const field = r.field === "person" ? person : r.field === "name" ? name : null;
        field?.classList.add("is-bad");
        field?.focus();
        tell();
        return;
      }
      location.assign("/people");
    });
  }

  // A datetime-local field holds the reader's own time, without a zone.
  const localValue = (secs) => {
    const d = new Date(secs * 1000);
    return new Date(d.getTime() - d.getTimezoneOffset() * 60000).toISOString().slice(0, 16);
  };
  // The earlier of two ends, where 0 is none.
  const earliest = (a, b) => (!a ? b : !b ? a : Math.min(a, b));

  // Devices: add one for a person, in person by a QR code shown once, or by
  // the public key its owner sent.
  const addScrim = document.querySelector('[data-dialog="add-device"]');
  if (addScrim) {
    const f = addScrim.querySelector('[data-step="choose"]');
    const qrStep = addScrim.querySelector('[data-step="qr"]');
    const remoteStep = addScrim.querySelector('[data-step="remote"]');
    const codeStep = addScrim.querySelector('[data-step="code"]');
    const eyebrow = addScrim.querySelector("[data-eyebrow]");
    const title = addScrim.querySelector("[data-title]");
    const go = f.querySelector("button[type=submit]");
    const submit = f.querySelector("[data-submit]");
    const hint = f.querySelector("[data-fresh]");
    const byKey = f.querySelector("[data-by-key]");
    const person = f.elements.namedItem("person");
    const name = f.elements.namedItem("name");
    const key = f.elements.namedItem("key");
    const svg = qrStep.querySelector("svg.qr-code");
    const dark = svg.querySelector("path");
    const box = qrStep.querySelector("[data-qr-box]");
    const gone = qrStep.querySelector("[data-qr-gone]");
    const time = qrStep.querySelector("[data-qr-time]");
    const left = qrStep.querySelector("[data-left]");
    const ring = qrStep.querySelector(".ring .left");
    const qrSay = qrStep.querySelector("[data-qr-say]");
    const undo = qrStep.querySelector("[data-undo]");
    const doneWord = qrStep.querySelector("[data-done-word]");
    const remote = remoteStep.querySelector("[data-remote]");
    const copy = remoteStep.querySelector("[data-copy]");
    let mode = "person";
    let added = null;
    let timer = 0;
    // The code leaves the page: its drawing, and the clock that showed it.
    const wipe = () => {
      clearInterval(timer);
      timer = 0;
      dark.setAttribute("d", "");
      box.hidden = true;
      time.hidden = true;
      gone.hidden = false;
      doneWord.textContent = "Done";
    };
    const dialog = dialogOf(addScrim, () => {
      wipe();
      remote.textContent = "";
      // A device added stays; the list shows it.
      if (added) location.reload();
    });
    const show = (step) => {
      for (const s of [f, qrStep, remoteStep, codeStep]) s.hidden = s !== step;
    };
    const chosen = () => person.selectedOptions[0];
    const tell = () => {
      const p = chosen();
      hint.hidden = isFresh() || !p || !p.value || !("reaches" in p.dataset);
      byKey.hidden = mode !== "key";
      submit.textContent = mode === "key" ? "Add the device" : "Show the QR code";
      go.querySelector("use").setAttribute("href", `/assets/icons.svg#${mode === "key" ? "i-plus" : "i-qr"}`);
    };
    // A name to start from, "Aysel's device", unless one was typed.
    const suggest = () => {
      const p = chosen();
      if (name.value.trim() && name.value !== name.dataset.suggested) return;
      if (!p || !p.value) return;
      const n = Number(p.dataset.devices || 0) + 1;
      name.value = name.dataset.suggested = `${firstName(p.dataset.name)}'s device${n === 1 ? "" : ` ${n}`}`;
    };
    for (const b of addScrim.querySelectorAll("[data-mode]")) {
      b.addEventListener("click", () => {
        mode = b.dataset.mode;
        for (const o of addScrim.querySelectorAll("[data-mode]")) o.setAttribute("aria-current", String(o === b));
        unsay(f);
        tell();
      });
    }
    for (const b of document.querySelectorAll("[data-open-add]")) {
      b.addEventListener("click", () => {
        added = null;
        unsay(f);
        f.reset();
        name.dataset.suggested = "";
        eyebrow.textContent = "New device";
        title.textContent = "Add a device";
        show(f);
        tell();
        dialog.open(b, person);
      });
    }
    person.addEventListener("change", () => {
      unsay(f, "person");
      suggest();
      tell();
    });
    f.addEventListener("input", (e) => unsay(f, e.target.name));
    // The code's rows as Borte sent them, dark modules as 1, drawn as one
    // path with a quiet zone of four around it.
    const draw = (rows) => qrDraw(svg, rows);
    const count = (secs) => {
      const ends = Date.now() + secs * 1000;
      const tick = () => {
        const s = Math.max(0, Math.round((ends - Date.now()) / 1000));
        left.textContent = `${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`;
        ring.style.setProperty("--gone", String(113.1 * (1 - s / secs)));
        if (s === 0) wipe();
      };
      tick();
      timer = setInterval(tick, 1000);
    };
    f.addEventListener("submit", async (e) => {
      e.preventDefault();
      if (go.disabled) return;
      unsay(f);
      if (!person.value) return sayUnder(f, "person", "Choose whose device it is.");
      if (!name.value.trim()) return sayUnder(f, "name", "Give the device a name its person knows it by.");
      if (mode === "key" && !key.value.trim()) return sayUnder(f, "key", "Paste the public key the device's owner sent.");
      go.disabled = true;
      const body = { person: person.value, name: name.value.trim(), key: mode === "key" ? key.value.trim() : "" };
      const r = await change("/api/devices", body, go);
      go.disabled = false;
      if (r.status === 200) {
        added = { id: r.id, person: body.person, whose: r.whose, setUp: r.set_up === true };
        eyebrow.textContent = `New device for ${r.whose}`;
        if (r.remote) {
          title.textContent = "Set this in the WireGuard app";
          remote.textContent = r.remote;
          show(remoteStep);
          remoteStep.querySelector("[data-done]").focus();
          return;
        }
        title.textContent = "Scan this with the WireGuard app";
        qrStep.querySelector("[data-device-name]").textContent = r.name;
        qrStep.querySelector("[data-device-addr]").textContent = r.addr;
        box.hidden = false;
        time.hidden = false;
        gone.hidden = true;
        qrSay.hidden = true;
        doneWord.textContent = "Scanned";
        draw(r.qr);
        r.qr = null;
        show(qrStep);
        count(r.left);
        qrStep.querySelector("[data-done]").focus();
        return;
      }
      if (moveOn(r) || r.cancelled) return;
      sayUnder(f, r.field || "", r.say || "Borte could not add that device.");
    });
    // Added in person for someone whose places need a code they do not
    // have yet, the last step offers to set it up while they are there.
    // The QR code leaves the page first.
    for (const b of addScrim.querySelectorAll("[data-done]")) {
      b.addEventListener("click", () => {
        if (b.closest('[data-step="qr"]') && added && added.setUp) {
          wipe();
          title.textContent = `Set up ${added.whose.split(/\s+/)[0]}'s code too?`;
          codeStep.querySelector("[data-code-whose]").textContent = added.whose;
          show(codeStep);
          codeStep.querySelector("[data-code-now]").focus();
          return;
        }
        dialog.close();
      });
    }
    codeStep.querySelector("[data-code-now]").addEventListener("click", () => {
      const done = added;
      // The device is added: the page is drawn again when setting up ends.
      added = null;
      dialog.close();
      setUpCode(done.person, done.whose, document.querySelector("[data-open-add]"), true);
    });
    undo.addEventListener("click", async () => {
      undo.disabled = true;
      const r = await change("/api/devices/revoke", { id: added.id }, undo);
      undo.disabled = false;
      if (r.status === 200 || r.status === 404) {
        dialog.close();
        return;
      }
      if (moveOn(r) || r.cancelled) return;
      qrSay.querySelector("span").textContent = r.say || "Borte could not remove that device.";
      qrSay.hidden = false;
    });
    copy.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(remote.textContent);
        copy.textContent = "Copied";
      } catch {
        copy.textContent = "Select it and copy";
      }
    });
  }

  // Devices: removing one asks first, in a dialog that says what follows,
  // since it cannot be undone. Once the admin says so, Borte answers when
  // borte-netd has done all four steps, which the row then ticks off.
  const revokedSteps = document.querySelector("template[data-revoked]");
  const revokeScrim = document.querySelector('[data-dialog="remove-device"]');
  if (revokeScrim) {
    const dialog = dialogOf(revokeScrim);
    const named = revokeScrim.querySelector("[data-name]");
    const theirs = revokeScrim.querySelector("[data-theirs]");
    const whose = revokeScrim.querySelector("[data-whose]");
    const adminText = revokeScrim.querySelector("[data-admin-text]");
    const yes = revokeScrim.querySelector("[data-confirm]");
    const no = revokeScrim.querySelector("[data-cancel]");
    let asked = null;
    for (const b of document.querySelectorAll("[data-revoke]")) {
      b.addEventListener("click", () => {
        asked = b;
        named.textContent = b.dataset.name;
        whose.textContent = b.dataset.personName;
        theirs.hidden = !b.dataset.personName;
        adminText.hidden = !b.dataset.admin;
        dialog.open(b, no);
      });
    }
    yes.addEventListener("click", () => {
      const b = asked;
      asked = null; // a second click removes nothing more
      dialog.close();
      if (b) revoke(b);
    });
  }
  async function revoke(b) {
    const row = b.closest("[data-row]");
    const say = row.querySelector("[data-row-say]");
    say.hidden = true;
    b.disabled = true;
    const r = await change("/api/devices/revoke", { id: b.dataset.revoke }, b);
    if (r.status === 200) {
      // The row says it as marks, as the page draws them: revoked now,
      // reaching nothing, with no end left to show.
      const mark = (tag, cls, text) => {
        const e = document.createElement(tag);
        e.className = cls;
        e.textContent = text;
        return e;
      };
      row.querySelector("[data-say]").replaceChildren(mark("span", "state bad", "Revoked"), mark("span", "when", "now"));
      row.querySelector("[data-reach-cell]").replaceChildren(mark("span", "chip none", "Nothing"));
      row.querySelector("[data-until-cell]").replaceChildren();
      b.replaceWith(document.createElement("span"));
      row.append(revokedSteps.content.cloneNode(true));
      return;
    }
    if (r.status === 404) {
      location.reload();
      return;
    }
    if (moveOn(r)) return;
    b.disabled = false;
    if (r.cancelled) return;
    say.querySelector("span").textContent = r.say || "Borte could not revoke that device.";
    say.hidden = false;
  }

  // Devices: one open with its person's code locks now, once its row has
  // asked. Its connections to the places that need the code end at once,
  // until its person unlocks it again (ADR 0010).
  for (const b of document.querySelectorAll("[data-lock-ask]")) {
    const row = b.closest("[data-row]");
    const asking = row.querySelector("[data-lock-row]");
    const keep = asking.querySelector("[data-lock-keep]");
    const yes = asking.querySelector("[data-lock-yes]");
    const say = row.querySelector("[data-row-say]");
    const show = (open) => {
      asking.hidden = !open;
      b.setAttribute("aria-expanded", String(open));
      (open ? keep : b).focus();
    };
    b.setAttribute("aria-expanded", "false");
    b.addEventListener("click", () => show(asking.hidden));
    keep.addEventListener("click", () => show(false));
    yes.addEventListener("click", async () => {
      say.hidden = true;
      yes.disabled = true;
      const r = await change("/api/devices/lock", { id: yes.dataset.lockYes }, yes);
      if (r.status === 200 || r.status === 404) {
        location.reload();
        return;
      }
      if (moveOn(r)) return;
      yes.disabled = false;
      if (r.cancelled) return;
      say.querySelector("span").textContent = r.say || "Borte could not lock that device.";
      say.hidden = false;
    });
  }

  // Devices: give one an end of its own, or take it away. It stops at the
  // earlier of that and its person's end.
  const endScrim = document.querySelector('[data-dialog="device-end"]');
  if (endScrim) {
    const dialog = dialogOf(endScrim);
    const f = endScrim.querySelector("form");
    const go = f.querySelector("button[type=submit]");
    const named = endScrim.querySelector("[data-name]");
    const date = f.elements.namedItem("until");
    const reach = f.querySelector("[data-reach]");
    const hint = f.querySelector("[data-fresh]");
    const neverSay = f.querySelector("[data-never-say]");
    let from = null;
    const ending = () => f.querySelector('input[name="ends"]:checked').value;
    const own = () => {
      if (ending() !== "date") return 0;
      const t = new Date(date.value);
      return date.value && !Number.isNaN(t.getTime()) ? Math.floor(t.getTime() / 1000) : NaN;
    };
    const tell = () => {
      date.hidden = ending() !== "date";
      const theirs = Number(from.dataset.theirs || 0);
      const mine = own();
      hint.hidden = true;
      if (Number.isNaN(mine)) {
        reach.textContent = "Choose the day and time it ends.";
        return;
      }
      const end = earliest(mine, theirs);
      const was = earliest(Number(from.dataset.own || 0), theirs);
      const later = live(end) && (!end && was || end > was && was);
      if (!isFresh() && (from.dataset.admin || later && from.dataset.reaches)) {
        hint.hidden = false;
        hint.querySelector("span").textContent = from.dataset.admin ? "Asks for a fresh code: it is an admin device." : "Asks for a fresh code: it would reach its places for longer.";
      }
      if (!end) {
        reach.textContent = "It has no end: it stops when you revoke it.";
        return;
      }
      const why = theirs && theirs === end && theirs !== mine ? `, when ${from.dataset.personName}'s access ends` : "";
      reach.replaceChildren("It stops reaching anything at ", strong(fully(new Date(end * 1000))), why, ".");
    };
    for (const b of document.querySelectorAll("[data-end]")) {
      b.addEventListener("click", () => {
        from = b;
        unsay(f);
        named.textContent = b.dataset.name;
        const mine = b.dataset.own;
        f.querySelector(`input[name="ends"][value="${mine ? "date" : "never"}"]`).checked = true;
        date.value = mine ? localValue(Number(mine)) : "";
        date.min = localValue(Math.ceil(Date.now() / 60000) * 60);
        neverSay.textContent = b.dataset.theirs ? `Until ${b.dataset.personName}'s access ends` : "Until you revoke it";
        go.disabled = false;
        tell();
        dialog.open(b);
      });
    }
    f.addEventListener("change", () => {
      unsay(f);
      tell();
    });
    f.addEventListener("input", () => tell());
    f.addEventListener("submit", async (e) => {
      e.preventDefault();
      if (go.disabled) return;
      unsay(f);
      const mine = own();
      if (Number.isNaN(mine)) return sayUnder(f, "until", "Choose the day and time it ends.");
      go.disabled = true;
      const r = await change("/api/devices/end", { id: from.dataset.end, until: mine ? String(mine) : "" }, go);
      if (r.status === 200) {
        location.reload();
        return;
      }
      if (moveOn(r)) return;
      go.disabled = false;
      if (r.status === 404) {
        location.reload();
        return;
      }
      if (r.cancelled) return;
      sayUnder(f, r.field || "", r.say || "Borte could not change when it stops.");
    });
  }

  // The unlock page: six boxes that send the code once the sixth digit is
  // in, and on an open device "Unlock again" to show them. An open window
  // counts down, and the page loads anew when it ends; closed after wrong
  // codes, it loads anew when unlocking opens. A time already past waits a
  // while rather than loading the page again at once.

  // addPasskey asks Borte for a challenge and the holder's handle, the
  // browser for a new passkey that keeps that handle and checks the
  // holder's fingerprint, face or PIN, and Borte to keep it under name.
  // send carries both requests to path's begin and to path: ask on the
  // unlock page, a change behind a fresh code on the gate page.
  // saved, if given, hears the ID of a passkey saved by the device's own
  // authenticator.
  async function addPasskey(name, path, send, saved) {
    sending++;
    try {
      const r = await passkeyMade(name, path + "/begin", path, send, saved);
      if (!r || r.status !== 200) askAgain(path + "/begin");
      return r;
    } finally {
      sending--;
    }
  }
  async function passkeyMade(name, begin, path, send, saved) {
    // One on its way may be a refusal that send answers better, as by
    // asking for a fresh code.
    const c = inHand(begin) || (await onItsWay(begin, send));
    if (!c.b.challenge) return c.b;
    const b = c.b;
    const since = Date.now();
    let made;
    try {
      made = await navigator.credentials.create({
        publicKey: {
          challenge: fromB64(b.challenge),
          rp: { id: location.hostname, name: "Borte" },
          user: { id: fromB64(b.handle), name: b.user, displayName: b.user },
          pubKeyCredParams: [-8, -7, -257].map((alg) => ({ type: "public-key", alg })),
          authenticatorSelection: { residentKey: "required", requireResidentKey: true, userVerification: "required" },
          attestation: "none", excludeCredentials: listed(b.ids), timeout: promptFor(begin, c),
        },
      });
    } catch (e) {
      if (e && e.name === "InvalidStateError") {
        declines = 0;
        return { status: 409, say: "This device keeps one of your passkeys already." };
      }
      return turnedDown(e, c, since) ? { status: 0, say: sayTurnedDown } : null;
    }
    declines = 0;
    if (!made) return null;
    const r = made.response;
    const key = typeof r.getPublicKey === "function" ? r.getPublicKey() : null;
    if (!key) return { status: 0, say: "This browser cannot give Borte the new passkey's key. Try another browser." };
    const id = toB64(made.rawId);
    if (made.authenticatorAttachment === "platform") saved?.(id);
    return send(path, {
      name, id, client: toB64(r.clientDataJSON), auth: toB64(r.getAuthenticatorData()),
      key: toB64(key), alg: String(r.getPublicKeyAlgorithm()),
    });
  }

  // The admin's own passkeys on the gate page (ADR 0011): listed in their
  // own dialog, added under the name they give and removed asked first in
  // the row, each behind a fresh code. After a change the page loads anew
  // and opens the dialog again, so the list is what Borte keeps.
  const ownScrim = document.querySelector('[data-dialog="own-passkeys"]');
  const ownOpener = document.querySelector("[data-own-passkeys]");
  if (ownScrim && ownOpener && passkeysHere) {
    const dialog = dialogOf(ownScrim);
    const said = ownScrim.querySelector("[data-say]");
    const name = ownScrim.querySelector("[data-passkey-name]");
    const add = ownScrim.querySelector("[data-passkey-add]");
    const tell = (say) => {
      said.querySelector("span").textContent = say;
      said.hidden = !say;
    };
    const show = () => {
      tell("");
      dialog.open(ownOpener, name || ownScrim.querySelector("[data-cancel]"));
    };
    const again = () => {
      history.replaceState(null, "", "#passkeys");
      location.reload();
    };
    ownOpener.addEventListener("click", show);
    if (location.hash === "#passkeys") {
      history.replaceState(null, "", location.pathname);
      show();
    }
    const adding = async () => {
      const given = name.value.trim();
      if (!given || [...given].length > 40) {
        tell("A passkey's name is 1 to 40 letters, digits and spaces, on one line.");
        name.focus();
        return;
      }
      add.disabled = true;
      tell("");
      const r = await addPasskey(given, "/api/passkeys/add", (path, body) => change(path, body, add));
      add.disabled = false;
      if (!r || r.cancelled) return;
      if (r.status === 200) {
        again();
        return;
      }
      if (moveOn(r)) return;
      tell(r.say || "Borte could not add that passkey.");
    };
    // Typing a name leads to Add: its challenge is asked for then, so the
    // tap goes straight to the prompt.
    name?.addEventListener("input", () => keepReady("/api/passkeys/add/begin", false));
    add?.addEventListener("click", adding);
    name?.addEventListener("keydown", (e) => {
      if (e.key !== "Enter") return;
      e.preventDefault();
      adding();
    });
    ownScrim.addEventListener("click", async (e) => {
      const gone = passkeyAsked(e);
      if (!gone) return;
      gone.disabled = true;
      tell("");
      const r = await change("/api/passkeys/remove", { passkey: gone.closest("li").dataset.passkeyAsk }, gone);
      gone.disabled = false;
      if (r.cancelled) return;
      if (r.status === 200 || r.status === 404) {
        again();
        return;
      }
      if (moveOn(r)) return;
      tell(r.say || "Borte could not remove that passkey.");
    });
  }

  const unlocking = document.querySelector("form[data-unlock]");
  if (unlocking) {
    const f = unlocking;
    const part = f.querySelector("[data-code]");
    const boxes = [...f.querySelectorAll(".code input")];
    const said = f.querySelector("[data-say]");
    const go = f.querySelector("button[type=submit]");
    const again = f.querySelector("[data-again]");
    const at = (t) => later(() => location.reload(), t > Date.now() ? t - Date.now() + 1000 : 15000);
    const tell = (text, kind) => {
      said.textContent = text || "";
      if (kind) said.dataset.kind = kind;
      else delete said.dataset.kind;
    };
    const sayNotUsed = "Passkey not used. Try it again, or choose App code.";
    // Choosing App code puts that line away.
    f.querySelector("[data-way-app]")?.addEventListener("click", () => {
      if (said.textContent === sayNotUsed) tell("");
    });
    let busy = false;
    const code = codeBoxes(boxes, () => f.requestSubmit());
    if (f.dataset.until) at(Number(f.dataset.until) * 1000);
    const byPasskey = passkeysHere ? f.querySelector("[data-passkey-use]") : null;
    const setup = passkeysHere ? f.querySelector("[data-passkey-setup]") : null;
    const first = () => byPasskey || setup || boxes.find((b) => !b.disabled);
    // A locked page waits at its first way in: beside a passkey, a phone's
    // keyboard stays down until the code is chosen.
    if (part && !part.hidden) first()?.focus();
    // The passkey's challenge waits ready while the way in is shown.
    const ready = () => byPasskey && keepReady("/api/passkey/unlock/begin", true);
    if (part && !part.hidden) ready();
    again?.addEventListener("click", () => {
      again.hidden = true;
      part.hidden = false;
      ready();
      first()?.focus();
    });
    // settle shows Borte's answer to a code or a passkey: the page anew
    // when it unlocked or has changed, closed until a time, or why not.
    const settle = (r, otherwise) => {
      if (r.status === 200 || r.status === 409) {
        // A code typed under the Passkey tile was typed to save one next:
        // the open page waits at "Save a passkey", unless it offers none.
        if (f.querySelector(".way-open.under-go:not([hidden])")) history.replaceState(null, "", "#keep");
        location.reload();
        return;
      }
      code.empty();
      if (r.until) {
        code.enable(false);
        for (const way of [byPasskey, setup]) if (way) way.disabled = true;
        tell(`Too many wrong tries in a row, so unlocking is closed until ${clock.format(new Date(r.until * 1000))}.`, "warn");
        at(r.until * 1000);
        return;
      }
      go.disabled = false;
      if (byPasskey) byPasskey.disabled = false;
      tell(r.say || otherwise, "bad");
    };
    byPasskey?.addEventListener("click", async () => {
      if (busy || byPasskey.disabled) return;
      busy = true;
      byPasskey.disabled = true;
      tell("");
      const r = await usePasskey("/api/passkey/unlock/begin", "/api/passkey/unlock", rememberHere);
      busy = false;
      if (!r) {
        // On a device that holds one of theirs, as it remembers, the
        // prompt was put away: the page says so in a line and the tiles
        // wait, with no keyboard. On one that holds none, the code opens
        // under the tile, to save one once it has unlocked: under the
        // Passkey tile the code is asked for only to set one up.
        byPasskey.disabled = false;
        if (holdsOneOf(idsListed)) {
          tell(sayNotUsed, "note");
          byPasskey.focus();
        } else {
          under(f, "none");
        }
        return;
      }
      settle(r, "Borte could not unlock this device with that passkey.");
    });
    f.addEventListener("submit", async (e) => {
      e.preventDefault();
      if (busy || go.disabled) return;
      const typed = code.digits();
      if (!/^[0-9]{6}$/.test(typed)) {
        tell("Type the six digits your app shows now.", "bad");
        boxes[Math.min(typed.length, 5)].focus();
        return;
      }
      busy = true;
      go.disabled = true;
      tell("");
      const r = await ask("/api/unlock", { code: typed });
      busy = false;
      settle(r, "Borte could not unlock this device.");
      if (r.status !== 200 && r.status !== 409 && !r.until) boxes[0].focus();
    });
    // Open after the code, within the ten minutes: one card offers to save
    // a passkey on this device, under the device's name, with one tap,
    // which a phone asks for before its own prompt. "Not now" puts it away
    // until the page is next drawn. A code typed under the Passkey tile
    // comes back here waiting at "Save a passkey".
    const keepWish = location.hash === "#keep";
    if (keepWish) history.replaceState(null, "", location.pathname + location.search);
    // A device that holds one of the person's passkeys, as it remembers,
    // is offered none: the card stays away.
    const card = passkeysHere ? f.querySelector("[data-keep]") : null;
    if (card && holdsOneOf([...f.querySelectorAll("[data-passkey-ask]")].map((ask) => ask.dataset.passkeyAsk))) card.hidden = true;
    const keep = card && !card.hidden ? card : null;
    if (keep) {
      const add = keep.querySelector("[data-passkey-add]");
      keepReady("/api/passkey/add/begin", true);
      const said = keep.querySelector("[data-keep-say]");
      const note = (text) => {
        said.textContent = text || "";
        if (text) said.dataset.kind = "bad";
        else delete said.dataset.kind;
      };
      if (keepWish) add.focus({ preventScroll: true });
      add.addEventListener("click", async () => {
        add.disabled = true;
        note("");
        const r = await addPasskey(add.dataset.name, "/api/passkey/add", ask, rememberHere);
        add.disabled = false;
        if (!r) return;
        if (r.status === 200 || r.next) {
          location.reload();
          return;
        }
        note(r.say || "Borte could not save that passkey.");
      });
      keep.querySelector("[data-keep-later]").addEventListener("click", () => {
        keep.hidden = true;
        keptReady.delete("/api/passkey/add/begin");
      });
    }
    // The person's passkeys on an open device: remove one within the ten
    // minutes, asked first in its row.
    const kept = f.querySelector("[data-passkeys]");
    if (kept) {
      const said = kept.querySelector("[data-passkey-say]");
      const note = (text) => {
        if (!said) return;
        said.textContent = text || "";
        if (text) said.dataset.kind = "bad";
        else delete said.dataset.kind;
      };
      kept.addEventListener("click", async (e) => {
        const gone = passkeyAsked(e);
        if (!gone) return;
        gone.disabled = true;
        note("");
        const r = await ask("/api/passkey/remove", { id: gone.closest("li").dataset.passkeyAsk });
        if (r.status === 200 || r.next) {
          location.reload();
          return;
        }
        gone.disabled = false;
        note(r.say || "Borte could not remove that passkey.");
      });
    }
    const open = f.querySelector("[data-window]");
    if (open) {
      const ends = Number(open.dataset.window) * 1000;
      const length = Number(open.dataset.length) * 1000;
      const left = open.querySelector("[data-left]");
      const bar = open.querySelector(".life-left");
      const tick = () => {
        const ms = Math.max(ends - Date.now(), 0);
        const mins = Math.ceil(ms / 60000);
        const h = Math.floor(mins / 60);
        const m = mins % 60;
        left.textContent = h === 0 ? `${m} min left` : m === 0 ? `${h} h left` : `${h} h ${m} min left`;
        bar.setAttribute("width", String(Math.round(Math.min(1000, (1000 * ms) / length))));
      };
      tick();
      setInterval(tick, 15000);
      at(ends);
    }
  }

  // Setting up a code from afar: the setup code the admin gave, then the
  // key it shows, once, as a link, as text and as a QR code, then the
  // app's first code, which finishes and unlocks. The key leaves the page
  // when its time is up. A page loaded while a shown key waits takes only
  // that first code.
  const setting = document.querySelector("form[data-setup]");
  if (setting) {
    const f = setting;
    const askStep = f.querySelector('[data-step="ask"]');
    const shownStep = f.querySelector('[data-step="shown"]');
    const setup = f.querySelector("#setup");
    const at = (t) => later(() => location.reload(), t > Date.now() ? t - Date.now() + 1000 : 15000);
    // The step on show: its answer line, its button, and its code boxes.
    let step = askStep;
    let code = null;
    const said = () => step.querySelector("[data-say]");
    const go = () => step.querySelector("button[type=submit]");
    const tell = (text, kind) => {
      said().textContent = text || "";
      if (kind) said().dataset.kind = kind;
      else delete said().dataset.kind;
    };
    const boxesOf = (root) => [...root.querySelectorAll(".code input")];
    if (f.dataset.setup === "key") code = codeBoxes(boxesOf(askStep), () => f.requestSubmit());
    if (f.dataset.until) at(Number(f.dataset.until) * 1000);
    let busy = false;
    let gone = 0;
    // The key leaves the page: its link, its text and its drawing.
    const wipe = () => {
      clearTimeout(gone);
      const link = shownStep.querySelector("[data-link]");
      link.removeAttribute("href");
      shownStep.querySelector("[data-key]").replaceChildren();
      shownStep.querySelector(".qr-code path").setAttribute("d", "");
    };
    const mode = (m) => {
      for (const b of shownStep.querySelectorAll("[data-mode]")) b.setAttribute("aria-current", String(b.dataset.mode === m));
      for (const part of shownStep.querySelectorAll("[data-for]")) part.hidden = part.dataset.for !== m;
    };
    const show = (r) => {
      setup.value = "";
      shownStep.querySelector("[data-link]").href = r.link;
      const groups = r.key.split(" ");
      const halves = [groups.slice(0, 4).join(" "), groups.slice(4).join(" ")].filter(Boolean).map((s) => {
        const span = document.createElement("span");
        span.textContent = s;
        return span;
      });
      shownStep.querySelector("[data-key]").replaceChildren(...halves.flatMap((s, i) => (i ? [" ", s] : [s])));
      qrDraw(shownStep.querySelector(".qr-code"), r.qr);
      mode(f.dataset.mode);
      askStep.hidden = true;
      shownStep.hidden = false;
      step = shownStep;
      code = codeBoxes(boxesOf(shownStep), () => f.requestSubmit());
      gone = setTimeout(() => {
        wipe();
        code.enable(false);
        go().disabled = true;
        tell("The key shown waits no longer. Ask your admin for a new setup code.", "warn");
      }, r.left * 1000);
    };
    shownStep?.querySelector(".setup-modes")?.addEventListener("click", (e) => {
      const b = e.target.closest("[data-mode]");
      if (b) mode(b.dataset.mode);
    });
    const closed = (r) => {
      code?.enable(false);
      if (setup && step === askStep) setup.disabled = true;
      tell(`Too many wrong tries in a row, so unlocking is closed until ${clock.format(new Date(r.until * 1000))}.`, "warn");
      at(r.until * 1000);
    };
    f.addEventListener("submit", async (e) => {
      e.preventDefault();
      if (busy || go().disabled) return;
      if (code === null) {
        const typed = setup.value.trim();
        if (!/^[A-Za-z0-9 -]{10,20}$/.test(typed)) {
          tell("Type the ten letters and digits your admin gave you.", "bad");
          setup.focus();
          return;
        }
        busy = true;
        go().disabled = true;
        tell("");
        const r = await ask("/api/setup", { setup: typed });
        busy = false;
        go().disabled = false;
        if (r.status === 200 && r.key) {
          show(r);
          return;
        }
        if (r.status === 409) {
          location.reload();
          return;
        }
        if (r.until) {
          go().disabled = true;
          closed(r);
          return;
        }
        tell(r.say || "Borte could not take the setup code.", "bad");
        setup.focus();
        return;
      }
      const typed = code.digits();
      if (!/^[0-9]{6}$/.test(typed)) {
        tell("Type the six digits your app shows now.", "bad");
        return;
      }
      busy = true;
      go().disabled = true;
      tell("");
      const r = await ask("/api/setup/finish", { code: typed });
      busy = false;
      if (r.status === 200 || r.status === 409) {
        wipe();
        location.reload();
        return;
      }
      code.empty();
      if (r.until) {
        wipe();
        closed(r);
        return;
      }
      go().disabled = false;
      tell(r.say || "Borte could not finish setting up your code.", "bad");
      boxesOf(step)[0].focus();
    });
  }

  // Sign-in: a passkey, where the admin keeps one and the browser has them;
  // six boxes that take a typed, pasted or filled-in code and send it once
  // the sixth digit is in; or one recovery code.
  const form = document.querySelector("form[data-sign-in]");
  if (!form) return;
  const boxes = [...form.querySelectorAll(".code input")];
  const recovery = form.querySelector("#recovery");
  const say = form.querySelector("[data-say]");
  // Beside a passkey the code's panel has its own Sign in, and the
  // recovery code another; each sends the one form.
  const goes = [...form.querySelectorAll("button[type=submit]")];
  const ways = form.querySelectorAll("[data-way]");
  const swap = form.querySelector("[data-switch]");
  const byPasskey = passkeysHere ? form.querySelector("[data-passkey-use]") : null;
  const hold = (on) => {
    for (const g of goes) g.disabled = on;
  };
  let way = "code";
  let busy = false;
  let closed = false;
  if (byPasskey) keepReady("/api/sign-in/passkey/begin", true);

  const tell = (text, kind) => {
    say.textContent = text || "";
    if (kind) say.dataset.kind = kind;
    else delete say.dataset.kind;
  };
  const code = codeBoxes(boxes, () => send());
  const digits = code.digits;
  const empty = code.empty;
  const enable = (on) => {
    code.enable(on);
    recovery.disabled = !on;
    hold(!on);
    if (byPasskey) byPasskey.disabled = !on;
  };
  const first = () => (way === "code" ? byPasskey || boxes[0] : recovery);

  // Closed until a time: everything waits, then opens on its own.
  const closeUntil = (until) => {
    const at = new Date(until * 1000);
    closed = true;
    enable(false);
    tell(`Too many wrong tries in a row, so sign-in is closed until ${clock.format(at)}.`, "warn");
    later(() => {
      closed = false;
      enable(true);
      tell("");
      first().focus();
    }, Math.max(at.getTime() - Date.now(), 0) + 1000);
  };

  byPasskey?.addEventListener("click", async () => {
    if (busy || closed) return;
    busy = true;
    byPasskey.disabled = true;
    hold(true);
    tell("");
    const r = await usePasskey("/api/sign-in/passkey/begin", "/api/sign-in/passkey");
    busy = false;
    byPasskey.disabled = false;
    hold(false);
    if (!r) {
      byPasskey.focus();
      return;
    }
    if (r.status === 200) {
      location.assign(r.next || "/");
      return;
    }
    if (r.until) {
      closeUntil(r.until);
      return;
    }
    tell(r.say || "Borte could not sign you in with that passkey.", "bad");
    byPasskey.focus();
  });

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
    hold(true);
    tell("");
    const r = await ask("/api/sign-in", body);
    busy = false;
    hold(false);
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

  swap.addEventListener("click", (e) => {
    e.preventDefault();
    way = way === "code" ? "recovery" : "code";
    for (const w of ways) w.hidden = w.dataset.way !== way;
    swap.textContent = way === "code" ? "Use a recovery code instead" : "Use the code from your app instead";
    tell("");
    if (!closed) first().focus();
  });

  if (form.dataset.until) closeUntil(Number(form.dataset.until));
  else first().focus();
})();
