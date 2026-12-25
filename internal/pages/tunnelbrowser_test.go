package pages

import (
	"encoding/json"
	"math"
	"strings"
	"testing"
	"time"
)

// TestBrowserALongNameKeepsTheTunnelWhole: on a phone and on a laptop, the
// unlock page's tunnel keeps its lock between its two ends whatever the
// device is called. A name of 64 bytes, the most a device may have, with
// spaces or as one word, and an IPv6 address break onto lines of their own
// inside their end; the ends stay as wide as each other, the tunnel at least
// 64px, and nothing leaves the box around them. An IPv4 address stays on one
// line, on a phone 360px wide too: one read "10.200.103." and, under it, "4".
func TestBrowserALongNameKeepsTheTunnelWhole(t *testing.T) {
	br := startBrowser(t)
	u := newUnlockLab(t)
	b := browse(t, u.lab, u.unlockPagesAt)
	b.at(func() { b.as = phoneAt })
	for _, s := range []screen{{360, 780, true}, phoneScreen, laptopScreen} {
		p := b.open(br, t, b.device, s, false)
		p.visit("/")
		for _, called := range []struct {
			name, addr string
			lines      int // of the address; 0 is any number
		}{
			{"Phone", "10.77.0.20", 1},
			{"Phone", "100.100.100.100", 1}, // as long as one gets
			{"Nigar's work laptop at the front desk, by the window on floor 3", "10.200.103.4", 1},
			{strings.Repeat("nigars_work_laptop_", 4)[:64], "fd12:3456:789a:bcde:f012:3456:789a:bcde", 0},
		} {
			var got struct {
				Left, Way, Right, Lock, Past, Page float64
				Centre, Spill                      float64
				Lines                              int
			}
			p.must(p.eval(`(() => {
				const t = document.querySelector(".tunnel");
				t.querySelector(".tunnel-end .tunnel-name").textContent = `+jsString(called.name)+`;
				t.querySelector(".tunnel-end .tunnel-addr").textContent = `+jsString(called.addr)+`;
				const [left, way, right] = [...t.children].map((e) => e.getBoundingClientRect());
				const lock = t.querySelector(".tunnel-lock").getBoundingClientRect();
				const around = t.getBoundingClientRect();
				const spill = Math.max(...[...t.querySelectorAll(".tunnel-name, .tunnel-addr")].map((e) => {
					const [box, end] = [e.getBoundingClientRect(), e.closest(".tunnel-end").getBoundingClientRect()];
					return Math.max(end.left - box.left, box.right - end.right);
				}));
				const addr = document.createRange();
				addr.selectNodeContents(t.querySelector(".tunnel-end .tunnel-addr"));
				return {lines: new Set([...addr.getClientRects()].map((r) => Math.round(r.top))).size,
					left: left.width, way: way.width, right: right.width, lock: lock.width,
					past: Math.max(around.left - left.left, right.right - around.right),
					page: document.documentElement.scrollWidth - innerWidth,
					centre: Math.abs((lock.left + lock.right) / 2 - (left.right + right.left) / 2), spill};
			})()`, &got))
			if got.Way < 64 || got.Lock == 0 || got.Left != got.Right || got.Centre > 1 || got.Spill > 0 || got.Past > 0 || got.Page > 0 ||
				called.lines != 0 && got.Lines != called.lines {
				t.Errorf("%dpx wide, called %q at %s: ends %.0f and %.0f, tunnel %.0f with a lock %.0f off by %.1f, spilling %.0f, past the box around it %.0f, past the page %.0f, the address on %d lines",
					s.width, called.name, called.addr, got.Left, got.Right, got.Way, got.Lock, got.Centre, got.Spill, got.Past, got.Page, got.Lines)
			}
		}
		p.calm()
	}
}

// TestBrowserTheTunnelsDashesHoldStillAndMirror: on the unlock page, at a
// phone's size and a laptop's, the tunnel is two lines of dashes that hold
// still, one each side of the lock. Each is drawn from the lock outwards
// and stops the same gap short of it, so the two sides mirror each other:
// Borte blue up to the lock and grey after it while locked, amber while
// wrong codes wait, green on both sides once open, and green on both sides
// on the card a device that is no person's sees. Dashes that ran towards
// the lock came and went at its edge on a phone.
func TestBrowserTheTunnelsDashesHoldStillAndMirror(t *testing.T) {
	br := startBrowser(t)
	u := newUnlockLab(t)
	b := browse(t, u.lab, u.unlockPagesAt)
	for _, c := range []struct {
		tunnel, before, after string
		set                   func()
	}{
		{"tunnel passage locked", "--tool", "--edge", func() { b.as = phoneAt }},
		{"tunnel passage waiting", "--warn", "--edge", func() {
			for range 5 {
				u.unlock(phoneAt, u.wrongOf(u.nigar))
			}
		}},
		{"tunnel passage open", "--ok", "--ok", func() {
			u.now = u.now.Add(16 * time.Minute)
			if w := u.unlock(phoneAt, u.codeOf(u.nigar)); w.Code != 200 {
				t.Fatalf("the right code after the wait: %d %s", w.Code, w.Body)
			}
		}},
		{"tunnel", "--ok", "--ok", func() { b.as = freeAt }},
	} {
		b.at(c.set)
		for _, s := range []screen{phoneScreen, laptopScreen} {
			p := b.open(br, t, b.device, s, false)
			p.visit("/")
			var got struct {
				Class, Before, After        string
				Short, Past                 float64
				FromLockLeft, FromLockRight bool
				Moving                      int
			}
			p.must(p.eval(`(() => {
				const colour = (v) => {
					const probe = document.createElement("span");
					probe.style.color = "var(" + v + ")";
					document.body.append(probe);
					const c = getComputedStyle(probe).color;
					probe.remove();
					return c;
				};
				const names = ["--ok", "--tool", "--warn", "--edge"].map((v) => [v, colour(v)]);
				const which = (bg) => names.filter(([, c]) => bg.includes(c)).map(([v]) => v).join(" ");
				const t = document.querySelector(".tunnel");
				const way = t.querySelector(".tunnel-way");
				const box = way.getBoundingClientRect(), lock = t.querySelector(".tunnel-lock").getBoundingClientRect();
				const [before, after] = ["::before", "::after"].map((part) => getComputedStyle(way, part));
				return {
					class: t.className,
					short: lock.left - (box.right - parseFloat(before.right)),
					past: (box.left + parseFloat(after.left)) - lock.right,
					before: which(before.backgroundImage), after: which(after.backgroundImage),
					fromLockLeft: before.backgroundImage.includes("to left"), fromLockRight: after.backgroundImage.includes("to right"),
					moving: document.getAnimations().length + [before, after].filter((s) => s.animationName !== "none").length,
				};
			})()`, &got))
			if got.Class != c.tunnel || got.Before != c.before || got.After != c.after {
				t.Errorf("%dpx wide, %q: the tunnel %q is %s up to the lock and %s after it, want %s and %s",
					s.width, c.tunnel, got.Class, got.Before, got.After, c.before, c.after)
			}
			if got.Short < 4 || got.Short > 8 || math.Abs(got.Short-got.Past) > 0.5 || !got.FromLockLeft || !got.FromLockRight {
				t.Errorf("%dpx wide, %q: the dashes stop %.1f px before the lock and start %.1f px after it, drawn from the lock %v and %v",
					s.width, c.tunnel, got.Short, got.Past, got.FromLockLeft, got.FromLockRight)
			}
			if got.Moving > 0 {
				t.Errorf("%dpx wide, %q: %d things move on the page", s.width, c.tunnel, got.Moving)
			}
			p.calm()
		}
	}
}

// jsString is s as a JavaScript string.
func jsString(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

// TestBrowserATunnelThatIsOnIsLit: on the Devices page, at a phone's size
// and a laptop's, a device whose WireGuard shook hands half a minute ago
// says "Tunnel on" with its tile in green, edged in green, an admin's
// device among the admins' in green too; one last seen three hours ago and
// one never seen are not lit. Nothing on the page
// moves: rings going out from a tile and its dot side by side were hard on
// the eyes.
func TestBrowserATunnelThatIsOnIsLit(t *testing.T) {
	br := startBrowser(t)
	l := newLab(t)
	a := browse(t, l, nil)
	a.at(func() {
		admin := device(43, l.now.Unix()-30)
		admin.Admin = true
		l.enrol(device(40, 0), device(41, l.now.Unix()-30), device(42, l.now.Add(-3*time.Hour).Unix()), admin)
	})
	type tile struct {
		State, Edge                          string
		Green, Lit, Painted, Admin, InAdmins bool
	}
	for _, s := range []screen{phoneScreen, laptopScreen} {
		p := a.open(br, t, a.admin, s, false)
		p.visit("/sign-in")
		// Each sign-in takes its own code, half a minute on.
		var code string
		a.at(func() { l.now = l.now.Add(30 * time.Second); code = l.code("Leyla Aliyeva") })
		p.typeCode("form[data-sign-in]", code)
		p.at("/")
		p.visit("/devices")
		var got struct {
			Tiles  map[string]tile
			Moving []string
		}
		p.must(p.eval(`(() => {
			const probe = document.createElement("span");
			probe.style.color = "var(--ok)";
			document.body.append(probe);
			const green = getComputedStyle(probe).color;
			probe.remove();
			const out = {Tiles: {}, Moving: []};
			for (const row of document.querySelectorAll(".list-row")) {
				const addr = row.querySelector(".addr")?.textContent;
				if (!addr) continue;
				const kind = row.querySelector(".cell-main .kind");
				out.Tiles[addr] = {
					State: row.querySelector(".meta .state").textContent, Lit: kind.classList.contains("live"),
					Green: getComputedStyle(kind).color === green, Edge: getComputedStyle(kind).boxShadow,
					Painted: getComputedStyle(kind, "::after").content !== "none",
					Admin: kind.classList.contains("admin"), InAdmins: !!row.closest(".device-group.admins"),
				};
			}
			for (const a of document.getAnimations()) out.Moving.push(a.animationName || a.transitionProperty || "an animation");
			for (const e of document.querySelectorAll("*")) {
				for (const part of ["", "::before", "::after"]) {
					const name = getComputedStyle(e, part || null).animationName;
					if (name && name !== "none") out.Moving.push(name + " on " + e.className + part);
				}
			}
			return out;
		})()`, &got))
		on, off, never := got.Tiles["10.77.0.41"], got.Tiles["10.77.0.42"], got.Tiles["10.77.0.40"]
		if d := got.Tiles["10.77.0.43"]; d.State != "Tunnel on" || !d.Lit || !d.Green || !strings.Contains(d.Edge, "inset") || !d.Admin || !d.InAdmins {
			t.Errorf("%dpx wide: the admin's device that is on: %+v", s.width, d)
		}
		if on.InAdmins || off.InAdmins || never.InAdmins {
			t.Errorf("%dpx wide: a device no admin holds is among the admins'", s.width)
		}
		if on.State != "Tunnel on" || !on.Lit || !on.Green || !strings.Contains(on.Edge, "inset") || on.Painted {
			t.Errorf("%dpx wide: the tunnel that is on: %+v", s.width, on)
		}
		for name, d := range map[string]tile{"off": off, "never seen": never} {
			if d.Lit || d.Green || strings.Contains(d.Edge, "inset") {
				t.Errorf("%dpx wide: the tunnel %s is lit: %+v", s.width, name, d)
			}
		}
		if off.State != "Tunnel off" || never.State != "Never connected" {
			t.Errorf("%dpx wide: the tunnels off say %q and %q", s.width, off.State, never.State)
		}
		if len(got.Moving) > 0 {
			t.Errorf("%dpx wide: something on the Devices page moves: %v", s.width, got.Moving)
		}
		p.calm()
	}
}
