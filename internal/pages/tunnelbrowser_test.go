package pages

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// TestBrowserALongNameKeepsTheTunnelWhole: on a phone and on a laptop, the
// unlock page's tunnel keeps its lock between its two ends whatever the
// device is called. A name of 64 bytes, the most a device may have, with
// spaces or as one word, and an IPv6 address break onto lines of their own
// inside their end; the ends stay as wide as each other, the tunnel at least
// 64px, and nothing leaves the card.
func TestBrowserALongNameKeepsTheTunnelWhole(t *testing.T) {
	br := startBrowser(t)
	u := newUnlockLab(t)
	b := browse(t, u.lab, u.unlockPagesAt)
	b.at(func() { b.as = phoneAt })
	for _, s := range []screen{phoneScreen, laptopScreen} {
		p := b.open(br, t, b.device, s, false)
		p.visit("/")
		for _, called := range []struct{ name, addr string }{
			{"Phone", "10.77.0.20"},
			{"Nigar's work laptop at the front desk, by the window on floor 3", "10.77.0.20"},
			{strings.Repeat("nigars_work_laptop_", 4)[:64], "fd12:3456:789a:bcde:f012:3456:789a:bcde"},
		} {
			var got struct {
				Left, Way, Right, Lock, Card, Page float64
				Centre, Spill                      float64
			}
			p.must(p.eval(`(() => {
				const t = document.querySelector(".tunnel");
				t.querySelector(".tunnel-end .tunnel-name").textContent = `+jsString(called.name)+`;
				t.querySelector(".tunnel-end .tunnel-addr").textContent = `+jsString(called.addr)+`;
				const [left, way, right] = [...t.children].map((e) => e.getBoundingClientRect());
				const lock = t.querySelector(".tunnel-lock").getBoundingClientRect();
				const card = t.closest(".signin-card, .signin-box").getBoundingClientRect();
				const spill = Math.max(...[...t.querySelectorAll(".tunnel-name, .tunnel-addr")].map((e) => {
					const [box, end] = [e.getBoundingClientRect(), e.closest(".tunnel-end").getBoundingClientRect()];
					return Math.max(end.left - box.left, box.right - end.right);
				}));
				return {left: left.width, way: way.width, right: right.width, lock: lock.width,
					card: Math.max(left.right, way.right, right.right) - card.right,
					page: document.documentElement.scrollWidth - innerWidth,
					centre: Math.abs((lock.left + lock.right) / 2 - (left.right + right.left) / 2), spill};
			})()`, &got))
			if got.Way < 64 || got.Lock == 0 || got.Left != got.Right || got.Centre > 1 || got.Spill > 0 || got.Card > 0 || got.Page > 0 {
				t.Errorf("%dpx wide, called %q at %s: ends %.0f and %.0f, tunnel %.0f with a lock %.0f off by %.1f, spilling %.0f, past the card %.0f, past the page %.0f",
					s.width, called.name, called.addr, got.Left, got.Right, got.Way, got.Lock, got.Centre, got.Spill, got.Card, got.Page)
			}
		}
		p.calm()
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
