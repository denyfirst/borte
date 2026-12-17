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
// says "Tunnel on" with its tile in green, a ring going out from it and its
// dot beating; one last seen three hours ago and one never seen are not
// lit. For anyone who asks their system for less motion, the ring and the
// dot stand still and the tile stays green.
func TestBrowserATunnelThatIsOnIsLit(t *testing.T) {
	br := startBrowser(t)
	l := newLab(t)
	a := browse(t, l, nil)
	a.at(func() {
		l.enrol(device(40, 0), device(41, l.now.Unix()-30), device(42, l.now.Add(-3*time.Hour).Unix()))
	})
	for _, s := range []screen{phoneScreen, laptopScreen} {
		p := a.open(br, t, a.admin, s, false)
		p.visit("/sign-in")
		// Each sign-in takes its own code, half a minute on.
		var code string
		a.at(func() { l.now = l.now.Add(30 * time.Second); code = l.code("Leyla Aliyeva") })
		p.typeCode("form[data-sign-in]", code)
		p.at("/")
		for _, still := range []bool{false, true} {
			if still {
				p.do("Emulation.setEmulatedMedia", map[string]any{"features": []map[string]string{{"name": "prefers-reduced-motion", "value": "reduce"}}}, nil)
			}
			p.visit("/devices")
			var got map[string]struct {
				State, Ring, Beat string
				Green, Lit        bool
			}
			p.must(p.eval(`(() => {
				const probe = document.createElement("span");
				probe.style.color = "var(--ok)";
				document.body.append(probe);
				const green = getComputedStyle(probe).color;
				const out = {};
				for (const row of document.querySelectorAll(".list-row")) {
					const addr = row.querySelector(".addr")?.textContent;
					if (!addr) continue;
					const kind = row.querySelector(".cell-main .kind");
					const dot = row.querySelector(".meta .state");
					out[addr] = {
						State: dot.textContent, Lit: kind.classList.contains("live"),
						Green: getComputedStyle(kind).color === green,
						Ring: getComputedStyle(kind, "::after").animationName,
						Beat: getComputedStyle(dot, "::before").animationName,
					};
				}
				return out;
			})()`, &got))
			on, off, never := got["10.77.0.41"], got["10.77.0.42"], got["10.77.0.40"]
			moving := !still
			if on.State != "Tunnel on" || !on.Lit || !on.Green || (on.Ring == "live") != moving || (on.Beat == "beat") != moving {
				t.Errorf("%dpx wide, still %v: the tunnel that is on: %+v", s.width, still, on)
			}
			for name, d := range map[string]struct {
				State, Ring, Beat string
				Green, Lit        bool
			}{"off": off, "never seen": never} {
				if d.Lit || d.Green || d.Ring == "live" || d.Beat == "beat" {
					t.Errorf("%dpx wide: the tunnel %s is lit: %+v", s.width, name, d)
				}
			}
			if off.State != "Tunnel off" || never.State != "Never connected" {
				t.Errorf("%dpx wide: the tunnels off say %q and %q", s.width, off.State, never.State)
			}
		}
		p.calm()
	}
}
