package pages

import (
	"encoding/json"
	"strings"
	"testing"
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
