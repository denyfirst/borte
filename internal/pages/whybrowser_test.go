package pages

import (
	"errors"
	"testing"
	"time"

	"github.com/denyfirst/borte/internal/appcert"
	"github.com/denyfirst/borte/internal/why"
)

// TestBrowserAnAdminFindsWhyADeviceDoesNotConnect: at a phone's size and a
// laptop's, "Why?" beside a device that is off leads to its page, which
// follows the device by itself, stop by stop, until it connects, with
// nobody loading it anew. There the admin has Borte ask an app, sees what
// it said, and why a question could not be asked. Nothing spills past the
// page, and only the dot that says the page watches moves.
func TestBrowserAnAdminFindsWhyADeviceDoesNotConnect(t *testing.T) {
	br := startBrowser(t)
	for name, s := range map[string]screen{"phone": phoneScreen, "laptop": laptopScreen} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			x := newWhyLab(t)
			b := browse(t, x.lab, nil)
			began := x.now.Add(-time.Hour) // when borted began
			p := b.open(br, t, b.admin, s, false)
			p.visit("/sign-in")
			var code string
			b.at(func() {
				x.now = x.now.Add(30 * time.Second)
				code = x.code("Leyla Aliyeva")
				x.peers[0].Received, x.peers[0].Handshake = 0, 0
				x.remembers(why.Signs{Since: began, Read: x.now})
			})
			p.typeCode("form[data-sign-in]", code)
			p.at("/")
			p.visit("/devices")
			p.click(`.list-row a.why`)
			p.at(whyPath)
			// ends checks where the way ends, that nothing spills and what
			// moves.
			ends := func(stop, head string) {
				t.Helper()
				p.waitFor(`document.readyState === "complete" && document.querySelector(".answer h2")`, "an answer")
				if got := p.text(".answer h2", false); got != head {
					t.Fatalf("the page answers %q, want %q", got, head)
				}
				var got struct {
					Stop  string
					Lit   int
					Spill float64
					Moves []string
				}
				p.must(p.eval(`(() => {
					const wide = document.documentElement.clientWidth;
					let spill = 0;
					for (const e of document.querySelectorAll(".path-card, .path-card *")) {
						if (e.matches(".visually-hidden, .watch-dot") || !e.checkVisibility()) continue;
						const r = e.getBoundingClientRect();
						spill = Math.max(spill, r.right - wide, -r.left, e.scrollWidth - e.clientWidth > 1 && getComputedStyle(e).display !== "inline" ? e.scrollWidth - e.clientWidth : 0);
					}
					return {
						stop: document.querySelector(".stop.ends .stop-name")?.firstChild.data ?? "",
						lit: document.querySelectorAll(".stop:not(.ends, .dark)").length,
						spill, moves: document.getAnimations().map((a) => a.animationName || "another"),
					};
				})()`, &got))
				if got.Stop != stop {
					t.Errorf("it ends at %q, want %q", got.Stop, stop)
				}
				if got.Spill > 0.5 {
					t.Errorf("%s: something spills by %.1f px", head, got.Spill)
				}
				if len(got.Moves) != 1 || got.Moves[0] != "listen" {
					t.Errorf("%s: what moves is %v", head, got.Moves)
				}
				p.mark()
			}
			ends("Heard", "Nothing from this phone has reached the gate yet")

			// The person switches the tunnel on. The page follows by itself.
			signs := why.Signs{Since: began}
			b.at(func() {
				x.peers[0].Received = 148
				signs.Read, signs.Heard = x.now, x.now
				x.remembers(signs)
			})
			p.reloaded(8*time.Second, "the phone calls")
			ends("Tunnel", "It calls the gate, and the gate's answers get nowhere")
			// From here on it looks when the test says so, not five seconds on.
			b.at(func() { x.peers[0].Handshake, x.peers[0].Unlocked = x.now.Unix(), 0 })
			p.lookNow()
			p.reloaded(8*time.Second, "its tunnel is on")
			ends("Names", "It has not asked the gate for a name yet")
			b.at(func() { signs.Asked = x.now; x.remembers(signs) })
			p.lookNow()
			p.reloaded(8*time.Second, "it asked for a name")
			ends("Unlocked", "It connects. Aysel's code is what is missing")
			b.at(func() { x.peers[0].Unlocked = x.now.Add(4 * time.Hour).Unix() })
			p.lookNow()
			p.reloaded(8*time.Second, "it is unlocked")
			ends("", "It does connect. Which place does not open?")

			// The app of Wiki does not answer, and then does. The answer to
			// the question loads the page anew, not its next check.
			b.at(func() { x.apps.err = appcert.ErrNoAnswer })
			p.must(p.eval(`for (let i = setInterval(() => {}, 1e6); i > 0; i--) clearInterval(i)`, nil))
			p.click("[data-ask-app]")
			p.reloaded(8*time.Second, "what the app said")
			p.waitFor(`document.querySelector(".may .state.warn")?.textContent === "No answer"`, "No answer")
			ends("", "It does connect. Which place does not open?")
			b.at(func() { x.apps.err = appcert.ErrNotHTTPS })
			p.click("[data-ask-app]")
			p.reloaded(8*time.Second, "what the app says now")
			p.waitFor(`document.querySelector(".may li:nth-child(2) .state.on")?.textContent === "It answers"`, "It answers")
			ends("", "It does connect. Which place does not open?")

			p.calm()

			// Borte cannot ask: it says so beside the place, and the page stays.
			b.at(func() { x.apps.err = errors.New("borte-proxy went away") })
			p.click("[data-ask-app]")
			p.waitFor(`document.querySelector("[data-ask-say]")?.checkVisibility() && document.querySelector("[data-ask-say]").textContent.length > 20`, "why it could not ask")
			if got := p.text("[data-ask-app]", false); got != "Ask again: Wiki" || !p.marked() {
				t.Errorf("after a refused question its button says %q", got)
			}
			p.click(".back")
			p.at("/devices")
		})
	}
}
