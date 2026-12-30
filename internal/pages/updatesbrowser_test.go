package pages

import (
	"testing"
	"time"

	"github.com/denyfirst/borte/internal/newest"
	"github.com/denyfirst/borte/internal/updates"
)

// TestBrowserTheUpdatesCardLooksAndFollows: on a laptop and on a phone, Check
// now asks for one look, says that Borte is asking, and shows by itself what
// came of it. The switch for the daily look asks for a fresh code first, and
// given up there, it stays as it was. No state of the card makes the page
// scroll sideways or stands out of the card.
func TestBrowserTheUpdatesCardLooksAndFollows(t *testing.T) {
	br := startBrowser(t)
	for _, s := range []screen{laptopScreen, phoneScreen} {
		l := newLab(t)
		l.release = "v0.2.0"
		b := browse(t, l, nil)
		p := b.open(br, t, b.admin, s, false)
		p.visit("/sign-in")
		var code string
		b.at(func() { l.now = l.now.Add(time.Minute); code = l.code("Leyla Aliyeva") })
		p.typeCode("form[data-sign-in]", code)
		p.at("/")
		p.visit("/gate")
		read := func(js string) string { t.Helper(); return p.text(js, true) }
		look := func(when, title, mark string) {
			t.Helper()
			if got := read(`String(document.documentElement.scrollWidth - document.documentElement.clientWidth)`); got != "0" {
				t.Errorf("%dpx, %s: the page scrolls sideways by %s", s.width, when, got)
			}
			if got := read(`document.querySelector("#updates h3").firstChild.textContent.trim()`); got != title {
				t.Errorf("%dpx, %s: the card is headed %q", s.width, when, got)
			}
			if got := read(`document.querySelector(".nav-mark")?.className ?? ""`); got != mark {
				t.Errorf("%dpx, %s: the menu's mark is %q", s.width, when, got)
			}
			if got := read(`String([...document.querySelectorAll("#updates *")].filter((e) => { if (!e.getClientRects().length) return false; const r = e.getBoundingClientRect(), c = document.querySelector("#updates .card").getBoundingClientRect(); return r.right > c.right + 1 || r.left < c.left - 1; }).length)`); got != "0" {
				t.Errorf("%dpx, %s: %s things stand out of the card", s.width, when, got)
			}
		}
		const now, daily = "[data-look-now]", "[data-look-daily]"
		on := func() string {
			t.Helper()
			return read(`document.querySelector("[data-look-daily]").getAttribute("aria-checked")`)
		}
		state := func() (s newest.State) { t.Helper(); b.at(func() { s = l.updatesState() }); return s }
		// ends is what borted finds once it looked.
		ends := func(what string, found newest.State) {
			t.Helper()
			p.mark()
			b.at(func() { l.knowsOfUpdates(found) })
			p.reloaded(5*time.Second, what) // by itself: it looks every two seconds
		}
		look("before", "Nobody has looked for a newer Borte", "")

		p.mark()
		p.click(now)
		p.reloaded(5*time.Second, "the look that was asked for")
		if got := state(); !got.Asked || got.Daily {
			t.Fatalf("%dpx: Check now left %+v", s.width, got)
		}
		if got := read(`document.querySelector("#updates .banner").innerText.trim() + "/" + document.querySelector("[data-look-now]").disabled`); got != "Borte is asking GitHub now./true" {
			t.Errorf("%dpx: as it looks, the card says %q", s.width, got)
		}
		look("as it looks", "Nobody has looked for a newer Borte", "")
		at := l.now.Unix()
		out := newest.State{Tried: at, Looked: at, Named: "v0.3.0", Newest: "v0.3.0", Since: at}
		ends("the newer one", out)
		look("a newer one", "Borte v0.3.0 is out", "nav-mark warn")

		// The switch, eleven minutes on: given up at the code, nothing changes.
		b.at(func() { l.now = l.now.Add(11 * time.Minute) })
		const fresh = `[data-dialog="fresh"]`
		p.click(daily)
		p.waitFor(`!document.querySelector('`+fresh+`').hidden`, "the code asked for")
		p.press("Escape")
		p.waitFor(`document.querySelector('`+fresh+`').hidden && !document.querySelector("[data-look-daily]").disabled`, "the switch on again")
		if on() != "false" || state() != func() newest.State { o := out; o.By = updates.ReleaseKey; return o }() {
			t.Fatalf("%dpx: given up, the switch is %s: %+v", s.width, on(), state())
		}
		p.mark()
		p.click(daily)
		p.waitFor(`!document.querySelector('`+fresh+`').hidden`, "the code asked for")
		b.at(func() { code = l.code("Leyla Aliyeva") })
		p.typeCode("form[data-fresh-form]", code)
		b.audited("Leyla Aliyeva had the gate look for a newer Borte every day.")
		p.reloaded(5*time.Second, "the switch turned on")
		if got := state(); on() != "true" || !got.Daily || !got.Asked {
			t.Fatalf("%dpx: turned on, the switch is %s: %+v", s.width, on(), got)
		}

		out.Daily = true
		for _, c := range []struct {
			title, mark string
			change      func(*newest.State)
		}{
			{"Do not upgrade now", "nav-mark bad", func(s *newest.State) { s.Unsigned, s.Failing, s.Why = at, at, updates.NotSigned }},
			{"v0.3.0 is no longer the newest on GitHub", "nav-mark warn", func(s *newest.State) { s.Back, s.Named = at, "v0.1.0" }},
			{"Borte could not look since", "nav-mark warn", func(s *newest.State) {
				s.Named, s.Newest, s.Since = "v0.2.0", "v0.2.0", 0
				s.Looked, s.Failing = at-5*86400, at-4*86400
			}},
			{"This gate runs the newest Borte", "", func(s *newest.State) { s.Named, s.Newest = "v0.2.0", "v0.2.0" }},
		} {
			next := out
			c.change(&next)
			p.mark()
			b.at(func() { l.knowsOfUpdates(next) })
			p.lookNow()
			p.reloaded(5*time.Second, c.title)
			look(c.title, c.title, c.mark)
		}

		// Off again: the code typed a moment ago still counts.
		p.mark()
		p.click(daily)
		b.audited("Leyla Aliyeva ended the gate's daily look for a newer Borte.")
		p.reloaded(5*time.Second, "the switch turned off")
		if on() != "false" || state().Daily {
			t.Fatalf("%dpx: turned off, the switch is %s", s.width, on())
		}
		p.calm()
	}
}
