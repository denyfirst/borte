package pages

import (
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

// TestBrowserThePagesFollowTheCertificateOnItsWay: on a phone and on a
// laptop, while the web places' first certificate is on its way, the
// Places page and an unlocked device's page have nothing to press on a web
// place's name, and "See why" leads to the certificates on the gate's page
// once it did not come. When it is there, both pages turn the names into
// links with nobody touching them. Long names stay inside their card, and
// no page scrolls sideways.
func TestBrowserThePagesFollowTheCertificateOnItsWay(t *testing.T) {
	br := startBrowser(t)
	const sideways = `String(document.documentElement.scrollWidth - document.documentElement.clientWidth)`
	for _, s := range []screen{phoneScreen, laptopScreen} {
		u := newUnlockLab(t)
		said := Cert{Orders: "Let's Encrypt", Running: "Waiting a few minutes until every name server has the record"}
		u.placesCert = func(*bolt.Tx) (Cert, bool) { return said, true }
		u.addsWeb(map[string]string{"wiki": "Wiki", "minutes": "The wiki of the whole company, with the minutes of every meeting"})
		u.onlyWeb()
		b := browse(t, u.lab, u.unlockPagesAt)
		b.at(func() { b.as = hisAt; u.lockAll() })
		read := func(p *tab, js string) string { t.Helper(); return p.text(js, true) }
		fits := func(p *tab, when string) {
			t.Helper()
			if got := read(p, `JSON.stringify([...document.querySelectorAll(".unlock-places .chip, .place-card .check, .how-where")].filter((c) => {
				const box = c.closest(".card").getBoundingClientRect(), r = c.getBoundingClientRect();
				return r.left < box.left || r.right > box.right || r.width === 0;
			}).map((c) => c.textContent)) + " " + `+sideways); got != "[] 0" {
				t.Errorf("%dpx, %s: past the card: %s", s.width, when, got)
			}
		}

		p := b.open(br, t, b.device, s, false)
		p.visit("/")
		var code string
		b.at(func() { code = u.codeOf(u.rauf) })
		p.typeCode("", code)
		p.waitFor(openUntil, "the device to open")
		const places = `[...document.querySelectorAll(".unlock-label")].map((e) => e.textContent).join(", ") + " " + document.querySelectorAll(".unlock-places a").length + " " + document.querySelector(".tunnel-end:last-child .tunnel-addr").textContent`
		if got := read(p, places); got != "Ready in a few minutes 0 not ready yet" {
			t.Fatalf("%dpx: unlocked, on its way: %s", s.width, got)
		}
		fits(p, "unlocked, on its way")

		q := b.open(br, t, b.admin, s, false)
		q.visit("/sign-in")
		b.at(func() { code = u.code("Leyla Aliyeva") })
		q.typeCode("form[data-sign-in]", code)
		q.at("/")
		q.visit("/places")
		const cards = `document.querySelectorAll(".how-where.web b").length + " " + document.querySelectorAll(".how-where.web a").length + " " + document.querySelectorAll(".place-card .check").length`
		if got := read(q, cards); got != "2 0 2" {
			t.Fatalf("%dpx: the Places page, on its way: %s", s.width, got)
		}
		fits(q, "the Places page, on its way")

		p.mark()
		q.mark()
		b.at(func() { said = Cert{Orders: "Let's Encrypt", Failed: "borte-certd did not answer", FailedAt: u.now} })
		q.lookNow()
		q.reloaded(5*time.Second, "it did not come")
		fits(q, "the Places page, it did not come")
		p.lookNow()
		p.reloaded(5*time.Second, "it did not come")
		if got := read(p, places); got != "Not ready yet 0 not ready yet" {
			t.Fatalf("%dpx: unlocked, it did not come: %s", s.width, got)
		}
		q.click(".place-card .check a")
		q.waitFor(`location.pathname + location.hash === "/gate#certificates"`, "the gate's certificates")
		q.waitFor(`document.querySelector("#certificates").getBoundingClientRect().top < innerHeight`, "the certificates on the screen")
		q.visit("/places")

		p.mark()
		q.mark()
		b.at(func() {
			said = Cert{Orders: "Let's Encrypt", Ours: true, Leaf: leafFrom(t, letsEncrypt, []string{"*." + browserHost}, u.now.Add(60*day), nil)}
		})
		p.lookNow()
		p.reloaded(5*time.Second, "the certificate to come")
		if got := read(p, places); got != "Open with your code 2 open now" {
			t.Fatalf("%dpx: unlocked, once it is there: %s", s.width, got)
		}
		q.lookNow()
		q.reloaded(5*time.Second, "the certificate to come")
		if got := read(q, cards); got != "0 2 2" {
			t.Fatalf("%dpx: the Places page, once it is there: %s", s.width, got)
		}
		p.calm()
		q.calm()
	}
}
