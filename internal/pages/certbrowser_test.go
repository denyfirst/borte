package pages

import (
	"errors"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

// TestBrowserEachCertificatesRenewNowAsksForItsOwn: on a laptop and on a
// phone, the gate's page shows the pages' and the web places' certificates
// without scrolling sideways. Each card's Renew now asks for its own
// certificate alone, and a refusal is said under the card it came from,
// not under the other.
func TestBrowserEachCertificatesRenewNowAsksForItsOwn(t *testing.T) {
	br := startBrowser(t)
	for _, s := range []screen{laptopScreen, phoneScreen} {
		l := newLab(t)
		pagesAsked, placesAsked := 0, 0
		l.cert = func(*bolt.Tx) Cert {
			return Cert{Leaf: leafFrom(t, letsEncrypt, []string{name}, l.now.Add(60*day), nil), Ours: true, Orders: "Let's Encrypt", Renew: true}
		}
		l.placesCert = func(*bolt.Tx) (Cert, bool) {
			return Cert{Orders: "Let's Encrypt", Next: l.now.Add(time.Hour), Renew: true}, true
		}
		l.renew = func(func() error) error { pagesAsked++; return &RenewLater{At: l.now.Add(9 * time.Minute)} }
		l.renewPlaces = func(record func() error) error {
			if placesAsked++; placesAsked == 1 {
				return errors.New("borte-certd: connection refused")
			}
			return record()
		}
		b := browse(t, l, nil)
		p := b.open(br, t, b.admin, s, false)
		p.visit("/sign-in")
		var code string
		b.at(func() { l.now = l.now.Add(time.Minute); code = l.code("Leyla Aliyeva") })
		p.typeCode("form[data-sign-in]", code)
		p.at("/")
		p.visit("/gate")
		read := func(js string) string { t.Helper(); return p.text(js, true) }
		if got := read(`[...document.querySelectorAll(".cert .eyebrow")].map((e) => e.textContent.trim()).join("|")`); got != "These pages|Web places" {
			t.Fatalf("%dpx: the cards are %q", s.width, got)
		}
		if got := read(`String(document.documentElement.scrollWidth - document.documentElement.clientWidth)`); got != "0" {
			t.Errorf("%dpx: the page scrolls sideways by %s", s.width, got)
		}
		said := func() string {
			t.Helper()
			return read(`[...document.querySelectorAll(".cert [data-renew-say]")].map((e) => e.hidden ? "-" : e.innerText.trim()).join("|")`)
		}

		// The pages' Renew now, refused for a few minutes: said under the
		// pages' card alone, and the web places' Renew now still open.
		p.click(`.cert [data-renew=""]`)
		p.waitFor(`!document.querySelector(".cert [data-renew-say]").hidden`, "the refusal")
		if got := said(); !strings.HasPrefix(got, "The last try was less than fifteen minutes ago, so Renew now waits until ") || !strings.HasSuffix(got, "|-") {
			t.Fatalf("%dpx: the cards say %q", s.width, got)
		}
		if got := read(`[...document.querySelectorAll(".cert [data-renew]")].map((b) => String(b.disabled)).join("|")`); got != "true|false" {
			t.Errorf("%dpx: the buttons are off: %s", s.width, got)
		}
		var asked [2]int
		b.at(func() { asked = [2]int{pagesAsked, placesAsked} })
		if asked != [2]int{1, 0} {
			t.Fatalf("%dpx: asked the pages' renewer %d times, the web places' %d", s.width, asked[0], asked[1])
		}

		// The web places' Renew now, failed: said under their card, and the
		// pages' refusal stays under the pages'.
		p.click(`.cert [data-renew="places"]`)
		p.waitFor(`!document.querySelectorAll(".cert [data-renew-say]")[1].hidden`, "the failure")
		if got := said(); !strings.HasPrefix(got, "The last try was less than fifteen minutes ago") || !strings.HasSuffix(got, "|"+sayFailed) {
			t.Fatalf("%dpx: the cards say %q", s.width, got)
		}

		// Asked again, it orders theirs, and says so.
		p.waitFor(`!document.querySelector('.cert [data-renew="places"]').disabled`, "the button on again")
		p.click(`.cert [data-renew="places"]`)
		b.audited("Leyla Aliyeva asked Borte to renew the web places' certificate now.")
		b.at(func() { asked = [2]int{pagesAsked, placesAsked} })
		if asked != [2]int{1, 2} {
			t.Fatalf("%dpx: asked the pages' renewer %d times, the web places' %d", s.width, asked[0], asked[1])
		}
		p.calm()
	}
}
