package pages

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/issuer"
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

// TestBrowserTheRecordIsShownCopiedAndLookedFor: on a laptop and on a phone,
// one button shows both records, each part is copied as it has to be written,
// and the page follows a look by itself, without scrolling sideways.
func TestBrowserTheRecordIsShownCopiedAndLookedFor(t *testing.T) {
	br := startBrowser(t)
	for _, s := range []screen{laptopScreen, phoneScreen} {
		l := newLab(t)
		pages := Cert{Leaf: leafFrom(t, letsEncrypt, []string{name}, l.now.Add(13*day), nil), Ours: true, Orders: "Let's Encrypt", Hand: true, Next: l.now.Add(-day)}
		places := Cert{Places: true, Orders: "Let's Encrypt", Hand: true}
		asked := 0
		l.cert = func(*bolt.Tx) Cert { return pages }
		l.placesCert = func(*bolt.Tx) (Cert, bool) { return places, true }
		l.askRecord = func(record func() error) error {
			asked++
			pages.Looking, places.Looking = true, true
			if pages.Waits() {
				return nil // a look is not recorded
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
		fits := func(when string) {
			t.Helper()
			if got := read(`String(document.documentElement.scrollWidth - document.documentElement.clientWidth)`); got != "0" {
				t.Errorf("%dpx, %s: the page scrolls sideways by %s", s.width, when, got)
			}
		}
		const button = `.cert [data-renew="record"]`
		if got := read(`[...document.querySelectorAll('` + button + `')].map((b) => b.innerText.trim()).join("|")`); got != "Show the record" {
			t.Fatalf("%dpx: the cards' buttons are %q", s.width, got)
		}
		p.click(button)
		b.audited("Leyla Aliyeva asked for the DNS record of the next certificate.")
		b.at(func() {
			pages.Record, places.Record = handShown(0, issuer.SeenOther), handShown(1, issuer.SeenOther)
			pages.Looking, places.Looking = false, false
		})
		p.waitFor(`document.querySelector("dl.record")`, "the record")
		fits("with both records")

		// Each part goes to the clipboard as it stands, with no space around it,
		// and the button says so.
		p.must(p.eval(`window.copied = []; Object.defineProperty(navigator, "clipboard", {configurable: true, value: {writeText: async (v) => { window.copied.push(v); }}})`, nil))
		for i, want := range []string{"_acme-challenge.gate", strings.Repeat("a", 43), strings.Repeat("b", 43)} {
			var got string
			p.must(p.eval(fmt.Sprintf(`(async () => {
				const b = document.querySelectorAll("[data-copies]")[%d];
				b.click();
				await new Promise((r) => setTimeout(r));
				return window.copied.at(-1) + "|" + b.firstElementChild.textContent;
			})()`, i), &got))
			if got != want+"|Copied" {
				t.Errorf("%dpx: button %d: %q", s.width, i, got)
			}
		}
		// Where the browser does not let the page copy, the value is selected.
		p.must(p.eval(`navigator.clipboard.writeText = async () => { throw new Error("no"); }`, nil))
		p.must(p.eval(`document.querySelectorAll("[data-copies]")[1].click()`, nil))
		p.waitFor(`getSelection().toString() === "`+strings.Repeat("a", 43)+`"`, "the value selected")

		// A look: the page says that it runs, and what it found.
		p.click(button)
		p.waitFor(`document.querySelector('`+button+`').disabled && document.querySelector('`+button+`').innerText.trim() === "Looking…"`, "the look")
		b.at(func() {
			pages.Record.Seen = issuer.SeenAll
			pages.Looking, places.Looking, pages.Looked, places.Looked = false, false, l.now, l.now
		})
		p.waitFor(`document.querySelector('`+button+`').innerText.trim() === "Look again"`, "what it found")
		if got := read(`document.querySelector(".cert .banner p").textContent`); !strings.HasPrefix(got, "One of the two values is there, and the other not yet.") {
			t.Errorf("%dpx: after the look the card says %q", s.width, got)
		}
		fits("with one of two there")
		questions, records := 0, 0
		b.at(func() {
			questions = asked
			for _, r := range l.all() {
				if r.Action == "certificate-record" {
					records++
				}
			}
		})
		if questions != 2 || records != 1 {
			t.Errorf("%dpx: asked %d times, recorded %d", s.width, questions, records)
		}
		p.calm()
	}
}
