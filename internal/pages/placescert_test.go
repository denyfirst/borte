package pages

import (
	"crypto/x509/pkix"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/audit"
	"github.com/denyfirst/borte/internal/issuer"
)

// TestTheWebPlacesCardFollowsThePagesCard: with borted's word on the web
// places' wildcard, the gate's page shows two certificates, each named
// above its title, the pages' first; the web places' card says what Borte
// does while there is none yet, waits for the pages' account without
// calling it a failure, says which CAA record refuses a wildcard, names
// borte-proxy when it does not answer, and offers no CAA record of its own.
// The menu marks the gate for the card that needs a look most, and says
// which; one that waits for its first certificate needs none.
func TestTheWebPlacesCardFollowsThePagesCard(t *testing.T) {
	l := newLab(t)
	token, _ := l.signIn("Leyla Aliyeva", leylaAt)
	at := func(d time.Duration) string {
		u := l.now.Add(d).UTC()
		return fmt.Sprintf(`<time datetime="%s" data-local>%s</time>`, u.Format(time.RFC3339), when(u))
	}
	wild := []string{"*." + name}
	pagesOK := Cert{Leaf: leafFrom(t, letsEncrypt, []string{name}, l.now.Add(60*day), nil), Ours: true, Orders: "Let's Encrypt", Next: l.now.Add(30 * day), CAA: caa, Renew: true}
	ours := func(left time.Duration) Cert {
		return Cert{Leaf: leafFrom(t, letsEncrypt, wild, l.now.Add(left), nil), Ours: true, Orders: "Let's Encrypt"}
	}
	with := func(c Cert, edit func(*Cert)) Cert { edit(&c); return c }
	const (
		proxySilent = "borte-proxy does not say which certificate it holds; see: journalctl -u borte-proxy"
		caaRefused  = "the domain's CAA record does not allow this Let's Encrypt account"
		madeBy      = `<dt>Key</dt><dd>ECDSA P-256, made by <span class="mono">borte-proxy</span> and never sent anywhere, not even to Borte's other parts</dd>`
		provedBy    = `<dt>Proved by</dt><dd>The same DNS record as these pages' certificate, so install asked for nothing more</dd>`
		placesNote  = `Root can put one of its own in place here too, with <code>sudo borte certificate --places --chain FILE --key FILE</code>. The names under it stay out of public logs either way.`
		backNote    = `To let Borte get one from Let's Encrypt and renew it, root runs <code>sudo borte certificate --lets-encrypt</code> on the server. A new one of root's own goes in with <code>sudo borte certificate --places --chain FILE --key FILE</code>. The names under it stay out of public logs either way.`
		refuse      = "Until then, browsers refuse the web places.</p>"
	)
	for what, c := range map[string]struct {
		cert        Cert
		tone        string
		says, lacks []string
	}{
		"the first on its way": {Cert{Orders: "Let's Encrypt", Running: "Waiting a few minutes until every name server has the record", Renew: true}, "wait",
			[]string{"<h3>No certificate yet</h3>", `<use href="/assets/icons.svg#i-clock"/></svg>Getting one from Let&#39;s Encrypt</span>`,
				"Borte is getting it now, at the step “Waiting a few minutes until every name server has the record”. Until it comes, browsers refuse the web places.</p>",
				`<dt>Names</dt><dd class="mono">*.` + name + `</dd>`, provedBy, madeBy, placesNote},
			[]string{"Valid until", `class="life"`, "SHA-256", "CAA record", "From ", "Renew now", "Getting a new certificate"}},
		"none begun yet": {Cert{Orders: "Let's Encrypt", Next: l.now.Add(time.Hour), Renew: true}, "wait",
			[]string{"Borte gets it on its own, next around " + at(time.Hour) + ". Until it comes, browsers refuse the web places.</p>",
				`data-renew="places">Renew now</button>`},
			[]string{"banner bad", "The last try"}},
		"by hand, none yet": {Cert{Orders: "Let's Encrypt", Hand: true, Next: l.now}, "warn",
			[]string{"Needs a record</span>", "It needs a record that you write at your DNS host. It takes about ten minutes, most of them waiting. Until then, browsers refuse the web places.</p>",
				"A second value beside the record of these pages' certificate, which you write by hand too", "<code>sudo borte certificate --lets-encrypt</code> shows the record", madeBy},
			[]string{"on its own", "Getting one", "Renew now", "new record", "install asked"}},
		"by hand, none yet, asked for": {Cert{Orders: "Let's Encrypt", Hand: true, Record: handShown(1, issuer.SeenNone), Next: l.now}, "warn",
			[]string{"Waits for its record</span>", "Borte goes on by itself once its record, above, is there. " + refuse}, []string{"Needs a", "Getting one"}},
		"by hand, none yet, its record there": {Cert{Orders: "Let's Encrypt", Hand: true, Record: handShown(1, issuer.SeenAll), Next: l.now}, "warn",
			[]string{"Its record is there</span>", "Borte gets a new one by itself, now that its record is there. " + refuse}, []string{"Needs a", "Waits for"}},
		"by hand, due": {with(ours(13*day), func(c *Cert) { c.Hand, c.Next = true, l.now }), "warn",
			[]string{"Needs a new record</span>", "To renew it, change one record at your DNS host."}, []string{"Renews on its own"}},
		"by hand, ended": {with(ours(-day), func(c *Cert) { c.Hand, c.Next = true, l.now }), "bad",
			[]string{"The certificate has ended, so browsers refuse the web places until then.</p>"}, []string{"these pages until"}},
		"waiting for the pages' certificate": {Cert{Orders: "Let's Encrypt", WaitsForPages: true, Renew: true, Next: l.now.Add(time.Hour),
			Failed: "there is no account at Let's Encrypt yet; it comes with the pages' certificate", FailedAt: l.now.Add(-time.Minute)}, "wait",
			[]string{`<use href="/assets/icons.svg#i-clock"/></svg>Waits for these pages' certificate</span>`,
				`<div class="banner" role="status"><svg class="icon" aria-hidden="true"><use href="/assets/icons.svg#i-info"/></svg><p>Borte's Let&#39;s Encrypt account comes with these pages' certificate, so this one waits for it, and Borte asks again as soon as it is in place. ` + refuse,
				provedBy, madeBy},
			[]string{"The last try", "no account", "Renew now", "Getting one from", "banner bad", "Borte gets it on its own"}},
		"the CAA record refuses wildcards": {Cert{Orders: "Let's Encrypt", Failed: caaRefused, FailedAt: l.now.Add(-time.Minute), CAARefused: true, CAA: caa,
			Next: l.now.Add(time.Hour), Renew: true, RenewFrom: l.now.Add(14 * time.Minute)}, "bad",
			[]string{`<div class="banner bad" role="alert">`,
				"The last try, " + at(-time.Minute) + ", failed: the domain&#39;s CAA record does not allow this Let&#39;s Encrypt account. Borte tries again around " + at(time.Hour) +
					`. A record <code>issuewild ";"</code> at <span class="mono">` + name + `</span>, which install advised, refuses every wildcard: remove that one at your DNS host, and keep the <code>issue</code> record. ` + refuse,
				fmt.Sprintf(`data-renew="places" data-from="%d" aria-describedby="renew-later-places" disabled>Renew now</button>`, l.now.Add(14*time.Minute).Unix()),
				`<span class="renew-later" id="renew-later-places" title="Fifteen minutes after the last try">`},
			[]string{"CAA record</dt>", "The CAA record below", "Borte gets it on its own"}},
		"borte-proxy silent, none yet": {Cert{Orders: "Let's Encrypt", Failed: proxySilent, Next: l.now.Add(time.Hour)}, "bad",
			[]string{"Borte cannot get one: " + proxySilent + ". Borte tries again around " + at(time.Hour) + ". " + refuse},
			[]string{"Renew now", "Borte cannot renew it"}},
		"borte-proxy silent": {with(ours(49*day), func(c *Cert) { c.Failed, c.Next = proxySilent, l.now.Add(time.Hour) }), "warn",
			[]string{`<span class="chip">From Let&#39;s Encrypt</span>`, `<use href="/assets/icons.svg#i-alert"/></svg>Not renewing</span>`,
				`<div class="banner warn" role="alert">`, "Borte cannot renew it: " + proxySilent + ". Borte tries again around " + at(time.Hour) + ".</p>",
				"Valid until", "49 days left", provedBy, madeBy, "<dt>SHA-256</dt>"},
			[]string{"Renew now", "Renews on its own", "browsers refuse", "No certificate yet"}},
		"Borte's, renewed on its own": {with(ours(60*day), func(c *Cert) { c.Next, c.CAA, c.Renew = l.now.Add(30*day), caa, true }), "ok",
			[]string{`<use href="/assets/icons.svg#i-check"/></svg>Renews on its own</span>`, provedBy, madeBy, placesNote, `data-renew="places">Renew now</button>`},
			[]string{"banner", "CAA record", "_acme-challenge", "made on this server", "--lets-encrypt"}},
		"ended after a failure": {with(ours(-day), func(c *Cert) { c.Failed, c.FailedAt = "borte-certd did not answer", l.now.Add(-time.Hour) }), "bad",
			[]string{"The certificate has ended, so browsers refuse the web places.</p>"}, []string{"browsers refuse these pages"}},
		"root's own": {Cert{Leaf: leafFrom(t, pkix.Name{Organization: []string{"Sectigo Limited"}}, wild, l.now.Add(200*day), nil)}, "ok",
			[]string{"Put in place by root</span>", `<span class="chip none">Borte does not renew it</span>`, "<dt>Key</dt><dd>ECDSA P-256</dd>", backNote},
			[]string{"Proved by", "borte-proxy", "banner", "here too"}},
		"root's own, twenty days before the end": {Cert{Leaf: leafFrom(t, pkix.Name{Organization: []string{"Sectigo Limited"}}, wild, l.now.Add(20*day), nil)}, "warn",
			[]string{`<div class="banner warn" role="status">`, "It ends <span data-ticks>in 20 days</span>, and Borte does not renew a certificate root put in place.", backNote},
			[]string{"Renew now", "here too"}},
		"root's own, ended": {Cert{Leaf: leafFrom(t, pkix.Name{Organization: []string{"Sectigo Limited"}}, wild, l.now.Add(-time.Second), nil)}, "bad",
			[]string{"It has ended, so browsers refuse the web places until a new one is in place."}, []string{"these pages until"}},
		"none, with renewals off": {Cert{}, "wait",
			[]string{"<h3>No certificate yet</h3>", `<span class="chip none">Renewals off</span>`,
				"Borte gets none while renewals are off. Until root puts one in place, browsers refuse the web places.</p>", backNote},
			[]string{"Proved by", "<dt>Key</dt>", "Renew now", "Getting one", "Borte does not renew it"}},
	} {
		l.cert = func(*bolt.Tx) Cert { return pagesOK }
		l.placesCert = func(*bolt.Tx) (Cert, bool) { return c.cert, true }
		l.serve()
		gate := l.page(token, "/gate")
		section := gate[strings.Index(gate, "<h2>Certificates</h2>"):]
		section = section[:strings.Index(section, "</section>")]
		// The pages' card first, then the web places', each named.
		pagesAt, placesAt := strings.Index(section, `<p class="eyebrow">These pages</p>`), strings.Index(section, `<p class="eyebrow">Web places</p>`)
		cards := 2
		if c.cert.Waits() {
			cards = 3 // its record's card, before both
			pagesAt, placesAt = strings.LastIndex(section, `<p class="eyebrow">These pages</p>`), strings.LastIndex(section, `<p class="eyebrow">Web places</p>`)
		}
		if pagesAt < 0 || placesAt < pagesAt || strings.Count(section, `<div class="card cert"`) != cards {
			t.Fatalf("%s: the cards:\n%s", what, section)
		}
		card := section[strings.LastIndex(section[:placesAt], `<div class="card cert"`):]
		mark := map[string]string{"ok": "lock", "wait": "clock", "warn": "alert", "bad": "alert"}[c.tone]
		for _, s := range append(c.says, `<div class="card cert" data-tone="`+c.tone+`">`, `<use href="/assets/icons.svg#i-`+mark+`"/></svg></span>`) {
			if !strings.Contains(card, s) {
				t.Errorf("%s: the card lacks %q:\n%s", what, s, card)
			}
		}
		for _, s := range c.lacks {
			if strings.Contains(card, s) {
				t.Errorf("%s: the card says %q:\n%s", what, s, card)
			}
		}
		// The pages' card keeps its own words, record and Renew now.
		pagesCard := section[:strings.LastIndex(section[:placesAt], `<div class="card cert"`)]
		holds(t, pagesCard, "made on this server", `<code class="caa">`, "data-renew>Renew now</button>", "These pages never take a private key.")
		if strings.Contains(pagesCard, "borte-proxy") || strings.Contains(pagesCard, "--places") {
			t.Errorf("%s: the pages' card speaks of the web places:\n%s", what, pagesCard)
		}
		// The menu marks the gate while the web places' card needs a look.
		people := l.page(token, "/people")
		want := ""
		if c.tone == "warn" || c.tone == "bad" {
			want = `<span class="nav-mark ` + c.tone + `" title="The web places&#39; certificate needs a look"><span class="visually-hidden">: the web places&#39; certificate needs a look</span></span>`
		}
		if got := strings.Contains(people, "nav-mark"); got != (want != "") || want != "" && !strings.Contains(people, want) {
			t.Errorf("%s: the menu's mark is wrong:\n%s", what, people[strings.Index(people, "The gate</span>"):][:300])
		}
	}

	// The worse card marks the menu, and names itself; between two alike,
	// the pages' first.
	pagesBad := Cert{Leaf: leafFrom(t, pkix.Name{Organization: []string{"Sectigo Limited"}}, []string{name}, l.now.Add(3*day), nil)}
	placesWarn := Cert{Leaf: leafFrom(t, letsEncrypt, wild, l.now.Add(60*day), nil), Ours: true, Orders: "Let's Encrypt", Failed: "borte-certd did not answer", FailedAt: l.now}
	placesBad := Cert{Orders: "Let's Encrypt", Failed: caaRefused, FailedAt: l.now, CAARefused: true}
	for what, c := range map[string]struct {
		pages, places Cert
		tone, says    string
	}{
		"the web places' worse": {pagesOK, placesBad, "bad", "The web places&#39; certificate needs a look"},
		"the pages' worse":      {pagesBad, placesWarn, "bad", "The certificate needs a look"},
		"both as bad":           {pagesBad, placesBad, "bad", "The certificate needs a look"},
		"both fine":             {pagesOK, ours(60 * day), "", ""},
	} {
		l.cert = func(*bolt.Tx) Cert { return c.pages }
		l.placesCert = func(*bolt.Tx) (Cert, bool) { return c.places, true }
		l.serve()
		people := l.page(token, "/people")
		if c.tone == "" {
			if strings.Contains(people, "nav-mark") {
				t.Errorf("%s: a mark", what)
			}
			continue
		}
		if !strings.Contains(people, `<span class="nav-mark `+c.tone+`" title="`+c.says+`">`) {
			t.Errorf("%s: the mark is not %s, %q", what, c.tone, c.says)
		}
	}

	// Without the web places' card, the pages' stands alone, unnamed; the
	// pages' card never waits for itself.
	for what, places := range map[string]func(*bolt.Tx) (Cert, bool){
		"no word": nil, "no renewer": func(*bolt.Tx) (Cert, bool) { return Cert{Orders: "Let's Encrypt"}, false },
	} {
		l.cert = func(*bolt.Tx) Cert {
			return with(pagesOK, func(c *Cert) { c.WaitsForPages, c.Failed, c.FailedAt = true, "there is no account", l.now })
		}
		l.placesCert = places
		l.serve()
		gate, _, _ := strings.Cut(l.page(token, "/gate"), `id="backups"`)
		if !strings.Contains(gate, "<h2>Certificate</h2>") || strings.Contains(gate, "Certificates</h2>") || strings.Contains(gate, `class="eyebrow">These pages`) ||
			strings.Count(gate, `<div class="card cert"`) != 1 || !strings.Contains(gate, "The last try, ") || strings.Contains(gate, "Waits for these pages") {
			t.Errorf("%s: the page:\n%s", what, gate)
		}
	}
	// With no pages' certificate, the web places' card stands alone.
	l.cert = func(*bolt.Tx) Cert { return Cert{} }
	l.placesCert = func(*bolt.Tx) (Cert, bool) { return Cert{Orders: "Let's Encrypt"}, true }
	l.serve()
	if gate, _, _ := strings.Cut(l.page(token, "/gate"), `id="backups"`); !strings.Contains(gate, "<h2>Certificate</h2>") || strings.Count(gate, `<div class="card cert"`) != 1 ||
		strings.Contains(gate, `<p class="eyebrow">Web places</p>`) || !strings.Contains(gate, "No certificate yet") {
		t.Errorf("the web places' card alone:\n%s", gate)
	}
}

// TestTheWebPlacesCardEscapesWhatItShows: what borted says of the web
// places' certificate reaches the page as text.
func TestTheWebPlacesCardEscapesWhatItShows(t *testing.T) {
	l := newLab(t)
	token, _ := l.signIn("Leyla Aliyeva", leylaAt)
	for _, c := range []Cert{
		{Orders: `<i>CA</i>`, Failed: `<script>alert(1)</script>`, FailedAt: l.now, Running: "<u>step</u>", CAARefused: true},
		{Orders: `<i>CA</i>`, WaitsForPages: true},
		{Leaf: leafFrom(t, pkix.Name{Organization: []string{`<img src=x>`}}, []string{"*." + name, "<b>x</b>.example.org"}, l.now.Add(day), nil),
			Ours: true, Orders: `<i>CA</i>`, Failed: `<script>alert(1)</script>`},
	} {
		l.placesCert = func(*bolt.Tx) (Cert, bool) { return c, true }
		l.serve()
		gate := l.page(token, "/gate")
		card := gate[strings.Index(gate, "<h2>Certificate"):]
		card = card[:strings.Index(card, "</section>")]
		for _, bad := range []string{"<img", "<b>", "<i>", "<script>", "<u>"} {
			if strings.Contains(card, bad) {
				t.Fatalf("the card holds %q:\n%s", bad, card)
			}
		}
	}
}

// TestRenewNowAsksForTheCertificateItIsOn: each card's Renew now reaches
// that certificate's renewer alone, and the record names which; without
// the web places' renewer, theirs is refused like the pages' with none,
// and a malformed body reaches neither.
func TestRenewNowAsksForTheCertificateItIsOn(t *testing.T) {
	l := newLab(t)
	token, csrf := l.signIn("Leyla Aliyeva", leylaAt)
	records := len(l.all())
	pagesAsked, placesAsked := 0, 0
	l.renew = func(record func() error) error { pagesAsked++; return record() }
	l.serve()
	renew := func(path, body string) (int, reply) {
		t.Helper()
		w := l.change(token, csrf, path, body)
		return w.Code, said(t, w)
	}
	if code, r := renew("/api/certificate/places/renew", `{}`); code != http.StatusConflict || r != (reply{Say: sayRenewOff}) || pagesAsked != 0 {
		t.Errorf("with no web places' renewer: %d %+v, the pages' asked %d times", code, r, pagesAsked)
	}
	l.renewPlaces = func(record func() error) error { placesAsked++; return record() }
	l.serve()
	for _, body := range []string{``, `[]`, `null`, `{"which":"pages"}`, `{} {}`} {
		if code, r := renew("/api/certificate/places/renew", body); code != http.StatusBadRequest || r.Say != sayRead {
			t.Errorf("%q: %d %+v", body, code, r)
		}
	}
	if pagesAsked+placesAsked != 0 || len(l.all()) != records {
		t.Fatalf("a malformed body reached borted: %d %d", pagesAsked, placesAsked)
	}
	for _, c := range []struct {
		path, whose  string
		pages, place int
	}{
		{"/api/certificate/places/renew", "the web places'", 0, 1},
		{"/api/certificate/renew", "the pages'", 1, 1},
	} {
		if code, r := renew(c.path, `{}`); code != http.StatusOK || r != (reply{}) {
			t.Fatalf("%s: %d %+v", c.path, code, r)
		}
		if pagesAsked != c.pages || placesAsked != c.place {
			t.Errorf("%s: the pages' renewer asked %d times, the web places' %d", c.path, pagesAsked, placesAsked)
		}
		all := l.all()
		got := all[len(all)-1]
		if got.Action != "certificate-renew" || got.Outcome != audit.Done || got.Say != "Leyla Aliyeva asked Borte to renew "+c.whose+" certificate now." {
			t.Errorf("%s: the record: %+v", c.path, got)
		}
	}
	// The web places' refusals are said as the pages' are.
	l.renewPlaces = func(func() error) error { return &RenewLater{At: l.now.Add(9 * time.Minute)} }
	l.serve()
	if code, r := renew("/api/certificate/places/renew", `{}`); code != http.StatusConflict || r.Until != l.now.Add(9*time.Minute).Unix() {
		t.Errorf("a web places' Renew now too soon: %d %+v", code, r)
	}
}
