package pages

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/issuer"
)

const day = 24 * time.Hour

// leafFrom is a certificate for names until until, with key, from an
// issuer whose name is issuer.
func leafFrom(t testing.TB, issuer pkix.Name, names []string, until time.Time, key crypto.Signer) *x509.Certificate {
	t.Helper()
	caKey := ecKey(elliptic.P256())
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: issuer, NotBefore: until.Add(-400 * day), NotAfter: until.Add(400 * day),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, caKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	if ca, err = x509.ParseCertificate(der); err != nil {
		t.Fatal(err)
	}
	if key == nil {
		key = ecKey(elliptic.P256())
	}
	der, err = x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(2), DNSNames: names,
		NotBefore: until.Add(-90 * day), NotAfter: until}, ca, key.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return leaf
}

var letsEncrypt = pkix.Name{Organization: []string{"Let's Encrypt"}, CommonName: "E6"}

const caa = `0 issue "letsencrypt.org; validationmethods=dns-01; accounturi=https://acme-v02.api.letsencrypt.org/acme/acct/2318477203"`

// TestTheCertificateCardSaysWhereItCameFromAndWhatComesNext: the gate's
// page says who issued the certificate in use, whether Borte renews it and
// when, how the last try ended, and what root runs to change it; the card
// and the menu warn as the certificate nears its end or a try fails.
func TestTheCertificateCardSaysWhereItCameFromAndWhatComesNext(t *testing.T) {
	l := newLab(t)
	token, _ := l.signIn("Leyla Aliyeva", leylaAt)
	at := func(d time.Duration) string {
		u := l.now.Add(d).UTC()
		return fmt.Sprintf(`<time datetime="%s" data-local>%s</time>`, u.Format(time.RFC3339), when(u))
	}
	on := func(d time.Duration) string {
		u := l.now.Add(d).UTC()
		return fmt.Sprintf(`<time datetime="%s" data-local="date">%s</time>`, u.Format(time.RFC3339), u.Format("2 January 2006"))
	}
	const failed = `at the step "Waiting a few minutes until every name server has the record": the record did not reach every name server of its zone within ten minutes`
	ours := func(left time.Duration) Cert {
		return Cert{Leaf: leafFrom(t, letsEncrypt, []string{name}, l.now.Add(left), nil), Ours: true, Orders: "Let's Encrypt"}
	}
	own := func(left time.Duration) Cert {
		return Cert{Leaf: leafFrom(t, pkix.Name{Organization: []string{"Sectigo Limited"}}, []string{name}, l.now.Add(left), nil)}
	}
	with := func(c Cert, edit func(*Cert)) Cert {
		if edit != nil {
			edit(&c)
		}
		return c
	}
	// byHand is one of 90 days, whose next record is due two weeks before its end.
	byHand := func(left time.Duration) Cert {
		return with(ours(left), func(c *Cert) { c.Hand, c.Next = true, c.Leaf.NotAfter.Add(-14*day) })
	}
	const (
		button   = `<div class="actions"><button class="btn small" type="button" data-renew="record">Show the record</button></div>`
		needs    = `<span class="chip warn"><svg class="icon" aria-hidden="true"><use href="/assets/icons.svg#i-alert"/></svg>Needs a new record</span>`
		waitsFor = `<span class="chip"><svg class="icon" aria-hidden="true"><use href="/assets/icons.svg#i-clock"/></svg>Waits for its record</span>`
		shows    = `On the server, <code>sudo borte certificate --lets-encrypt</code> shows the record, also when these pages no longer open.</span>`
		chooses  = `To have Borte renew it on its own, root runs <code>sudo borte certificate --lets-encrypt</code> on the server and chooses another way.</span>`
	)
	const notRenewing = `<span class="chip warn"><svg class="icon" aria-hidden="true"><use href="/assets/icons.svg#i-alert"/></svg>Not renewing</span>`
	for what, c := range map[string]struct {
		cert        Cert
		tone        string
		says, lacks []string
	}{
		"Borte's, renewed on its own": {with(ours(60*day), func(c *Cert) { c.Next, c.CAA = l.now.Add(30*day), caa }), "ok",
			[]string{"Valid until " + on(60*day) + `<span class="cert-left" data-ticks>60 days left</span></h3>`,
				// Two thirds of its ninety days are left, and the bar says so.
				`<svg class="life" viewBox="0 0 1000 6" preserveAspectRatio="none" aria-hidden="true"><rect class="life-left" width="666" height="6" data-ticks/></svg>`,
				`<span class="chip">From Let&#39;s Encrypt</span>`,
				`<span class="chip ok"><svg class="icon" aria-hidden="true"><use href="/assets/icons.svg#i-check"/></svg>Renews on its own</span>`,
				`<svg class="icon" aria-hidden="true"><use href="/assets/icons.svg#i-clock"/></svg>Next try ` + on(30*day) + `</span>`,
				`<dt>Proved by</dt><dd>A DNS record at <span class="mono">_acme-challenge.` + name + `</span>`,
				"ECDSA P-256, made on this server and never sent anywhere",
				`<code class="caa">` + name + `. CAA 0 issue &#34;letsencrypt.org; validationmethods=dns-01; accounturi=https://acme-v02.api.letsencrypt.org/acme/acct/2318477203&#34;</code>`,
				"root runs <code>sudo borte certificate --chain FILE --key FILE</code> on the server, and Borte stops renewing. These pages never take a private key."},
			[]string{"banner", "--lets-encrypt", "The CAA record below would allow", "Renew now", "Put in place by root", "chip none"}},
		"Borte's, before it asks borte-certd when": {ours(60 * day), "ok",
			[]string{"Renews on its own</span>\n              </p>"}, []string{"Next try", "CAA record"}},
		"Borte's, a try that failed": {with(ours(60*day), func(c *Cert) { c.Failed, c.FailedAt, c.Next = failed, l.now.Add(-2*time.Hour), l.now.Add(2*time.Hour) }), "warn",
			[]string{`<div class="banner warn" role="alert">`,
				// A try that failed is tried again: Borte still renews on its own.
				`<span class="chip ok"><svg class="icon" aria-hidden="true"><use href="/assets/icons.svg#i-check"/></svg>Renews on its own</span>`,
				"The last try, " + at(-2*time.Hour) + ", failed: at the step &#34;Waiting a few minutes until every name server has the record&#34;: the record did not reach every name server of its zone within ten minutes. Borte tries again around " + at(2*time.Hour) + ".</p>"},
			[]string{"Next try", "The certificate ends"}},
		"Borte's, a try that failed fourteen days before the end": {with(ours(14*day), func(c *Cert) { c.Failed, c.FailedAt = failed, l.now.Add(-time.Hour) }), "bad",
			[]string{`<div class="banner bad" role="alert">`, "The certificate ends <span data-ticks>in 14 days</span>.</p>"}, []string{"Borte tries again around"}},
		"Borte's, ending soon with nothing failed": {ours(3 * day), "ok", nil, []string{"banner", "The certificate ends"}},
		"Borte's, an order running": {with(ours(60*day), func(c *Cert) { c.Running, c.Next, c.Renew = "Writing the challenge record", l.now.Add(30*day), true }), "ok",
			[]string{`<div class="banner" role="status" data-running="` + fmt.Sprint(version("Writing the challenge record")) + `">`,
				"Borte is getting a new certificate now, at the step “Writing the challenge record”."},
			[]string{"Next try", "Renew now"}},
		"Borte's, an order running after a try that failed": {with(ours(60*day), func(c *Cert) {
			c.Running, c.Failed, c.FailedAt, c.Next = "Writing the challenge record", failed, l.now.Add(-time.Hour), l.now.Add(time.Hour)
		}), "warn",
			[]string{"Borte is getting a new certificate now", "The last try, " + at(-time.Hour) + ", failed: at the step"},
			[]string{"Borte tries again around"}},
		"Borte's, Renew now on": {with(ours(60*day), func(c *Cert) { c.Renew = true }), "ok",
			[]string{`<div class="actions">` + "\n" + `              <button class="btn secondary small" type="button" data-renew>Renew now</button>`,
				`<p class="check bad" data-renew-say role="alert" hidden>`},
			[]string{"renew-later", "disabled"}},
		"Borte's, Renew now on from a moment past": {with(ours(60*day), func(c *Cert) { c.Renew, c.RenewFrom = true, l.now }), "ok",
			[]string{`data-renew>Renew now</button>`}, []string{"renew-later", "disabled"}},
		"Borte's, Renew now a week after the last": {with(ours(60*day), func(c *Cert) { c.Renew, c.RenewFrom, c.RenewWeek = true, l.now.Add(4*day), true }), "ok",
			[]string{fmt.Sprintf(`<button class="btn secondary small" type="button" data-renew data-from="%d" aria-describedby="renew-later" disabled>Renew now</button>`, l.now.Add(4*day).Unix()),
				// Under the button, when it opens; why, on hover and to a
				// screen reader, which the button names as its description.
				`<span class="renew-later" id="renew-later" title="A week after Borte's last certificate, which keeps Let's Encrypt's weekly limit clear">`,
				`<use href="/assets/icons.svg#i-clock"/></svg>Opens ` + on(4*day) + `<span class="visually-hidden">, a week after Borte's last certificate, which keeps Let's Encrypt's weekly limit clear</span></span>`},
			[]string{"fifteen minutes"}},
		"Borte's, Renew now fifteen minutes after a try": {with(ours(60*day), func(c *Cert) {
			c.Renew, c.RenewFrom, c.Failed, c.FailedAt = true, l.now.Add(10*time.Minute), failed, l.now.Add(-5*time.Minute)
		}), "warn",
			[]string{fmt.Sprintf(`data-renew data-from="%d" aria-describedby="renew-later" disabled>`, l.now.Add(10*time.Minute).Unix()),
				`<span class="renew-later" id="renew-later" title="Fifteen minutes after the last try">`,
				`</svg>Opens at <time datetime="` + l.now.Add(10*time.Minute).UTC().Format(time.RFC3339) + `" data-local="clock">` +
					l.now.Add(10*time.Minute).UTC().Format("15:04 UTC") + `</time><span class="visually-hidden">, fifteen minutes after the last try</span></span>`},
			[]string{"a week after", "A week after"}},
		"Borte's, the domain's CAA record refuses": {with(ours(60*day), func(c *Cert) {
			c.Failed, c.FailedAt, c.CAA, c.CAARefused = "the domain's CAA record does not allow this Let's Encrypt account", l.now.Add(-time.Hour), caa, true
		}), "warn", []string{"The CAA record below would allow Borte's account.</p>", `<code class="caa">`}, []string{"issuewild", "web places"}},
		"Borte's, the CAA record refuses an account not yet known": {with(ours(60*day), func(c *Cert) {
			c.Failed, c.FailedAt, c.CAARefused = "the domain's CAA record does not allow this Let's Encrypt account", l.now.Add(-time.Hour), true
		}), "warn", nil, []string{"The CAA record below", "CAA record</dt>"}},
		"Borte's, with renewals turned off": {with(ours(60*day), func(c *Cert) { c.Orders = "" }), "ok",
			[]string{`<span class="chip">From Let&#39;s Encrypt</span>`, `<span class="chip none">Renewals off</span>`,
				"made on this server", "root runs <code>sudo borte certificate --lets-encrypt</code>"}, []string{"Renews on its own", "Put in place by root"}},
		"by hand, nothing to do yet": {with(byHand(60*day), nil), "ok",
			[]string{`Next record from ` + on(46*day) + `</span>`, "A DNS record you write by hand. Borte tells you when the next one is due.", chooses},
			[]string{"Renews on its own", "banner", "Renew now", "Needs", "deSEC", "shows the record", "never take a private key", "Show the record"}},
		"by hand, due": {with(byHand(13*day), nil), "warn",
			[]string{needs, button, `<div class="banner warn" role="status"><svg class="icon" aria-hidden="true"><use href="/assets/icons.svg#i-alert"/></svg><p>To renew it, change one record at your DNS host. It takes about ten minutes, most of them waiting.</p>`, shows},
			[]string{"Next record", "Renews on its own", "Renew now", "chooses another way"}},
		"by hand, due for a week": {with(byHand(7*day), nil), "bad", []string{needs, `<div class="banner bad" role="status">`, "To renew it, change one record", shows}, []string{"has ended", "put in place"}},
		"by hand, ended": {with(byHand(-day), nil), "bad", []string{needs, "To renew it, change one record at your DNS host. It takes about ten minutes, most of them waiting. The certificate has ended, so browsers refuse these pages until then.</p>", shows},
			[]string{"until a new one is in place"}},
		"by hand, a record asked for": {with(byHand(13*day), func(c *Cert) { c.Record = handShown(0, issuer.SeenOther) }), "warn",
			[]string{waitsFor, shows}, []string{"Needs a", "change one record", "Show the record", "banner"}},
		"by hand, a record asked for early": {with(byHand(60*day), func(c *Cert) { c.Record = handShown(0, issuer.SeenOther) }), "ok",
			[]string{waitsFor, shows, `<div class="card cert" data-tone="wait">`}, []string{"Next record", "banner"}},
		"by hand, a record that is there": {with(byHand(13*day), func(c *Cert) { c.Record = handShown(0, issuer.SeenAll) }), "warn",
			[]string{"Its record is there</span>"}, []string{waitsFor, "Needs a"}},
		"by hand, ended, with a record asked for": {with(byHand(-day), func(c *Cert) { c.Record = handShown(0, issuer.SeenOther) }), "bad",
			[]string{"Borte goes on by itself once its record, above, is there. The certificate has ended, so browsers refuse these pages until then.</p>"}, nil},
		"by hand, ended, with a record that is there": {with(byHand(-day), func(c *Cert) { c.Record = handShown(0, issuer.SeenAll) }), "bad",
			[]string{"Borte gets a new one by itself, now that its record is there. The certificate has ended, so browsers refuse these pages until then.</p>"}, nil},
		"by hand, while borted asks for a record": {with(byHand(13*day), func(c *Cert) { c.Looking = true }), "warn",
			[]string{needs, `<div class="banner" role="status" data-running="look"><svg class="icon" aria-hidden="true"><use href="/assets/icons.svg#i-clock"/></svg><p>Borte asks Let&#39;s Encrypt what the record has to hold.`,
				`data-renew="record" disabled>Asking…</button>`}, []string{"change one record", "Show the record"}},
		"by hand, one that could not be had": {with(byHand(13*day), func(c *Cert) { c.LookFailed = "borte-certd did not answer" }), "warn",
			[]string{needs, `<p class="check bad" role="alert"><svg class="icon small" aria-hidden="true"><use href="/assets/icons.svg#i-ban"/></svg><span>Borte could not get the record: borte-certd did not answer.</span></p>`, button}, nil},
		"by hand, a used up record": {with(byHand(13*day), func(c *Cert) { c.Failed, c.FailedAt = "no record", l.now.Add(-time.Hour) }), "warn",
			[]string{needs, button, "The last try, " + at(-time.Hour) + ", failed: no record. The next try takes a new record.</p>", shows}, []string{"Borte tries again around", "change one record"}},
		"by hand, a used up record, with time left": {with(byHand(60*day), func(c *Cert) { c.Failed, c.FailedAt = "no record", l.now.Add(-time.Hour) }), "warn",
			[]string{button, "The next try takes a new record.</p>"}, nil},
		"by hand, a try Borte goes on with": {with(byHand(13*day), func(c *Cert) {
			c.Failed, c.FailedAt, c.Record = "no answer", l.now.Add(-time.Hour), handShown(0, issuer.SeenOther)
		}), "warn",
			[]string{waitsFor, "failed: no answer. Borte goes on with the record it has.</p>"}, []string{"Borte tries again around", "takes a new record", "Show the record"}},
		"by hand, an order running": {with(byHand(13*day), func(c *Cert) { c.Running, c.Record = "Writing the challenge record", handShown(0, issuer.SeenAll) }), "warn",
			[]string{"Borte is getting a new certificate now, at the step"}, []string{"Waits for its record", "Needs a", "Its record is there", "Show the record", "Look"}},
		"by hand, an order running with none shown": {with(byHand(13*day), func(c *Cert) { c.Running = "Writing the challenge record" }), "warn",
			nil, []string{"Show the record", "Needs a"}},
		"by hand, with no borte-certd": {with(byHand(13*day), func(c *Cert) { c.Failed = "borted runs without borte-certd: install Borte again with borte install" }), "warn",
			[]string{"Borte cannot renew it: borted runs without borte-certd: install Borte again with borte install.</p>", notRenewing}, []string{"Needs a", "new record", "The last try", "Show the record"}},
		"Borte's, with no borte-certd": {with(ours(60*day), func(c *Cert) { c.Failed = "borted runs without borte-certd: install Borte again with borte install" }), "warn",
			[]string{"Borte cannot renew it: borted runs without borte-certd: install Borte again with borte install.</p>", notRenewing},
			[]string{"The last try", "Renews on its own"}},
		// What hid that Borte never renewed on its own, until 11 December
		// 2026: the card said it did while borte-certd never said when.
		"Borte's, when borte-certd does not say when": {with(ours(60*day), func(c *Cert) {
			c.Failed, c.Next, c.Renew = "borte-certd does not say when it is due; see: journalctl -u borte-certd", l.now.Add(time.Hour), true
		}), "warn",
			[]string{notRenewing, `<div class="banner warn" role="alert">`,
				"Borte cannot renew it: borte-certd does not say when it is due; see: journalctl -u borte-certd. Borte tries again around " + at(time.Hour) + ".</p>",
				`data-renew>Renew now</button>`},
			[]string{"Renews on its own", "Next try", "The last try"}},
		"root's, while Borte gets its first": {with(own(200*day), func(c *Cert) { c.Orders, c.Failed, c.FailedAt = "Let's Encrypt", failed, l.now.Add(-time.Hour) }), "warn",
			[]string{`<span class="chip">From Sectigo Limited</span>`, `<use href="/assets/icons.svg#i-terminal"/></svg>Put in place by root</span>`,
				`<use href="/assets/icons.svg#i-clock"/></svg>Getting one from Let&#39;s Encrypt</span>`, "The last try, "},
			[]string{"Proved by", "made on this server", "Next try", "Renews on its own"}},
		"root's": {own(200 * day), "ok",
			[]string{`<span class="chip">From Sectigo Limited</span>`, "Put in place by root</span>", `<span class="chip none">Borte does not renew it</span>`,
				// Two hundred days on a certificate of ninety: the bar is whole.
				`<rect class="life-left" width="1000" height="6" data-ticks/>`, "<dd>ECDSA P-256</dd>",
				"To let Borte get one from Let's Encrypt and renew it, root runs <code>sudo borte certificate --lets-encrypt</code> on the server. A new one of root's own goes in with <code>sudo borte certificate --chain FILE --key FILE</code>. These pages never take a private key."},
			[]string{"banner", "Proved by", "made on this server", "and Borte stops renewing", "Renew now", "Renews on its own"}},
		"root's, thirty days before the end": {own(30 * day), "warn",
			[]string{`<div class="banner warn" role="status">`, "It ends <span data-ticks>in 30 days</span>, and Borte does not renew a certificate root put in place."}, []string{"This page warns"}},
		"root's, fourteen days before the end": {own(14 * day), "bad",
			[]string{`<div class="banner bad" role="status">`, "It ends <span data-ticks>in 14 days</span>"}, nil},
		"root's, its last hours": {own(5 * time.Hour), "bad", []string{"It ends <span data-ticks>in less than a day</span>"}, nil},
		"root's, ended": {own(-time.Second), "bad",
			[]string{"Ended on " + on(-time.Second) + "</h3>", `<div class="banner bad" role="alert">`, "It has ended, so browsers refuse these pages until a new one is in place.",
				`<rect class="life-left" width="0" height="6" data-ticks/>`},
			[]string{"This page warns", "It ends ", "cert-left"}},
		"Borte's, ended after a failure": {with(ours(-day), func(c *Cert) { c.Failed, c.FailedAt = failed, l.now.Add(-time.Hour) }), "bad",
			[]string{"The certificate has ended, so browsers refuse these pages.</p>"}, []string{"It has ended, so"}},
	} {
		l.cert = func(*bolt.Tx) Cert { return c.cert }
		l.serve()
		gate := l.page(token, "/gate")
		card := gate[strings.Index(gate, "<h2>Certificate</h2>"):]
		card = card[:strings.Index(card, "</section>")]
		mark := map[string]string{"ok": "lock", "warn": "alert", "bad": "alert"}[c.tone]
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
		// The menu marks the gate on every page while the card warns.
		people := l.page(token, "/people")
		marked := strings.Contains(people, `<span class="rail-label">The gate</span><span class="nav-mark `+c.tone+`" title="The certificate needs a look"><span class="visually-hidden">: the certificate needs a look</span></span></a>`)
		if marked != (c.tone != "ok") || strings.Contains(people, "nav-mark") != marked {
			t.Errorf("%s: the menu marks the gate: %v", what, marked)
		}
	}

	// Without a word from borted, or a certificate in use, there is no card.
	for _, cert := range []func(*bolt.Tx) Cert{nil, func(*bolt.Tx) Cert { return Cert{Orders: "Let's Encrypt", Failed: failed} }} {
		l.cert = cert
		l.serve()
		if gate := l.page(token, "/gate"); strings.Contains(gate, "Certificate</h2>") || strings.Contains(gate, "nav-mark") {
			t.Error("a card or a mark with no certificate")
		}
	}
}

// TestTheCertificatesBarSaysHowMuchOfItsLifeIsLeft: the bar under the
// card's title is the part of the certificate's life left, in thousandths:
// whole until it begins, none from its end, and a number in those bounds
// for root's own of a hundred years or more, and for one whose dates are
// the wrong way round.
func TestTheCertificatesBarSaysHowMuchOfItsLifeIsLeft(t *testing.T) {
	now := time.Date(2027, 1, 15, 8, 0, 0, 0, time.UTC)
	year := 365 * day
	for what, c := range map[string]struct {
		from, until time.Time
		life        int // -1: any number from 0 to 1000
		left        string
	}{
		"its first moment":                   {now, now.Add(90 * day), 1000, "90 days left"},
		"a third gone":                       {now.Add(-30 * day), now.Add(60 * day), 666, "60 days left"},
		"its last hours":                     {now.Add(-90*day + 5*time.Hour), now.Add(5 * time.Hour), 2, "less than a day left"},
		"ended":                              {now.Add(-91 * day), now.Add(-day), 0, ""},
		"ending now":                         {now.Add(-90 * day), now, 0, ""},
		"not yet begun":                      {now.Add(day), now.Add(91 * day), 1000, "91 days left"},
		"root's own of a hundred years":      {now.Add(-50 * year), now.Add(50 * year), 500, "18250 days left"},
		"longer than a Duration holds":       {now.Add(-150 * year), now.Add(150 * year), -1, "54750 days left"},
		"ended before it began":              {now.Add(day), now.Add(-day), 0, ""},
		"to end before it begins":            {now.Add(2 * day), now.Add(day), 0, "1 day left"},
		"to begin and end at one moment":     {now.Add(day), now.Add(day), 0, "1 day left"},
		"beginning and ending in one second": {now.Add(-time.Second / 2), now.Add(time.Second / 2), 0, "less than a day left"},
	} {
		v := certOf(Cert{Leaf: &x509.Certificate{NotBefore: c.from, NotAfter: c.until}}, name, now)
		if c.life < 0 && (v.Life < 0 || v.Life > 1000) || c.life >= 0 && v.Life != c.life {
			t.Errorf("%s: life %d, want %d", what, v.Life, c.life)
		}
		if c.left != "" && v.Left != c.left {
			t.Errorf("%s: %q, want %q", what, v.Left, c.left)
		}
	}
}

// TestTheCertificateCardEscapesWhatItShows: whatever a certificate or
// borted's words hold is shown as text, and an issuer's name that is not
// short plain text gives way to another, or to Borte's own words.
func TestTheCertificateCardEscapesWhatItShows(t *testing.T) {
	l := newLab(t)
	token, _ := l.signIn("Leyla Aliyeva", leylaAt)
	until := l.now.Add(60 * day)
	l.cert = func(*bolt.Tx) Cert {
		return Cert{Leaf: leafFrom(t, pkix.Name{Organization: []string{`<img src=x>`}}, []string{name, "<b>x</b>.example.org"}, until, nil),
			Orders: `<i>CA</i>`, Failed: `<script>alert(1)</script>`, FailedAt: l.now, CAA: `0 issue "<b>"`, Running: "<u>step</u>"}
	}
	l.serve()
	gate := l.page(token, "/gate")
	card := gate[strings.Index(gate, "<h2>Certificate</h2>"):]
	card = card[:strings.Index(card, "</section>")]
	for _, bad := range []string{"<img", "<b>", "<i>", "<script>", "<u>"} {
		if strings.Contains(card, bad) {
			t.Fatalf("the card holds %q:\n%s", bad, gate)
		}
	}
	holds(t, gate, `<span class="chip">From &lt;img src=x&gt;</span>`, "&lt;b&gt;x&lt;/b&gt;.example.org", "&lt;i&gt;CA&lt;/i&gt;",
		"&lt;script&gt;alert(1)&lt;/script&gt;", "&lt;u&gt;step&lt;/u&gt;", "CAA 0 issue &#34;&lt;b&gt;&#34;")

	for what, c := range map[string]struct {
		issuer pkix.Name
		says   string
	}{
		"an organisation with a control character": {pkix.Name{Organization: []string{"Evil\x07CA"}, CommonName: "R11"}, "R11"},
		"an organisation too long":                 {pkix.Name{Organization: []string{strings.Repeat("A", 65)}, CommonName: "R11"}, "R11"},
		"an organisation with spaces around":       {pkix.Name{Organization: []string{" Spaced "}, CommonName: "R11"}, "R11"},
		"a line break":                             {pkix.Name{Organization: []string{"Two\nlines"}, CommonName: "R11"}, "R11"},
		"the longest plain name":                   {pkix.Name{Organization: []string{strings.Repeat("A", 64)}}, strings.Repeat("A", 64)},
		"no plain name at all":                     {pkix.Name{CommonName: "\u200bhidden"}, "a CA that gives no name"},
		"no name":                                  {pkix.Name{}, "a CA that gives no name"},
	} {
		if got := issuerOf(leafFrom(t, c.issuer, []string{name}, until, nil)); got != c.says {
			t.Errorf("%s: %q", what, got)
		}
	}
}

// TestTheCertificateCardNamesTheKeyTheNamesAndTheFingerprint: the card
// says the key's kind, the first six names and how many more, and the
// SHA-256 root's terminal and browsers show, broken only at its colons.
func TestTheCertificateCardNamesTheKeyTheNamesAndTheFingerprint(t *testing.T) {
	until := t0.Add(60 * day)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for kind, key := range map[string]crypto.Signer{
		"ECDSA P-256": ecKey(elliptic.P256()), "ECDSA P-384": ecKey(elliptic.P384()), "RSA, 2048 bits": rsaKey, "Ed25519": edKey,
	} {
		if got := keyOf(leafFrom(t, letsEncrypt, []string{name}, until, key)); got != kind {
			t.Errorf("%s: %q", kind, got)
		}
	}
	if got := keyOf(&x509.Certificate{PublicKey: &ecdsa.PublicKey{Curve: elliptic.P224()}}); got != "ECDSA P-224" {
		t.Errorf("P-224: %q", got)
	}
	if got := keyOf(&x509.Certificate{PublicKey: "a key"}); got != "A kind Borte does not name" {
		t.Errorf("an unknown kind: %q", got)
	}

	names := []string{"a.example.org", "b.example.org", "c.example.org", "d.example.org", "e.example.org", "f.example.org", "g.example.org", "h.example.org"}
	for n, want := range map[int]string{
		1: "a.example.org", 6: strings.Join(names[:6], ", "), 7: strings.Join(names[:6], ", ") + ", and 1 more", 8: strings.Join(names[:6], ", ") + ", and 2 more",
	} {
		if got := namesOf(leafFrom(t, letsEncrypt, names[:n], until, nil)); got != want {
			t.Errorf("%d names: %q", n, got)
		}
	}

	leaf := leafFrom(t, letsEncrypt, []string{name}, until, nil)
	sum := sha256.Sum256(leaf.Raw)
	pairs := make([]string, len(sum))
	for i, b := range sum {
		pairs[i] = fmt.Sprintf("%02X", b)
	}
	if got := fingerprint(leaf.Raw); got != strings.Join(pairs, ":") {
		t.Errorf("the fingerprint: %q", got)
	}
	l := newLab(t)
	token, _ := l.signIn("Leyla Aliyeva", leylaAt)
	l.cert = func(*bolt.Tx) Cert { return Cert{Leaf: leaf} }
	l.serve()
	holds(t, l.page(token, "/gate"), `<dt>SHA-256</dt><dd class="mono fingerprint">`+strings.Join(pairs, ":<wbr>")+`</dd>`)
}

// TestTheCardWarnsOnlyWhereItSays: a certificate root put in place warns
// from thirty days before its end and turns urgent at fourteen; one Borte
// renews warns once a try fails, urgent at fourteen; any that has ended is
// urgent.
func TestTheCardWarnsOnlyWhereItSays(t *testing.T) {
	leaf := func(left time.Duration) *x509.Certificate {
		return &x509.Certificate{NotAfter: t0.Add(left), PublicKey: "a key"}
	}
	for what, c := range map[string]struct {
		cert Cert
		tone string
		near bool
	}{
		"root's, a moment over thirty days":   {Cert{Leaf: leaf(30*day + time.Second)}, "ok", false},
		"root's, thirty days":                 {Cert{Leaf: leaf(30 * day)}, "warn", true},
		"root's, a moment over fourteen days": {Cert{Leaf: leaf(14*day + time.Second)}, "warn", true},
		"root's, fourteen days":               {Cert{Leaf: leaf(14 * day)}, "bad", true},
		"Borte's, three days, nothing failed": {Cert{Leaf: leaf(3 * day), Ours: true, Orders: "Let's Encrypt"}, "ok", false},
		"Borte's, failed, fifteen days":       {Cert{Leaf: leaf(15 * day), Ours: true, Orders: "Let's Encrypt", Failed: "no"}, "warn", false},
		"Borte's, failed, fourteen days":      {Cert{Leaf: leaf(14 * day), Ours: true, Orders: "Let's Encrypt", Failed: "no"}, "bad", true},
		"root's while Borte orders, ten days": {Cert{Leaf: leaf(10 * day), Orders: "Let's Encrypt"}, "ok", false},
		"ended this moment":                   {Cert{Leaf: leaf(0), Ours: true, Orders: "Let's Encrypt"}, "bad", false},
		"ended long ago":                      {Cert{Leaf: leaf(-400 * day)}, "bad", false},
	} {
		v := certOf(c.cert, name, t0)
		if v.Tone != c.tone || v.Near != c.near || v.Expired != (c.cert.Leaf.NotAfter.Compare(t0) <= 0) {
			t.Errorf("%s: tone %s, near %v, ended %v", what, v.Tone, v.Near, v.Expired)
		}
	}
	if certOf(Cert{Orders: "Let's Encrypt"}, name, t0) != nil {
		t.Error("a card with no certificate")
	}
}
