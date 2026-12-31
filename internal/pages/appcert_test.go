package pages

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/denyfirst/borte/internal/appcert"
	"github.com/denyfirst/borte/internal/audit"
	"github.com/denyfirst/borte/internal/places"
)

func httpsBody(name, label, app, cert string) string {
	b, _ := json.Marshal(map[string]string{"name": name, "icon": "i-chart", "how": "web", "label": label, "app": app, "cert": cert})
	return string(b)
}

// An admin sees an app's own certificate before anything is added, takes it
// by its fingerprint, and the place is held to it: the card and the audit
// log say so.
func TestAnAdminTrustsAnAppsOwnCertificate(t *testing.T) {
	l, p := webLab(t)
	token, csrf := l.signIn("Leyla Aliyeva", leylaAt)
	records := len(l.audit())
	w := l.change(token, csrf, "/api/places/look", `{"label":" Monitoring ","app":" HTTPS://10.20.1.95/ "}`)
	want := certSays{ID: ownCert.Fingerprint(), For: "monitoring.office.lan", Until: time.Unix(ownCert.Until, 0).UTC().Format(time.RFC3339)}
	if r := said(t, w); w.Code != http.StatusOK || r.Cert == nil || *r.Cert != want || r.Say != "" || r.Next != "" {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if len(p.asked) != 1 || p.asked[0] != (looked{netip.MustParseAddrPort("10.20.1.95:443"), "monitoring." + name}) {
		t.Fatalf("looked at %+v", p.asked)
	}
	// A look changes nothing. So does adding with nothing taken, or with
	// another certificate than the app shows now, which shows it again.
	for _, tc := range []struct{ cert, say string }{
		{"", sayTrust},
		{strings.Replace(ownCert.Fingerprint(), "4C", "4D", 1), sayAnother},
		{strings.ToLower(ownCert.Fingerprint()), sayAnother},
		{"monitoring.office.lan", sayAnother},
	} {
		w := l.change(token, csrf, "/api/places", httpsBody("Monitoring", "monitoring", "https://10.20.1.95", tc.cert))
		if r := said(t, w); w.Code != http.StatusConflict || r.Field != "cert" || r.Say != tc.say || r.Cert == nil || *r.Cert != want || r.Next != "" {
			t.Fatalf("%q: %d %s", tc.cert, w.Code, w.Body)
		}
	}
	if len(l.places()) != 0 || len(l.audit()) != records {
		t.Fatalf("%d places, %d records more", len(l.places()), len(l.audit())-records)
	}
	l.keeps(token, csrf, "/api/places", httpsBody("Monitoring", "monitoring", "https://10.20.1.95", ownCert.Fingerprint()))
	all := l.places()
	if len(all) != 1 || all[0].Web == nil || all[0].Web.App.String() != "https://10.20.1.95" || all[0].Web.Cert != ownCert || all[0].Web.Trusted != l.now.Unix() {
		t.Fatalf("%+v", all)
	}
	log := l.audit() // the newest first
	if len(log) != records+2 || log[1].Action != "place-add" || log[1].Say != "Leyla Aliyeva added the web place Monitoring, named monitoring in the browser, from https://10.20.1.95." ||
		log[0].Action != "place-trust" || log[0].Outcome != audit.Done || log[0].Device != leylaAt ||
		log[0].Say != "Leyla Aliyeva trusted the certificate Monitoring shows, SHA-256 "+ownCert.Fingerprint()+"." {
		t.Fatalf("%+v", log)
	}
	holds(t, l.page(token, "/places"),
		`<span class="how-from">from https://10.20.1.95</span>`,
		`<span>Its own certificate, trusted on <time datetime="`+l.now.UTC().Format(time.RFC3339)+`" data-local="date">`+l.now.UTC().Format("2 January 2006")+`</time></span>`)
}

// A public certificate is known by its name, which the admin sees first.
func TestAPublicCertificateIsTakenByItsName(t *testing.T) {
	l, _ := webLab(t)
	token, csrf := l.signIn("Leyla Aliyeva", leylaAt)
	w := l.change(token, csrf, "/api/places", httpsBody("Wiki", "wiki", "https://10.20.1.96", ""))
	if r := said(t, w); w.Code != http.StatusConflict || r.Say != sayPublic || r.Cert == nil || *r.Cert != (certSays{ID: "wiki.example.com", Public: true, For: "wiki.example.com"}) {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	l.keeps(token, csrf, "/api/places", httpsBody("Wiki", "wiki", "https://10.20.1.96", "wiki.example.com"))
	if rec := lastAudit(t, l); rec.Action != "place-trust" || rec.Say != "Leyla Aliyeva lets Borte open Wiki while it shows a public certificate for wiki.example.com." {
		t.Fatalf("%+v", rec)
	}
	holds(t, l.page(token, "/places"), `<span>A public certificate, for wiki.example.com</span>`)
}

// Borte looks at no address outside the ceiling, nor at anything it cannot
// read, and says why an app shows no certificate.
func TestBorteLooksOnlyAtAppsInsideTheCeiling(t *testing.T) {
	l, p := webLab(t)
	token, csrf := l.signIn("Leyla Aliyeva", leylaAt)
	records := len(l.audit())
	const outside = "Outside the ceiling: root allowed TCP 22, 80, 443, 445 and 631 on 10.20.0.0/16, not 8443" + places.IfNeeded
	runs := map[string]string{outside: `sudo borte ceiling --add "10.20.1.95 tcp 8443"`,
		"Outside the ceiling: root allowed nothing at 10.99.0.1" + places.IfNeeded: `sudo borte ceiling --add "10.99.0.1 tcp 443"`}
	for _, tc := range []struct {
		body, field, say string
		status           int
	}{
		{`{"label":"wiki","app":"https://10.20.1.95:8443"}`, "app", outside, http.StatusForbidden},
		{`{"label":"wiki","app":"https://10.99.0.1"}`, "app", "Outside the ceiling: root allowed nothing at 10.99.0.1" + places.IfNeeded, http.StatusForbidden},
		{`{"label":"wiki","app":"http://10.20.1.95"}`, "app", sayPlainApp, http.StatusBadRequest},
		{`{"label":"wiki","app":"https://127.0.0.1"}`, "app", "Borte never opens loopback, link-local, multicast or reserved addresses, or a cloud's metadata address.", http.StatusBadRequest},
		{`{"label":"wiki","app":"https://monitoring.office.lan"}`, "app", "Use the app's IP address, as http://10.20.1.88. A name could lead Borte elsewhere later.", http.StatusBadRequest},
		{`{"label":"wi.ki","app":"https://10.20.1.95"}`, "label", "Use 1 to 40 letters, digits and hyphens, with no hyphen at either end.", http.StatusBadRequest},
		{`{"label":"wiki"}`, "app", "Type where the app is, as http://10.20.1.88:8080.", http.StatusBadRequest},
		{`{"label":"wiki","app":"https://10.20.1.95","verify":"no"}`, "", sayRead, http.StatusBadRequest},
		{`{"label":"wiki","app":["https://10.20.1.95"]}`, "", sayRead, http.StatusBadRequest},
		{`{"label":"wiki","app":"https://10.20.1.95\n"}`, "", sayRead, http.StatusBadRequest},
		{`{"label":"wiki","app":"https://10.20.1.95","app":"https://10.20.1.96"}`, "", sayRead, http.StatusBadRequest},
	} {
		w := l.change(token, csrf, "/api/places/look", tc.body)
		if r := said(t, w); w.Code != tc.status || r.Field != tc.field || r.Say != tc.say || r.Run != runs[tc.say] || r.Cert != nil {
			t.Errorf("%s: %d %s", tc.body, w.Code, w.Body)
		}
	}
	if len(l.audit()) != records {
		t.Error("a look is in the audit log")
	}
	w := l.change(token, csrf, "/api/places", httpsBody("Wiki", "wiki", "https://10.20.1.95:8443", ownCert.ID()))
	if r := said(t, w); w.Code != http.StatusForbidden || r.Say != outside || r.Run != runs[outside] || r.Cert != nil {
		t.Errorf("%d %s", w.Code, w.Body)
	}
	if rec := lastAudit(t, l); rec.Outcome != audit.Refused || !strings.HasSuffix(rec.Say, "from https://10.20.1.95:8443: it is outside the ceiling.") {
		t.Errorf("%+v", rec)
	}
	if len(p.asked) != 0 {
		t.Fatalf("Borte looked at %+v", p.asked)
	}
	// Why an app shows none, and an answer no look gives.
	for _, tc := range []struct {
		err    error
		say    string
		status int
	}{
		{appcert.ErrNoAnswer, "Nothing answers at https://10.20.1.95. Check the address, and that the app is running.", http.StatusBadGateway},
		{appcert.ErrNotHTTPS, "What answers at https://10.20.1.95 does not speak HTTPS as browsers do today. If the app is a plain one, type http://.", http.StatusBadGateway},
		{errors.New("the proxy is gone"), sayFailed, http.StatusInternalServerError},
		{nil, sayFailed, http.StatusInternalServerError},
	} {
		p.err, p.shows = tc.err, nil
		for path, body := range map[string]string{"/api/places/look": `{"label":"wiki","app":"https://10.20.1.95"}`, "/api/places": httpsBody("Wiki", "wiki", "https://10.20.1.95", ownCert.ID())} {
			w := l.change(token, csrf, path, body)
			if r := said(t, w); w.Code != tc.status || r.Say != tc.say || r.Cert != nil {
				t.Errorf("%v at %s: %d %s", tc.err, path, w.Code, w.Body)
			}
		}
	}
	if all := l.places(); len(all) != 0 {
		t.Fatalf("%+v", all)
	}
}

// One look runs at a time: another waits its turn, and gives up when the
// person who asked has gone.
func TestLooksTakeTurns(t *testing.T) {
	l, p := webLab(t)
	begun, end := make(chan struct{}), make(chan struct{})
	running, most := 0, 0
	l.look = func(ctx context.Context, at netip.AddrPort, name string) (appcert.Cert, error) {
		running++
		most = max(most, running)
		if len(p.asked) == 0 {
			close(begun)
			<-end
		}
		c, err := p.look(ctx, at, name)
		running--
		return c, err
	}
	l.serve()
	token, csrf := l.signIn("Leyla Aliyeva", leylaAt)
	send := func(edit func(*http.Request)) int {
		return l.do(call{method: "POST", path: "/api/places/look", from: leylaAt, cookie: token, body: `{"label":"wiki","app":"https://10.20.1.95"}`, header: map[string]string{CSRFHeader: csrf}, edit: edit}).Code
	}
	first, second := make(chan int), make(chan int)
	go func() { first <- send(nil) }()
	<-begun
	gone, cancel := context.WithCancel(t.Context())
	cancel()
	if code := send(func(r *http.Request) { *r = *r.WithContext(gone) }); code != http.StatusTooManyRequests {
		t.Fatalf("a look whose asker has gone: %d", code)
	}
	go func() { second <- send(nil) }()
	select {
	case code := <-second:
		t.Fatalf("the second look did not wait: %d", code)
	case <-time.After(100 * time.Millisecond):
	}
	close(end)
	if a, b := <-first, <-second; a != http.StatusOK || b != http.StatusOK || most != 1 || len(p.asked) != 2 {
		t.Fatalf("%d, %d, %d at once, %d looks", a, b, most, len(p.asked))
	}
}

// The form shows a certificate that ended, or that says nothing of itself.
func TestTheFormSaysWhatACertificateSays(t *testing.T) {
	ended := ownCert
	ended.Until, ended.For, ended.By = t0.Unix(), "", "Office CA"
	if got := saysOf(ended, t0); !got.Ended || got.For != "" || got.By != "Office CA" || got.Public {
		t.Fatalf("%+v", got)
	}
	if got := saysOf(ended, t0.Add(-time.Second)); got.Ended {
		t.Fatalf("%+v", got)
	}
}
