package pages

import (
	"errors"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/appcert"
	"github.com/denyfirst/borte/internal/audit"
	"github.com/denyfirst/borte/internal/ceiling"
	"github.com/denyfirst/borte/internal/names"
	"github.com/denyfirst/borte/internal/notice"
	"github.com/denyfirst/borte/internal/places"
)

// renewed is the certificate the app at 10.20.1.95 shows once someone
// renewed it, or stands before it.
var renewed = appcert.Cert{SHA256: [32]byte{0xa1, 0x77, 0x0c, 31: 0x5a}, For: "monitoring.office.lan", By: "Office CA", Until: t0.Add(400 * 24 * time.Hour).Unix()}

// stoppedLab is webLab with the web place Monitoring, held to ownCert, which
// Borte stopped a minute ago when its app showed renewed, as it does now.
func stoppedLab(t *testing.T) (*lab, *apps, world) {
	t.Helper()
	l, p := webLab(t)
	w := world{}
	w.token, w.csrf = l.signIn("Leyla Aliyeva", leylaAt)
	l.keeps(w.token, w.csrf, "/api/places", httpsBody("Monitoring", "monitoring", "https://10.20.1.95", ownCert.ID()))
	l.stop("Monitoring", renewed)
	l.now = l.now.Add(time.Minute)
	p.shows["10.20.1.95:443"], p.asked = renewed, nil
	return l, p, w
}

// stop has Borte stop opening a web place, as borte-proxy's report will.
func (l *lab) stop(place string, shown appcert.Cert) {
	l.t.Helper()
	if err := StopPlace(l.db, l.placeID(place), shown, l.now); err != nil {
		l.t.Fatal(err)
	}
}

func (l *lab) placeID(named string) string {
	l.t.Helper()
	for _, p := range l.places() {
		if p.Name == named {
			return p.ID
		}
	}
	l.t.Fatalf("no place is named %s", named)
	return ""
}

// When an app shows another certificate, Borte records that it stopped the
// place once, and the card says so with both certificates for the dialog.
func TestAChangedCertificateStopsThePlace(t *testing.T) {
	l, _, w := stoppedLab(t)
	at := l.now.Add(-time.Minute)
	rec := lastAudit(t, l)
	if rec.Actor != "Borte" || rec.Action != "place-stop" || rec.Outcome != audit.Done || rec.Device.IsValid() || rec.Time != at.Unix() ||
		rec.Say != "Borte stopped opening Monitoring: its app showed another certificate, SHA-256 "+renewed.Fingerprint()+"." {
		t.Fatalf("%+v", rec)
	}
	toldAs(t, rec, notice.PlaceStopped)
	id, page := l.placeID("Monitoring"), l.page(w.token, "/places")
	holds(t, page,
		`<span>Stopped at <time datetime="`+at.UTC().Format(time.RFC3339)+`" data-local="lately">`+at.UTC().Format("15:04 UTC on 2 January 2006")+`</time>: the app showed a certificate you have not trusted.</span>`,
		`data-look-again="`+id+`" data-name="Monitoring" data-changed="{&#34;held&#34;:{&#34;id&#34;:&#34;4C:9E:21:`,
		`&#34;shown&#34;:{&#34;id&#34;:&#34;A1:77:0C:`, `<section class="dialog narrow" role="dialog" aria-modal="true" aria-labelledby="changed-title"`,
		`data-dialog="fresh"`)
	if strings.Contains(page, "Its own certificate, trusted on") {
		t.Error("the stopped place's card still says its certificate is trusted")
	}
	// Reports that stop nothing: again, of a place that is gone, and of the
	// certificate the place is held to.
	records, kept := len(l.audit()), l.objects()
	l.keepsStopped(id, renewed, ownCert, appcert.Cert{Name: "wiki.example.com"})
	l.untouched("reported again", kept, records)
	l.keepsStopped(strings.Repeat("a", 32), renewed)
	if err := StopPlace(l.db, id, appcert.Cert{}, l.now); !errors.Is(err, places.ErrCert) {
		t.Fatal(err)
	}
	l.untouched("reported wrongly", kept, records)
	// A public certificate is said by its name.
	l.keeps(w.token, w.csrf, "/api/places", httpsBody("Wiki", "wiki", "https://10.20.1.96", "wiki.example.com"))
	l.stop("Wiki", appcert.Cert{Name: "other.example.com"})
	if rec := lastAudit(t, l); rec.Say != "Borte stopped opening Wiki: its app showed another certificate, a public one for other.example.com." {
		t.Fatalf("%+v", rec)
	}
}

// keepsStopped sends reports that must stop nothing.
func (l *lab) keepsStopped(id string, shown ...appcert.Cert) {
	l.t.Helper()
	for _, c := range shown {
		if err := StopPlace(l.db, id, c, l.now); err != nil {
			l.t.Fatal(err)
		}
	}
}

// An admin looks at what the app shows now and trusts that: Borte opens the
// place again, held to it, and the audit log says who decided.
func TestAnAdminTrustsTheNewCertificate(t *testing.T) {
	l, p, w := stoppedLab(t)
	id := l.placeID("Monitoring")
	kept, records := l.objects(), len(l.audit())
	res := l.change(w.token, w.csrf, "/api/places/look/again", `{"id":"`+id+`"}`)
	want := certSays{ID: renewed.Fingerprint(), For: "monitoring.office.lan", By: "Office CA", Until: time.Unix(renewed.Until, 0).UTC().Format(time.RFC3339)}
	if r := said(t, res); res.Code != http.StatusOK || r.Cert == nil || *r.Cert != want || r.Say != "" || r.Next != "" {
		t.Fatalf("%d %s", res.Code, res.Body)
	}
	if len(p.asked) != 1 || p.asked[0] != (looked{netip.MustParseAddrPort("10.20.1.95:443"), "monitoring." + name}) {
		t.Fatalf("looked at %+v", p.asked)
	}
	// Taking none, or another than the app shows now, keeps it stopped.
	for _, cert := range []string{"", ownCert.ID(), strings.ToLower(renewed.ID()), "monitoring.office.lan"} {
		res := l.change(w.token, w.csrf, "/api/places/trust", `{"id":"`+id+`","cert":"`+cert+`"}`)
		if r := said(t, res); res.Code != http.StatusConflict || r.Say != sayAnother || r.Cert == nil || *r.Cert != want || r.Next != "" {
			t.Fatalf("%q: %d %s", cert, res.Code, res.Body)
		}
	}
	l.untouched("looks and wrong certificates", kept, records)
	l.keeps(w.token, w.csrf, "/api/places/trust", `{"id":"`+id+`","cert":"`+renewed.ID()+`"}`)
	got := *l.places()[0].Web
	if got.Cert != renewed || got.Trusted != l.now.Unix() || got.Stopped != 0 || got.Shown != (appcert.Cert{}) {
		t.Fatalf("%+v", got)
	}
	if rec := lastAudit(t, l); len(l.audit()) != records+1 || rec.Action != "place-trust" || rec.Outcome != audit.Done || rec.Device != leylaAt || rec.Actor != "Leyla Aliyeva" ||
		rec.Say != "Leyla Aliyeva trusted the certificate Monitoring shows, SHA-256 "+renewed.Fingerprint()+". Borte opens it again." {
		t.Fatalf("%+v", rec)
	}
	page := l.page(w.token, "/places")
	holds(t, page, `<span>Its own certificate, trusted on <time datetime="`+l.now.UTC().Format(time.RFC3339)+`"`)
	if strings.Contains(page, "data-look-again") || strings.Contains(page, "Stopped at") {
		t.Error("the card still says the place is stopped")
	}
}

// An app that shows the trusted certificate again stays stopped until an
// admin opens it, and it stays trusted since it was.
func TestAPlaceOpensAgainOnlyByAnAdmin(t *testing.T) {
	l, p, w := stoppedLab(t)
	id, trusted := l.placeID("Monitoring"), l.places()[0].Web.Trusted
	p.shows["10.20.1.95:443"] = ownCert
	l.keepsStopped(id, ownCert)
	if l.places()[0].Web.Stopped == 0 {
		t.Fatal("the place opened on its own")
	}
	// The admin took the new one, and the app shows the trusted one again.
	res := l.change(w.token, w.csrf, "/api/places/trust", `{"id":"`+id+`","cert":"`+renewed.ID()+`"}`)
	if r := said(t, res); res.Code != http.StatusConflict || r.Say != sayBack || r.Cert == nil || r.Cert.ID != ownCert.ID() {
		t.Fatalf("%d %s", res.Code, res.Body)
	}
	l.keeps(w.token, w.csrf, "/api/places/trust", `{"id":"`+id+`","cert":"`+ownCert.ID()+`"}`)
	if got := *l.places()[0].Web; got.Cert != ownCert || got.Trusted != trusted || got.Stopped != 0 {
		t.Fatalf("%+v", got)
	}
	if rec := lastAudit(t, l); rec.Action != "place-trust" || rec.Say != "Leyla Aliyeva had Borte open Monitoring again: its app shows the certificate trusted before." {
		t.Fatalf("%+v", rec)
	}
	// Open by now, there is nothing to look at and nothing to decide.
	p.asked = nil
	for path, body := range map[string]string{"/api/places/look/again": `{"id":"` + id + `"}`, "/api/places/trust": `{"id":"` + id + `","cert":"` + ownCert.ID() + `"}`} {
		if res := l.change(w.token, w.csrf, path, body); res.Code != http.StatusConflict || said(t, res).Say != sayOpens || said(t, res).Cert != nil {
			t.Errorf("%s: %d %s", path, res.Code, res.Body)
		}
	}
	if len(p.asked) != 0 {
		t.Errorf("Borte looked at %+v", p.asked)
	}
}

// Opening a stopped place again needs a code of the last ten minutes, and
// Borte looks at nothing before it has one. Looking alone needs none.
func TestTrustingANewCertificateNeedsAFreshCode(t *testing.T) {
	l, p, w := stoppedLab(t)
	id := l.placeID("Monitoring")
	l.now = l.now.Add(-time.Minute)
	l.stale(w)
	kept := l.objects()
	body := `{"id":"` + id + `","cert":"` + renewed.ID() + `"}`
	l.refusedFresh(w, "/api/places/trust", body, "Opening Monitoring again needs a fresh check. Your last check was 11 minutes ago, and Borte asks again after ten.")
	l.untouched("without a fresh code", kept, len(l.audit()))
	if len(p.asked) != 0 {
		t.Fatalf("Borte looked at %+v", p.asked)
	}
	if res := l.change(w.token, w.csrf, "/api/places/look/again", `{"id":"`+id+`"}`); res.Code != http.StatusOK {
		t.Fatalf("a look: %d %s", res.Code, res.Body)
	}
	l.freshAgain(w)
	l.keeps(w.token, w.csrf, "/api/places/trust", body)
}

// What names no stopped place inside the ceiling is refused before Borte
// connects anywhere, and an app with no certificate to show opens nothing.
func TestAStoppedPlaceIsLookedAtOnlyInsideTheCeiling(t *testing.T) {
	l, p, w := stoppedLab(t)
	id := l.placeID("Monitoring")
	l.keeps(w.token, w.csrf, "/api/places", wikiBody)
	l.keeps(w.token, w.csrf, "/api/places", `{"name":"File server","where":"10.20.1.20:445","icon":"i-folder","how":"direct"}`)
	kept, records := l.objects(), len(l.audit())
	both := func(id string, status int, say string) {
		t.Helper()
		for path, body := range map[string]string{"/api/places/look/again": `{"id":"` + id + `"}`, "/api/places/trust": `{"id":"` + id + `","cert":"` + renewed.ID() + `"}`} {
			if res := l.change(w.token, w.csrf, path, body); res.Code != status || said(t, res).Say != say || said(t, res).Cert != nil || said(t, res).Next != "" {
				t.Errorf("%s: %d %s", path, res.Code, res.Body)
			}
		}
	}
	both(strings.Repeat("a", 32), http.StatusNotFound, sayGone)
	both("", http.StatusNotFound, sayGone)
	both("../"+id, http.StatusNotFound, sayGone)
	both(l.placeID("Wiki"), http.StatusConflict, sayOpens)
	both(l.placeID("File server"), http.StatusConflict, sayOpens)
	for path, bodies := range map[string][]string{
		"/api/places/look/again": {`{"id":["` + id + `"]}`, `{"id":"` + id + `","cert":"x"}`, `{"id":"` + id + `","id":"` + id + `"}`, `[]`, ``},
		"/api/places/trust":      {`{"id":"` + id + `","cert":"` + renewed.ID() + `\n"}`, `{"id":"` + id + `","cert":"` + renewed.ID() + `","verify":"no"}`, `{"id":"` + id + `","cert":null}`, ``},
	} {
		for _, body := range bodies {
			if res := l.change(w.token, w.csrf, path, body); res.Code != http.StatusBadRequest || said(t, res).Say != sayRead {
				t.Errorf("%s %s: %d %s", path, body, res.Code, res.Body)
			}
		}
	}
	// Root narrowed the ceiling since the place was added.
	whole := l.ceiling
	narrow, err := ceiling.Parse([]byte("borte-ceiling v1\nallow 10.30.0.0/16 tcp 443\n"))
	if err != nil {
		t.Fatal(err)
	}
	l.ceiling = narrow
	l.serve()
	both(id, http.StatusForbidden, "Outside the ceiling: root allowed nothing at 10.20.1.95. Ask root to widen it on the server.")
	l.ceiling = whole
	l.serve()
	if len(p.asked) != 0 {
		t.Fatalf("Borte looked at %+v", p.asked)
	}
	for _, tc := range []struct {
		err    error
		say    string
		status int
	}{
		{appcert.ErrNoAnswer, "Nothing answers at https://10.20.1.95. Check the address, and that the app is running.", http.StatusBadGateway},
		{appcert.ErrNotHTTPS, "What answers at https://10.20.1.95 does not speak HTTPS as browsers do today.", http.StatusBadGateway},
		{errors.New("the proxy is gone"), sayFailed, http.StatusInternalServerError},
	} {
		p.err = tc.err
		both(id, tc.status, tc.say)
	}
	l.untouched("refusals", kept, records)
	// borted that cannot look offers neither.
	l.look = nil
	l.serve()
	both(id, http.StatusBadRequest, sayRead)
}

// The longest names there can be still fit the audit log's one line.
func TestTheLongestDecisionFitsTheAuditLog(t *testing.T) {
	l, p := webLab(t)
	token, csrf := l.signIn("Leyla Aliyeva", leylaAt)
	long := strings.Repeat("Monitor ", names.Max/8-1) + "Monitor1"
	host := strings.Repeat("monitoring.", 11) + "lan.org"
	for _, c := range []appcert.Cert{ownCert, {Name: host}} {
		if !c.Valid() {
			t.Fatalf("%d bytes: not a certificate a look returns", len(c.Name))
		}
		p.shows["10.20.1.95:443"] = c
		l.keeps(token, csrf, "/api/places", httpsBody(long, "monitoring", "https://10.20.1.95", c.ID()))
		l.stop(long, renewed)
		l.keeps(token, csrf, "/api/places/trust", `{"id":"`+l.placeID(long)+`","cert":"`+c.ID()+`"}`)
		l.stop(long, renewed)
		p.shows["10.20.1.95:443"] = renewed
		l.keeps(token, csrf, "/api/places/trust", `{"id":"`+l.placeID(long)+`","cert":"`+renewed.ID()+`"}`)
		l.stop(long, c)
		p.shows["10.20.1.95:443"] = c
		l.keeps(token, csrf, "/api/places/trust", `{"id":"`+l.placeID(long)+`","cert":"`+c.ID()+`"}`)
		l.keeps(token, csrf, "/api/places/remove", `{"id":"`+l.placeID(long)+`"}`)
	}
	// trustSays with the longest admin's name, too.
	say := trustSays(strings.Repeat("a", names.Max), places.Place{Name: long, Web: &places.Web{Cert: appcert.Cert{Name: strings.Repeat("a", appcert.MaxName)}}}) + " Borte opens it again."
	if len(say) > audit.MaxSay {
		t.Fatalf("%d bytes, and the audit log keeps %d", len(say), audit.MaxSay)
	}
}

// What a certificate says of itself reaches the card's dialog as text alone.
func TestAChangedCertificateStaysTextOnTheCard(t *testing.T) {
	l, p := webLab(t)
	token, csrf := l.signIn("Leyla Aliyeva", leylaAt)
	evil := ownCert
	evil.For, evil.By = `"><script>alert(1)</script>`, `' onclick='x`
	p.shows["10.20.1.95:443"] = evil
	l.keeps(token, csrf, "/api/places", httpsBody("Monitoring", "monitoring", "https://10.20.1.95", evil.ID()))
	evil.SHA256[0]++
	l.stop("Monitoring", evil)
	page := l.page(token, "/places")
	holds(t, page, `data-changed="{&#34;held&#34;`)
	for _, not := range []string{"<script>alert", `' onclick`, `"><`} {
		if i := strings.Index(page, "data-changed="); strings.Contains(page[i:i+strings.Index(page[i:], ">Look at it")], not) {
			t.Errorf("the card holds %q", not)
		}
	}
	if err := l.db.View(func(tx *bolt.Tx) error { _, err := places.List(tx); return err }); err != nil {
		t.Fatal(err)
	}
}
