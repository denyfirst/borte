package pages

import (
	"context"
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

// ownCert is an app's own certificate, as a look at it returns.
var ownCert = appcert.Cert{SHA256: [32]byte{0x4c, 0x9e, 0x21, 31: 0x93}, For: "monitoring.office.lan", Until: t0.Add(90 * 24 * time.Hour).Unix()}

// looked is one look the pages asked for.
type looked struct {
	at   netip.AddrPort
	name string
}

// apps stands in for borte-proxy: what each app shows when it is looked at,
// or why it shows nothing, and every look asked for.
type apps struct {
	shows map[string]appcert.Cert
	err   error
	asked []looked
}

func (p *apps) look(_ context.Context, at netip.AddrPort, name string) (appcert.Cert, error) {
	p.asked = append(p.asked, looked{at, name})
	if p.err != nil {
		return appcert.Cert{}, p.err
	}
	return p.shows[at.String()], nil
}

// webLab is a lab whose Places page offers places Borte opens, as borted's
// will once borte-proxy opens them. Its app at 10.20.1.95 shows a
// certificate of its own, and the one at 10.20.1.96 a public one.
func webLab(t *testing.T) (*lab, *apps) {
	t.Helper()
	p := &apps{shows: map[string]appcert.Cert{"10.20.1.95:443": ownCert, "10.20.1.96:443": {Name: "wiki.example.com"}}}
	l := newLab(t)
	l.look = p.look
	l.serve()
	return l, p
}

const wikiBody = `{"name":"Wiki","icon":"i-doc","how":"web","label":"wiki","app":"http://10.20.1.81"}`

// Until borted says borte-proxy opens web places, the Places page offers
// none and the API refuses one unread: no admin adds what no one can open.
func TestWebPlacesAreNotOfferedUntilBorteOpensThem(t *testing.T) {
	l := newLab(t)
	token, csrf := l.signIn("Leyla Aliyeva", leylaAt)
	page := l.page(token, "/places")
	holds(t, page, `<input type="hidden" name="how" value="direct">`, `<div class="field" data-way="direct">`)
	for _, not := range []string{"Borte opens it", `name="label"`, `name="app"`, `value="web"`, "data-web-say"} {
		if strings.Contains(page, not) {
			t.Errorf("the page offers a web place: %q", not)
		}
	}
	records := len(l.audit())
	w := l.change(token, csrf, "/api/places", wikiBody)
	if r := said(t, w); w.Code != http.StatusBadRequest || r.Say != sayRead || len(l.places()) != 0 || len(l.audit()) != records {
		t.Fatalf("%d %+v, %d places", w.Code, r, len(l.places()))
	}
	w = l.change(token, csrf, "/api/places/look", `{"label":"wiki","app":"https://10.20.1.95"}`)
	if r := said(t, w); w.Code != http.StatusBadRequest || r.Say != sayRead {
		t.Fatalf("a look with nothing to look with: %d %+v", w.Code, r)
	}
}

// An admin adds an app Borte opens: its card links its name in the browser
// and shows the app's address, "Who can reach what" names it, and the audit
// log says both. The group dialog offers it to no group yet.
func TestAnAdminAddsAWebPlace(t *testing.T) {
	l, _ := webLab(t)
	token, csrf := l.signIn("Leyla Aliyeva", leylaAt)
	page := l.page(token, "/places")
	holds(t, page,
		`<label><input type="radio" name="how" value="web" checked><b>Borte opens it</b>A web app, at a name with HTTPS</label>`,
		`<label><input type="radio" name="how" value="direct"><b>Direct</b>The device connects: SSH, RDP, files</label>`,
		`<input type="radio" name="icon" value="i-globe" checked>`,
		`<input id="p-label" name="label" maxlength="40"`,
		`<span class="suffix" title="`+name+`">.`+name+`</span>`,
		`<div class="field" data-way="direct" hidden>`)
	if n := strings.Count(page, ` data-way="web">`); n != 2 {
		t.Fatalf("%d fields for a web place", n)
	}
	l.keeps(token, csrf, "/api/places", `{"name":"  Wiki ","icon":"i-doc","how":"web","label":" WIKI ","app":" HTTP://10.20.1.81:80/ "}`)
	l.keeps(token, csrf, "/api/places", `{"name":"File server","where":"10.20.1.20:445","icon":"i-folder","how":"direct"}`)
	all := l.places()
	if len(all) != 2 || all[1].Name != "Wiki" || all[1].Web == nil || all[1].Web.Label != "wiki" || all[1].Web.App.String() != "http://10.20.1.81" || all[0].Web != nil {
		t.Fatalf("%+v", all)
	}
	wiki := all[1]
	var said bool
	for _, r := range l.audit() {
		said = said || r.Action == "place-add" && r.Outcome == audit.Done && r.Device == leylaAt &&
			r.Say == "Leyla Aliyeva added the web place Wiki, named wiki in the browser, from http://10.20.1.81."
	}
	if !said {
		t.Fatalf("the audit log does not say it: %+v", l.audit())
	}
	host := strings.ReplaceAll("wiki."+name, ".", ".<wbr>")
	holds(t, l.page(token, "/places"),
		`<h3>Wiki</h3><span class="cell-sub">A web app Borte opens</span>`,
		`<p class="how-where web"><a href="https://wiki.`+name+`">`+host+`</a><span class="how-from">from http://10.20.1.81</span></p>`,
		`<p class="how-where">10.20.1.20 · TCP 445</p>`,
		`data-remove="`+wiki.ID+`" data-name="Wiki"`)
	holds(t, l.page(token, "/"), `<span class="place-name">Wiki</span><span class="place-where">wiki.`+name+`</span>`)
	holds(t, l.page(token, "/people"), `name="places" value="`+wiki.ID+`"`, `name="places" value="`+all[0].ID+`"`)
	l.keeps(token, csrf, "/api/places/remove", `{"id":"`+wiki.ID+`"}`)
	if rec := lastAudit(t, l); rec.Action != "place-remove" || rec.Say != "Leyla Aliyeva removed the web place Wiki, named wiki in the browser, from http://10.20.1.81." {
		t.Fatalf("%+v", rec)
	}
	if all := l.places(); len(all) != 1 || all[0].Name != "File server" {
		t.Fatalf("%+v", all)
	}
}

func TestAddingAWebPlaceRefusesWhatCannotBeOne(t *testing.T) {
	l, _ := webLab(t)
	token, csrf := l.signIn("Leyla Aliyeva", leylaAt)
	l.keeps(token, csrf, "/api/places", wikiBody)
	records := len(l.audit())
	body := func(name, label, app string) string {
		return `{"name":"` + name + `","icon":"i-globe","how":"web","label":"` + label + `","app":"` + app + `"}`
	}
	for _, tc := range []struct {
		body, field, say string
		status           int
		audited          string
	}{
		{body("Docs", "wiki", "http://10.20.1.82"), "label", "Wiki has that name in the browser. Choose another.", http.StatusConflict,
			"Leyla Aliyeva could not add the web place Docs, named wiki in the browser, from http://10.20.1.82: another web place has that name in the browser."},
		{body("wiki", "docs", "http://10.20.1.82"), "name", sayTaken, http.StatusConflict, "another place has that name."},
		{body("Docs", "docs", "http://10.20.1.82:8080"), "app",
			"Outside the ceiling: root allowed TCP 22, 80, 443, 445 and 631 on 10.20.0.0/16, not 8080" + places.IfNeeded, http.StatusForbidden,
			"Leyla Aliyeva could not add the web place Docs, named docs in the browser, from http://10.20.1.82:8080: it is outside the ceiling."},
		{body("Docs", "", "http://10.20.1.82"), "label", "Give it a name in the browser, as wiki.", http.StatusBadRequest, ""},
		{body("Docs", "docs.evil", "http://10.20.1.82"), "label", "Use 1 to 40 letters, digits and hyphens, with no hyphen at either end.", http.StatusBadRequest, ""},
		{body("Docs", "docs-123456", "http://10.20.1.82"), "label", "That looks like a key or a code. Choose a name people would read.", http.StatusBadRequest, ""},
		{body("Docs", "docs", ""), "app", "Type where the app is, as http://10.20.1.88:8080.", http.StatusBadRequest, ""},
		{body("Docs", "docs", "ftp://10.20.1.82"), "app", "Start with http:// or https://, as http://10.20.1.88:8080.", http.StatusBadRequest, ""},
		{body("Docs", "docs", "http://docs.office.lan"), "app", "Use the app's IP address, as http://10.20.1.88. A name could lead Borte elsewhere later.", http.StatusBadRequest, ""},
		{body("Docs", "docs", "http://127.0.0.1"), "app", "Borte never opens loopback, link-local, multicast or reserved addresses, or a cloud's metadata address.", http.StatusBadRequest, ""},
		{body("Docs", "docs", "http://admin:secret@10.20.1.82"), "app", "Leave out everything before the @: Borte never signs in to an app.", http.StatusBadRequest, ""},
		{body("", "docs", "http://10.20.1.82"), "name", sayPlaceName, http.StatusBadRequest, ""},
		// What is not one kind of place, whole, is refused unread.
		{`{"name":"Docs","icon":"i-globe","how":"web","label":"docs","app":"http://10.20.1.82","cert":"` + ownCert.ID() + `"}`, "", sayRead, http.StatusBadRequest, ""},
		{`{"name":"Docs","icon":"i-globe","how":"direct","where":"10.20.1.82:80","cert":"` + ownCert.ID() + `"}`, "", sayRead, http.StatusBadRequest, ""},
		{`{"name":"Docs","icon":"i-globe","label":"docs","app":"http://10.20.1.82"}`, "", sayRead, http.StatusBadRequest, ""},
		{`{"name":"Docs","icon":"i-globe","how":"","label":"docs","app":"http://10.20.1.82"}`, "", sayRead, http.StatusBadRequest, ""},
		{`{"name":"Docs","icon":"i-globe","how":"WEB","label":"docs","app":"http://10.20.1.82"}`, "", sayRead, http.StatusBadRequest, ""},
		{`{"name":"Docs","icon":"i-globe","how":"web","how":"direct","label":"docs","app":"http://10.20.1.82"}`, "", sayRead, http.StatusBadRequest, ""},
		{`{"name":"Docs","icon":"i-globe","how":"web","label":"docs","app":"http://10.20.1.82","where":"10.20.1.82:80"}`, "", sayRead, http.StatusBadRequest, ""},
		{`{"name":"Docs","icon":"i-globe","how":"direct","label":"docs","where":"10.20.1.82:80"}`, "", sayRead, http.StatusBadRequest, ""},
		{`{"name":"Docs","icon":"i-globe","how":"direct","app":"http://10.20.1.82","where":"10.20.1.82:80"}`, "", sayRead, http.StatusBadRequest, ""},
		{`{"name":"Docs","icon":"i-globe","how":"web","label":"docs","app":"http://10.20.1.82","verify":"no"}`, "", sayRead, http.StatusBadRequest, ""},
		{`{"name":"Docs","icon":"i-book","how":"web","label":"docs","app":"http://10.20.1.82"}`, "", sayRead, http.StatusBadRequest, ""},
		{`{"name":"Docs","icon":"i-globe","how":"web","label":["docs"],"app":"http://10.20.1.82"}`, "", sayRead, http.StatusBadRequest, ""},
		{body("Docs", `docs\n`, "http://10.20.1.82"), "", sayRead, http.StatusBadRequest, ""},
		{body("Docs", "docs", `http://10.20.1.82\r\nHost: x`), "", sayRead, http.StatusBadRequest, ""},
		{body("Docs", strings.Repeat("d", 300), "http://10.20.1.82"), "", sayRead, http.StatusBadRequest, ""},
	} {
		w := l.change(token, csrf, "/api/places", tc.body)
		if r := said(t, w); w.Code != tc.status || r.Field != tc.field || r.Say != tc.say || r.Next != "" ||
			tc.status == http.StatusForbidden != (r.Run == `sudo borte ceiling --add "10.20.1.82 tcp 8080"`) || tc.status != http.StatusForbidden && r.Run != "" {
			t.Fatalf("%s: %d %+v", tc.body, w.Code, r)
		}
		if tc.audited != "" {
			records++
			action, as := "place-add", notice.Kind(0)
			if tc.status == http.StatusForbidden {
				action, as = "place-outside", notice.Outside
			}
			rec := lastAudit(t, l)
			if rec.Action != action || rec.Outcome != audit.Refused || !strings.HasSuffix(rec.Say, tc.audited) {
				t.Fatalf("%s: %+v", tc.body, rec)
			}
			toldAs(t, rec, as)
		}
		if n := len(l.audit()); n != records {
			t.Fatalf("%s: %d audit records, want %d", tc.body, n, records)
		}
	}
	if all := l.places(); len(all) != 1 {
		t.Fatalf("a refused web place was kept: %+v", all)
	}
	// A password typed before the app's address reaches neither log.
	if strings.Contains(l.logs.String(), "secret") {
		t.Fatal("a password typed in the address was logged")
	}
}

// The longest sentence about a web place still fits a record of the audit
// log, so no name an admin may give one makes its adding fail.
func TestTheLongestWebPlaceFitsTheAuditLog(t *testing.T) {
	long := placeSays(places.Place{Name: strings.Repeat("w", names.Max),
		Web: &places.Web{Label: strings.Repeat("w", places.MaxLabel), App: places.App{At: netip.MustParseAddrPort("[2001:db8:1111:2222:3333:4444:5555:6666]:65535")}}})
	l := newLab(t)
	if err := l.db.Update(func(tx *bolt.Tx) error {
		for _, say := range []string{" could not add the " + long + ": " + refusedBecause(places.ErrLabelTaken), " removed the " + long + "."} {
			if _, err := audit.Append(tx, audit.Record{Time: 1, Actor: "Leyla", Action: "place-add", Outcome: audit.Refused, Say: strings.Repeat("w", audit.MaxActor) + say}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// A web place's whole name must be one DNS can carry: with a gate's name of
// 240 bytes, a long label is refused and a short one kept.
func TestAWebPlacesWholeNameFitsDNS(t *testing.T) {
	gate := strings.Repeat("g", 60) + "." + strings.Repeat("h", 60) + "." + strings.Repeat("i", 60) + "." + strings.Repeat("j", 45) + ".example.org"
	l, _ := webLab(t)
	token, csrf := l.signIn("Leyla Aliyeva", leylaAt)
	l.h = l.adminPagesAt(gate, "")
	send := func(label string) (int, reply) {
		w := l.do(call{method: "POST", path: "/api/places", from: leylaAt, cookie: token,
			body:   `{"name":"Wiki","icon":"i-doc","how":"web","label":"` + label + `","app":"http://10.20.1.81"}`,
			header: map[string]string{CSRFHeader: csrf, "Origin": "https://" + gate},
			edit:   func(r *http.Request) { r.Host, r.TLS.ServerName = gate, gate }})
		return w.Code, said(t, w)
	}
	if code, r := send(strings.Repeat("w", 40)); code != http.StatusBadRequest || r.Field != "label" || r.Say != sayLongName {
		t.Fatalf("%d %+v", code, r)
	}
	if code, r := send("w"); code != http.StatusOK {
		t.Fatalf("%d %+v", code, r)
	}
}

// Narrowing the ceiling marks a web place whose app it no longer covers.
func TestAWebPlaceOutsideANarrowerCeilingIsMarked(t *testing.T) {
	l, _ := webLab(t)
	token, csrf := l.signIn("Leyla Aliyeva", leylaAt)
	l.keeps(token, csrf, "/api/places", wikiBody)
	var err error
	if l.ceiling, err = ceiling.Parse([]byte("borte-ceiling v1\nallow 10.20.0.0/16 tcp 22\n")); err != nil {
		t.Fatal(err)
	}
	l.serve()
	holds(t, l.page(token, "/places"), "<span>Outside the ceiling: root allowed TCP 22 on 10.20.0.0/16, not 80, so nobody reaches it. To open it again, root runs this on the gate:</span>",
		`sudo borte ceiling --add &#34;10.20.1.81 tcp 80&#34;`)
	holds(t, l.page(token, "/"), `<span class="not">Outside the ceiling</span>`)
}
