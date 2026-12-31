package pages

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"regexp"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/audit"
	"github.com/denyfirst/borte/internal/ceiling"
	"github.com/denyfirst/borte/internal/factor"
	"github.com/denyfirst/borte/internal/netwire"
	"github.com/denyfirst/borte/internal/notice"
	"github.com/denyfirst/borte/internal/places"
	"github.com/denyfirst/borte/internal/why"
)

// change sends one API call inside Leyla's session, as her page would.
func (l *lab) change(token, csrf, path, body string) *httptest.ResponseRecorder {
	l.t.Helper()
	return l.do(call{method: "POST", path: path, from: leylaAt, cookie: token, body: body, header: map[string]string{CSRFHeader: csrf}})
}

func (l *lab) places() []places.Place {
	l.t.Helper()
	var all []places.Place
	if err := l.db.View(func(tx *bolt.Tx) error {
		var err error
		all, err = places.List(tx)
		return err
	}); err != nil {
		l.t.Fatal(err)
	}
	return all
}

func lastAudit(t *testing.T, l *lab) audit.Record {
	t.Helper()
	all := l.audit()
	if len(all) == 0 {
		t.Fatal("the audit log is empty")
	}
	return all[0]
}

func TestThePlacesPageShowsTheCeilingAndThePlaces(t *testing.T) {
	l := newLab(t)
	if w := l.do(call{method: "GET", path: "/places", from: leylaAt}); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/sign-in" {
		t.Fatalf("without a session: %d %q", w.Code, w.Header().Get("Location"))
	}
	token, csrf := l.signIn("Leyla Aliyeva", leylaAt)
	page := l.do(call{method: "GET", path: "/places", from: leylaAt, cookie: token}).Body.String()
	for _, want := range []string{
		`<span class="rule">10.20.0.0/16 · TCP 22, 80, 443, 445 and 631</span>`,
		`<span class="rule">10.20.0.0/16 · UDP 53</span>`,
		"No places yet.",
		`aria-current="page"><svg class="icon" aria-hidden="true"><use href="/assets/icons.svg#i-places"/></svg><span class="rail-label">Places</span><span class="count">0</span>`,
		`<meta name="borte-csrf" content="` + csrf + `">`,
	} {
		if !strings.Contains(page, want) {
			t.Fatalf("the page lacks %q:\n%s", want, page)
		}
	}
	// Each rule is shown once, and nothing else is in the ceiling's card.
	if n, m := strings.Count(page, "10.20.0.0/16 · "), strings.Count(page, `class="rule"`); n != 2 || m != 2 {
		t.Fatalf("%d rules, %d pills:\n%s", n, m, page)
	}
	for _, p := range []string{`{"name":"File server","where":"10.20.1.20:445","icon":"i-places","how":"direct"}`, `{"name":"Servers","where":"10.20.2.0/24:22","icon":"i-places","how":"direct"}`} {
		if w := l.change(token, csrf, "/api/places", p); w.Code != http.StatusOK || said(t, w).Next != "/places" {
			t.Fatalf("%s: %d %s", p, w.Code, w.Body)
		}
	}
	all := l.places()
	page = l.do(call{method: "GET", path: "/places", from: leylaAt, cookie: token}).Body.String()
	for _, want := range []string{
		`<h3>File server</h3><span class="cell-sub">Windows file sharing</span>`,
		`<p class="how-where">10.20.1.20 · TCP 445</p>`,
		`<h3>Servers</h3><span class="cell-sub">SSH on a whole network</span>`,
		`<use href="/assets/icons.svg#i-terminal"/>`,
		`data-remove="` + all[0].ID + `" data-name="File server" aria-label="Remove File server"`,
		`data-remove="` + all[1].ID + `" data-name="Servers"`,
		`<span class="rail-label">Places</span><span class="count">2</span>`,
	} {
		if !strings.Contains(page, want) {
			t.Fatalf("the page lacks %q:\n%s", want, page)
		}
	}
	if strings.Contains(page, "No places yet.") || strings.Contains(page, "Outside the ceiling") {
		t.Fatal("the page says what is not so")
	}
	// Each place shows the groups that open it, and a place no group opens
	// says so.
	l.keeps(token, csrf, "/api/groups", `{"window":"10","name":"Ops","places":`+strs(all[0].ID)+`,"people":[]}`)
	page = l.do(call{method: "GET", path: "/places", from: leylaAt, cookie: token}).Body.String()
	card := func(name string) string {
		at := strings.Index(page, "<h3>"+name+"</h3>")
		if at < 0 {
			t.Fatalf("no card for %s", name)
		}
		return page[at : at+strings.Index(page[at:], "data-remove=")]
	}
	if c := card("File server"); !strings.Contains(c, `#i-people"/></svg>Ops</span>`) || strings.Contains(c, "No group yet") {
		t.Fatalf("File server's card does not show Ops:\n%s", c)
	}
	if c := card("Servers"); !strings.Contains(c, `<span class="chip none">No group yet</span>`) || strings.Contains(c, "Ops") {
		t.Fatalf("Servers' card shows a group that does not open it:\n%s", c)
	}
	// The gate's page counts them too.
	if gate := l.do(call{method: "GET", path: "/", from: leylaAt, cookie: token}).Body.String(); !strings.Contains(gate, `<span class="rail-label">Places</span><span class="count">2</span>`) {
		t.Fatal("the gate's menu does not count the places")
	}
}

func TestAnAdminAddsAPlaceInsideTheCeiling(t *testing.T) {
	l := newLab(t)
	token, csrf := l.signIn("Leyla Aliyeva", leylaAt)
	w := l.change(token, csrf, "/api/places", `{"where":" 10.20.0.53:53/udp ","name":"  Office DNS ","icon":"i-places","how":"direct"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	all := l.places()
	if len(all) != 1 || all[0].Name != "Office DNS" || all[0].Where.Typed() != "10.20.0.53:53/udp" {
		t.Fatalf("%+v", all)
	}
	rec := lastAudit(t, l)
	if rec.Action != "place-add" || rec.Outcome != audit.Done || rec.Actor != "Leyla Aliyeva" || rec.Device != leylaAt ||
		rec.Say != "Leyla Aliyeva added the place Office DNS, at 10.20.0.53 · UDP 53." {
		t.Fatalf("%+v", rec)
	}
}

func TestAddingAPlaceRefusesWhatCannotBeOne(t *testing.T) {
	l := newLab(t)
	token, csrf := l.signIn("Leyla Aliyeva", leylaAt)
	if w := l.change(token, csrf, "/api/places", `{"name":"File server","where":"10.20.1.20:445","icon":"i-places","how":"direct"}`); w.Code != http.StatusOK {
		t.Fatal(w.Code, w.Body)
	}
	records := len(l.audit())
	runs := map[string]string{"Remote desktops": `sudo borte ceiling --add "10.20.3.0/24 tcp 3389"`, "Elsewhere": `sudo borte ceiling --add "10.99.0.1 tcp 22"`}
	for _, tc := range []struct {
		body, field, say string
		status           int
		audited          string // the audit record's sentence, if one is kept
	}{
		{`{"name":"Remote desktops","where":"10.20.3.0/24:3389","icon":"i-places","how":"direct"}`, "where",
			"Outside the ceiling: root allowed TCP 22, 80, 443, 445 and 631 on 10.20.0.0/16, not 3389" + places.IfNeeded,
			http.StatusForbidden, "Leyla Aliyeva could not add the place Remote desktops, at 10.20.3.0/24 · TCP 3389: it is outside the ceiling."},
		{`{"name":"Elsewhere","where":"10.99.0.1:22","icon":"i-places","how":"direct"}`, "where",
			"Outside the ceiling: root allowed nothing at 10.99.0.1" + places.IfNeeded, http.StatusForbidden, "it is outside the ceiling."},
		{`{"name":"FILE SERVER","where":"10.20.1.21:445","icon":"i-places","how":"direct"}`, "name", sayTaken, http.StatusConflict, "another place has that name."},
		{`{"name":"Files","where":"10.20.1.20:445","icon":"i-places","how":"direct"}`, "where", "File server is there already.", http.StatusConflict, "File server is there already."},
		{`{"name":"Files","where":"10.20.1.20","icon":"i-places","how":"direct"}`, "where", "Add the port after a colon, as 10.20.1.20:445.", http.StatusBadRequest, ""},
		{`{"name":"Files","where":"10.20.1.5/24:445","icon":"i-places","how":"direct"}`, "where", "10.20.1.5/24 is not where a network starts: did you mean 10.20.1.0/24?", http.StatusBadRequest, ""},
		{`{"name":"Files","icon":"i-places","how":"direct"}`, "where", "Type where the place is, as 10.20.1.20:445.", http.StatusBadRequest, ""},
		{`{"name":"","where":"10.20.1.21:445","icon":"i-places","how":"direct"}`, "name", sayPlaceName, http.StatusBadRequest, ""},
		{`{"name":"Code 123456","where":"10.20.1.21:445","icon":"i-places","how":"direct"}`, "name", sayPlaceName, http.StatusBadRequest, ""},
		{`{"name":"Files\u202e","where":"10.20.1.21:445","icon":"i-places","how":"direct"}`, "name", sayPlaceName, http.StatusBadRequest, ""},
		{`{"name":"` + strings.Repeat("x", 65) + `","where":"10.20.1.21:445","icon":"i-places","how":"direct"}`, "name", sayPlaceName, http.StatusBadRequest, ""},
		{`{"name":"Files\n","where":"10.20.1.21:445","icon":"i-places","how":"direct"}`, "", sayRead, http.StatusBadRequest, ""},
		{`{"name":"Files","where":"10.20.1.21:445","icon":"i-places","how":"direct","groups":"Everyone"}`, "", sayRead, http.StatusBadRequest, ""},
		{`{"Name":"Files","where":"10.20.1.21:445","icon":"i-places","how":"direct"}`, "", sayRead, http.StatusBadRequest, ""},
		{`{"name":"Files","name":"Other","where":"10.20.1.21:445","icon":"i-places","how":"direct"}`, "", sayRead, http.StatusBadRequest, ""},
		{`{"name":["Files"],"where":"10.20.1.21:445","icon":"i-places","how":"direct"}`, "", sayRead, http.StatusBadRequest, ""},
		{`{"name":"Files","where":"10.20.1.21:445","icon":"i-places","how":"direct"} {}`, "", sayRead, http.StatusBadRequest, ""},
		{`["Files","10.20.1.21:445"]`, "", sayRead, http.StatusBadRequest, ""},
		{`{"name":"Files","where":"` + strings.Repeat("1", 300) + `","icon":"i-places","how":"direct"}`, "", sayRead, http.StatusBadRequest, ""},
	} {
		w := l.change(token, csrf, "/api/places", tc.body)
		r := said(t, w)
		if w.Code != tc.status || r.Field != tc.field || r.Say != tc.say || r.Next != "" {
			t.Fatalf("%s: %d %+v", tc.body, w.Code, r)
		}
		var typed struct{ Name string }
		_ = json.Unmarshal([]byte(tc.body), &typed)
		if want := runs[typed.Name]; r.Run != want || (want != "") != (tc.status == http.StatusForbidden) {
			t.Fatalf("%s: root is to run %q, want %q", tc.body, r.Run, want)
		}
		if tc.audited != "" {
			records++
			rec := lastAudit(t, l)
			action, as := "place-add", notice.Kind(0)
			if tc.status == http.StatusForbidden {
				action, as = "place-outside", notice.Outside
			}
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
		t.Fatalf("a refused place was kept: %+v", all)
	}
}

func TestPlaceChangesNeedASessionAndItsCSRFToken(t *testing.T) {
	l := newLab(t)
	token, csrf := l.signIn("Leyla Aliyeva", leylaAt)
	if w := l.change(token, csrf, "/api/places", `{"name":"Printer","where":"10.20.1.40:631","icon":"i-places","how":"direct"}`); w.Code != http.StatusOK {
		t.Fatal(w.Code, w.Body)
	}
	printer := l.places()[0]
	// Each body is one the change would take: only what is missing refuses it.
	bodies := map[string]string{
		"/api/places":        `{"name":"File server","where":"10.20.1.20:445","icon":"i-places","how":"direct"}`,
		"/api/places/remove": `{"id":"` + printer.ID + `"}`,
	}
	for path, body := range bodies {
		for _, label := range []string{"no session", "no CSRF token", "another's token", "another origin", "same-site", "a form", "another device"} {
			c := call{method: "POST", path: path, body: body, from: leylaAt, cookie: token, header: map[string]string{CSRFHeader: csrf}}
			switch label {
			case "no session":
				c.cookie = ""
			case "no CSRF token":
				c.header = nil
			case "another's token":
				c.header[CSRFHeader] = strings.Repeat("A", 43)
			case "another origin":
				c.header["Origin"] = "https://evil.example"
			case "same-site":
				c.header["Sec-Fetch-Site"] = "same-site"
			case "a form":
				c.header["Content-Type"] = "application/x-www-form-urlencoded"
			case "another device":
				c.from = kamalAt
			}
			if w := l.do(c); w.Code < 400 || w.Code >= 500 {
				t.Fatalf("%s %s: %d", label, path, w.Code)
			}
			// A session that came from another device has ended.
			if label == "another device" {
				l.now = l.now.Add(factor.Step * time.Second)
				token, csrf = l.signIn("Leyla Aliyeva", leylaAt)
			}
		}
		if w := l.do(call{method: "GET", path: path, from: leylaAt, cookie: token}); w.Code != http.StatusMethodNotAllowed && w.Code != http.StatusNotFound {
			t.Fatalf("GET %s: %d", path, w.Code)
		}
	}
	if all := l.places(); len(all) != 1 || all[0].ID != printer.ID {
		t.Fatalf("%+v", all)
	}
}

func TestRemovingAPlaceTakesOnlyThatOne(t *testing.T) {
	l := newLab(t)
	token, csrf := l.signIn("Leyla Aliyeva", leylaAt)
	for _, p := range []string{`{"name":"File server","where":"10.20.1.20:445","icon":"i-places","how":"direct"}`, `{"name":"Printer","where":"10.20.1.40:631","icon":"i-places","how":"direct"}`} {
		if w := l.change(token, csrf, "/api/places", p); w.Code != http.StatusOK {
			t.Fatal(w.Code, w.Body)
		}
	}
	all := l.places()
	files, printer := all[0], all[1]
	for _, body := range []string{`{"id":"` + files.ID + `","name":"Printer"}`, `{"ID":"` + files.ID + `"}`, `{"id":1}`, `{}x`} {
		if w := l.change(token, csrf, "/api/places/remove", body); w.Code != http.StatusBadRequest {
			t.Fatalf("%s: %d", body, w.Code)
		}
	}
	w := l.change(token, csrf, "/api/places/remove", `{"id":"`+files.ID+`"}`)
	if w.Code != http.StatusOK || said(t, w).Next != "/places" {
		t.Fatal(w.Code, w.Body)
	}
	if left := l.places(); len(left) != 1 || left[0].ID != printer.ID {
		t.Fatalf("%+v", left)
	}
	rec := lastAudit(t, l)
	if rec.Action != "place-remove" || rec.Outcome != audit.Done || rec.Say != "Leyla Aliyeva removed the place File server, at 10.20.1.20 · TCP 445." {
		t.Fatalf("%+v", rec)
	}
	records := len(l.audit())
	for _, id := range []string{files.ID, "", strings.ToUpper(printer.ID), printer.ID + "0", printer.ID[:31], "../" + printer.ID} {
		w := l.change(token, csrf, "/api/places/remove", `{"id":"`+id+`"}`)
		if w.Code != http.StatusNotFound || said(t, w).Say != sayGone {
			t.Fatalf("%q: %d %s", id, w.Code, w.Body)
		}
	}
	if len(l.places()) != 1 || len(l.audit()) != records {
		t.Fatal("a refused removal changed something")
	}
}

func TestThePlacesPageEscapesWhatPlacesAreCalled(t *testing.T) {
	l := newLab(t)
	token, csrf := l.signIn("Leyla Aliyeva", leylaAt)
	if w := l.change(token, csrf, "/api/places", `{"name":"<img src=x>\"'&","where":"10.20.1.20:445","icon":"i-places","how":"direct"}`); w.Code != http.StatusOK {
		t.Fatal(w.Code, w.Body)
	}
	page := l.do(call{method: "GET", path: "/places", from: leylaAt, cookie: token}).Body.String()
	if strings.Contains(page, "<img src=x>") || strings.Count(page, "&lt;img src=x&gt;&#34;&#39;&amp;") != 3 {
		t.Fatalf("the name was not escaped in each of its three places:\n%s", page)
	}
}

// A place stays when root narrows the ceiling, and its card says the
// ceiling no longer covers it.
func TestAPlaceOutsideANarrowerCeilingIsMarked(t *testing.T) {
	l := newLab(t)
	token, csrf := l.signIn("Leyla Aliyeva", leylaAt)
	if w := l.change(token, csrf, "/api/places", `{"name":"File server","where":"10.20.1.20:445","icon":"i-places","how":"direct"}`); w.Code != http.StatusOK {
		t.Fatal(w.Code, w.Body)
	}
	var err error
	if l.ceiling, err = ceiling.Parse([]byte("borte-ceiling v1\nallow 10.20.0.0/16 tcp 22\n")); err != nil {
		t.Fatal(err)
	}
	l.serve()
	page := l.do(call{method: "GET", path: "/places", from: leylaAt, cookie: token}).Body.String()
	holds(t, page, "<span>Outside the ceiling: root allowed TCP 22 on 10.20.0.0/16, not 445, so nobody reaches it. To open it again, root runs this on the gate:</span>",
		`<p class="mono for-root">sudo borte ceiling --add &#34;10.20.1.20 tcp 445&#34;</p>`)
	// With no rule at all, the page says nothing can be added.
	if l.ceiling, err = ceiling.Parse([]byte("borte-ceiling v1\n")); err != nil {
		t.Fatal(err)
	}
	l.serve()
	page = l.do(call{method: "GET", path: "/places", from: leylaAt, cookie: token}).Body.String()
	if !strings.Contains(page, "Root allowed nothing, so no place can be added yet.") || !regexp.MustCompile(`root allowed nothing at 10\.20\.1\.20, so nobody`).MatchString(page) {
		t.Fatalf("the page does not say so:\n%s", page)
	}
}

func TestTheAdminPagesNeedTheCeilingTheSyncerTheWindowsTheDevicesTheSetAndTheSettings(t *testing.T) {
	l := newLab(t)
	full := func() AdminConfig {
		return AdminConfig{Name: name, Store: l.db, Keys: l.keys, Sessions: l.sessions, InSet: func(netip.Addr, [32]byte) bool { return false },
			Revoked: func(netip.Addr, [32]byte) {}, Added: func(netip.Addr, [32]byte) {}, Ceiling: l.ceiling, Grants: l.syncer, Windows: l.windows, Peers: func() []netwire.PeerInfo { return nil },
			Enrol: labEnrol, Gate: labGate, Now: time.Now, Log: l.log, Passkeys: l.passkeys,
			Signs: func(netip.Addr, [32]byte) why.Signs { return why.Signs{} }, Fresh: func(context.Context) {}}
	}
	AdminRoutes(full())
	for part, without := range map[string]func(*AdminConfig){
		"the ceiling":                            func(c *AdminConfig) { c.Ceiling = nil },
		"the grants' syncer":                     func(c *AdminConfig) { c.Grants = nil },
		"the windows":                            func(c *AdminConfig) { c.Windows = nil },
		"borte-netd's devices":                   func(c *AdminConfig) { c.Peers = nil },
		"the passkey challenges":                 func(c *AdminConfig) { c.Passkeys = nil },
		"the admin-device set":                   func(c *AdminConfig) { c.InSet = nil },
		"what leaves the admin-device set":       func(c *AdminConfig) { c.Revoked = nil },
		"what the pages enrolled":                func(c *AdminConfig) { c.Added = nil },
		"the tunnel's addresses":                 func(c *AdminConfig) { c.Enrol.Addrs = nil },
		"the tunnel's block":                     func(c *AdminConfig) { c.Gate.Block = netip.Prefix{} },
		"when Borte was installed":               func(c *AdminConfig) { c.Gate.Installed = time.Time{} },
		"what borted remembers of the devices":   func(c *AdminConfig) { c.Signs = nil },
		"a read of the devices when a page asks": func(c *AdminConfig) { c.Fresh = nil },
	} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("the admin pages started without %s", part)
				}
			}()
			c := full()
			without(&c)
			AdminRoutes(c)
		}()
	}
}

// The add form offers Borte's ten icons, the plain one chosen until an
// address is typed, with the guesses the form follows; the icon the admin
// sends is kept and shown on every card of that place. An icon that is not
// one of Borte's is refused unread: nothing is kept or recorded.
func TestAnAdminChoosesAPlacesIcon(t *testing.T) {
	l := newLab(t)
	token, csrf := l.signIn("Leyla Aliyeva", leylaAt)
	page := l.page(token, "/places")
	if n, m := strings.Count(page, `<input type="radio" name="icon" value="`), strings.Count(page, ` checked>`); n != 10 || m != 1 {
		t.Fatalf("%d icons, %d chosen:\n%s", n, m, page)
	}
	holds(t, page,
		`<label title="Web"><input type="radio" name="icon" value="i-globe"><svg class="icon" aria-hidden="true"><use href="/assets/icons.svg#i-globe"/></svg><span class="visually-hidden">Web</span></label>`,
		`<input type="radio" name="icon" value="i-places" checked>`,
		`data-guesses="{&#34;`, `&#34;22&#34;:&#34;i-terminal&#34;`, `&#34;80,443&#34;:&#34;i-globe&#34;`)
	if strings.Contains(page, `&#34;389&#34;`) || strings.Contains(page, "i-book") {
		t.Fatal("the form guesses an icon Borte has not")
	}
	records := len(l.audit())
	for _, body := range []string{
		`{"name":"File server","where":"10.20.1.20:445","how":"direct"}`,
		`{"name":"File server","where":"10.20.1.20:445","how":"direct","icon":""}`,
		`{"name":"File server","where":"10.20.1.20:445","icon":"i-book","how":"direct"}`,
		`{"name":"File server","where":"10.20.1.20:445","icon":"i-lock","how":"direct"}`,
		`{"name":"File server","where":"10.20.1.20:445","how":"direct","icon":"I-FOLDER"}`,
		`{"name":"File server","where":"10.20.1.20:445","how":"direct","icon":"i-folder\u0000"}`,
		`{"name":"File server","where":"10.20.1.20:445","how":"direct","icon":["i-folder"]}`,
		`{"name":"File server","where":"10.20.1.20:445","icon":"i-folder","icon":"i-git","how":"direct"}`,
		`{"name":"File server","where":"10.20.1.20:445","how":"direct","Icon":"i-folder"}`,
		`{"name":"File server","where":"10.20.1.20:445","how":"direct","icon":"` + strings.Repeat("i", 300) + `"}`,
		`{"name":"File server","where":"10.20.1.20:445","how":"direct","icon":"../borte-icon.svg"}`,
	} {
		w := l.change(token, csrf, "/api/places", body)
		if r := said(t, w); w.Code != http.StatusBadRequest || r.Say != sayRead || r.Field != "" {
			t.Fatalf("%s: %d %+v", body, w.Code, r)
		}
	}
	if all, n := l.places(), len(l.audit()); len(all) != 0 || n != records {
		t.Fatalf("a refused icon kept %+v and %d records", all, n-records)
	}
	l.keeps(token, csrf, "/api/places", `{"name":"File server","where":"10.20.1.20:445","icon":"i-database","how":"direct"}`)
	if all := l.places(); len(all) != 1 || all[0].Icon != "i-database" {
		t.Fatalf("%+v", all)
	}
	holds(t, l.page(token, "/places"),
		`<span class="place-icon"><svg class="icon" aria-hidden="true"><use href="/assets/icons.svg#i-database"/></svg></span><div class="cell-text"><h3>File server</h3><span class="cell-sub">Windows file sharing</span>`)
	holds(t, l.page(token, "/"), `#i-database"/></svg>`)
}
