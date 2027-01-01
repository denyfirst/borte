package pages

import (
	"bytes"
	"crypto/tls"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/admins"
	"github.com/denyfirst/borte/internal/appcert"
	"github.com/denyfirst/borte/internal/audit"
	"github.com/denyfirst/borte/internal/factor"
	"github.com/denyfirst/borte/internal/netwire"
	"github.com/denyfirst/borte/internal/passkey"
	"github.com/denyfirst/borte/internal/passkey/passkeytest"
	"github.com/denyfirst/borte/internal/places"
	"github.com/denyfirst/borte/internal/store"
	"github.com/denyfirst/borte/internal/unlock"
)

// The exit suite of Phase 2 (ADR 0001, ADR 0007). It walks every route the
// admin pages serve and calls each as its access says it may not be
// called: without a session or from another device, without these pages'
// origin or the session's token, with fields it does not take, with
// another kind's objects, and for another name. Every answer is read for
// a secret, its headers and its cookies.

// suite is every route and the access the suite expects of it. A new route
// must be added here, and so is called as its access says.
var suite = map[string]access{
	"GET /sign-in":                        open,
	"POST /api/sign-in":                   open,
	"POST /api/sign-in/passkey/begin":     open,
	"POST /api/sign-in/passkey":           open,
	"GET /assets/borte.css":               open,
	"GET /assets/icons.svg":               open,
	"GET /assets/borte.js":                open,
	"GET /assets/schibsted-grotesk.woff2": open,
	"GET /favicon.svg":                    open,
	"GET /{$}":                            page,
	"GET /gate":                           page,
	"GET /audit":                          page,
	"GET /audit/download":                 page,
	"GET /people":                         page,
	"GET /devices":                        page,
	"GET /devices/check":                  page,
	"GET /places":                         page,
	"POST /api/sign-out":                  change,
	"POST /api/fresh":                     change,
	"POST /api/unlock":                    change,
	"POST /api/everyone-out":              change,
	"POST /api/people":                    change,
	"POST /api/people/change":             change,
	"POST /api/people/remove":             change,
	"POST /api/people/lock":               change,
	"POST /api/people/code/wait":          change,
	"POST /api/people/code/reset":         change,
	"POST /api/people/passkey/remove":     change,
	"POST /api/people/code/show":          change,
	"POST /api/people/code/finish":        change,
	"POST /api/people/code/setup":         change,
	"POST /api/groups":                    change,
	"POST /api/groups/change":             change,
	"POST /api/groups/remove":             change,
	"POST /api/devices":                   change,
	"POST /api/devices/assign":            change,
	"POST /api/devices/revoke":            change,
	"POST /api/devices/end":               change,
	"POST /api/devices/lock":              change,
	"POST /api/places":                    change,
	"POST /api/places/remove":             change,
	"POST /api/places/look":               change,
	"POST /api/places/look/again":         change,
	"POST /api/places/ask":                change,
	"POST /api/places/trust":              change,
	"POST /api/certificate/renew":         change,
	"POST /api/certificate/places/renew":  change,
	"POST /api/certificate/record":        change,
	"POST /api/updates/look":              change,
	"POST /api/updates/daily":             change,
	"POST /api/passkeys/add/begin":        change,
	"POST /api/passkeys/add":              change,
	"POST /api/passkeys/remove":           change,
	"POST /api/passkeys/use/begin":        change,
	"POST /api/fresh/passkey":             change,
	"POST /api/unlock/passkey":            change,
	"POST /api/everyone-out/passkey":      change,
}

// served is a route as the suite calls it.
type served struct {
	method, path string
	access       access
}

func (s served) String() string { return s.method + " " + s.path }

// served returns every route the admin pages serve, in a fixed order.
func routesServed(t *testing.T) []served {
	t.Helper()
	var out []served
	for _, r := range (&adminPages{}).routes() {
		method, path, ok := strings.Cut(r.pattern, " ")
		if !ok {
			t.Fatalf("a route without a method: %q", r.pattern)
		}
		out = append(out, served{method: method, path: strings.TrimSuffix(path, "{$}"), access: r.access})
	}
	slices.SortFunc(out, func(a, b served) int { return strings.Compare(a.String(), b.String()) })
	return out
}

func routesOf(t *testing.T, want access) []served {
	t.Helper()
	var out []served
	for _, s := range routesServed(t) {
		if s.access == want {
			out = append(out, s)
		}
	}
	if len(out) == 0 {
		t.Fatalf("no route of access %d", want)
	}
	return out
}

func TestEveryRouteIsInTheExitSuite(t *testing.T) {
	got := map[string]access{}
	for _, r := range (&adminPages{}).routes() {
		if _, twice := got[r.pattern]; twice {
			t.Errorf("%s is served twice", r.pattern)
		}
		got[r.pattern] = r.access
	}
	for p, a := range got {
		if want, ok := suite[p]; !ok || want != a {
			t.Errorf("%s is served with access %d; the suite expects %d (listed: %v)", p, a, want, ok)
		}
	}
	for p := range suite {
		if _, ok := got[p]; !ok {
			t.Errorf("%s is in the suite but not served", p)
		}
	}
}

// exitWorld is the world the suite calls each route in: newWorld's places,
// group, people and devices, Leyla signed in with a fresh factor, and
// Kamal signed in on his own device.
type exitWorld struct {
	world
	kamal, kamalCSRF string
	ayselKey         factor.Seed                // shown in Leyla's dialog
	raufsPasskey     []byte                     // the ID of a passkey Rauf keeps
	leylasPasskey    []byte                     // the ID of a passkey of Leyla's own
	ownAdd           string                     // a new passkey of Leyla's, for a challenge her session holds
	leylasAuth       *passkeytest.Authenticator // keeps Leyla's passkey
	used             map[string]string          // Leyla's passkey used, by path, each for its own challenge
	stopped          string                     // the ID of a web place Borte stopped, whose app shows ownCert
	notes            string                     // the ID of a web place Borte opens
}

// at is where the page at path is in this world: the one that says why a
// device does not connect says it of one.
func (e exitWorld) at(path string) string {
	if path == whyPath {
		return path + "?device=" + e.laptop.ID
	}
	return path
}

func newExitWorld(l *lab) exitWorld {
	l.t.Helper()
	// The gate opens web places too, so the suite calls every route.
	public := appcert.Cert{Name: "notes.example.com"}
	l.look = (&apps{shows: map[string]appcert.Cert{"10.20.3.4:443": ownCert, "10.20.3.5:443": public}}).look
	l.serve()
	e := exitWorld{world: newWorld(l)}
	// One of them is stopped: its app shows another certificate.
	if err := l.db.Update(func(tx *bolt.Tx) error {
		web := places.Web{Label: "monitoring", App: places.App{At: netip.MustParseAddrPort("10.20.3.4:443"), TLS: true}, Cert: renewed, Trusted: l.now.Unix()}
		p, err := places.AddWeb(tx, l.ceiling, "Monitoring", web, "i-chart", l.now)
		if err != nil {
			return err
		}
		e.stopped = p.ID
		web = places.Web{Label: "notes", App: places.App{At: netip.MustParseAddrPort("10.20.3.5:443"), TLS: true}, Cert: public, Trusted: l.now.Unix()}
		p, err = places.AddWeb(tx, l.ceiling, "Notes", web, "i-doc", l.now)
		e.notes = p.ID
		return err
	}); err != nil {
		l.t.Fatal(err)
	}
	l.stop("Monitoring", ownCert)
	// Leyla's admin device is Rauf's too, so it has a place to unlock.
	l.enrol(append(l.peers, netwire.PeerInfo{Key: [32]byte{1, 9}, Addr: leylaAt, Admin: true})...)
	var leylas string
	for _, d := range l.devices() {
		if d.Addr == leylaAt {
			leylas = d.ID
			if r := l.assign(e.world, d.ID, e.rauf.ID, "Leyla's laptop"); r.StatusCode != http.StatusOK {
				l.t.Fatal(r.Status)
			}
		}
	}
	// Rauf has a code, and five wrong ones closed his unlocking.
	l.giveCode(e.rauf.ID, leylas, 5)
	// Rauf keeps a passkey.
	e.raufsPasskey = l.givePasskey(e.rauf.ID, "Rauf's phone")
	// Leyla keeps a passkey of her own.
	e.leylasAuth = passkeytest.New(labParty, passkey.ES256, false)
	e.leylasPasskey = l.keepPasskeyOf(passkey.Admin(l.record("Leyla Aliyeva").ID), "Leyla's key", e.leylasAuth)
	e.used = map[string]string{}
	// A key for Aysel's code waits in Leyla's dialog.
	if err := l.db.Update(func(tx *bolt.Tx) error {
		var err error
		e.ayselKey, err = unlock.ShowInPerson(tx, l.keys, e.aysel.ID, l.record("Leyla Aliyeva").ID, l.now)
		return err
	}); err != nil {
		l.t.Fatal(err)
	}
	// borted takes every Renew now, once its record is kept.
	l.renew = func(record func() error) error { return record() }
	l.renewPlaces = func(record func() error) error { return record() }
	l.askRecord = func(record func() error) error { return record() }
	l.serve()
	e.kamal, e.kamalCSRF = l.signIn("Kamal", kamalAt)
	// Each code works once, so the changes that ask for one get a new one.
	l.now = l.now.Add(factor.Step * time.Second)
	l.netd.took()
	e.ownAdd = l.ownCreation(e.token, e.csrf, leylaAt, passkeytest.New(labParty, passkey.ES256, false), "A new key")
	return e
}

func js(t *testing.T, fields map[string]any) string {
	t.Helper()
	b, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// valid is a body path keeps in a new exit world.
func (e exitWorld) valid(l *lab, path string) string {
	l.t.Helper()
	t := l.t
	switch path {
	case "/api/sign-in", "/api/fresh", "/api/unlock", "/api/everyone-out":
		return js(t, map[string]any{"code": l.code("Leyla Aliyeva")})
	case "/api/sign-out", "/api/certificate/renew", "/api/certificate/places/renew", "/api/certificate/record", "/api/updates/look":
		return `{}`
	case "/api/updates/daily":
		return `{"daily":"on"}`
	case "/api/people":
		return js(t, map[string]any{"name": "Nigar", "email": "nigar@example.org", "until": "", "groups": []string{e.eng.ID}})
	case "/api/people/change":
		return js(t, map[string]any{"id": e.aysel.ID, "name": "Aysel", "email": "", "until": "", "groups": []string{e.eng.ID}})
	case "/api/people/remove":
		return js(t, map[string]any{"id": e.aysel.ID})
	case "/api/people/lock", "/api/people/code/wait", "/api/people/code/reset":
		return js(t, map[string]any{"id": e.rauf.ID})
	case "/api/passkeys/add/begin", "/api/passkeys/use/begin", "/api/sign-in/passkey/begin":
		return `{}`
	case "/api/sign-in/passkey":
		return e.use(l, path, call{method: "POST", path: "/api/sign-in/passkey/begin", from: leylaAt, body: `{}`})
	case "/api/fresh/passkey", "/api/unlock/passkey", "/api/everyone-out/passkey":
		return e.use(l, path, e.asLeyla("/api/passkeys/use/begin", `{}`))
	case "/api/passkeys/add":
		return e.ownAdd
	case "/api/passkeys/remove":
		return js(t, map[string]any{"passkey": b64.EncodeToString(e.leylasPasskey)})
	case "/api/people/passkey/remove":
		return js(t, map[string]any{"id": e.rauf.ID, "passkey": b64.EncodeToString(e.raufsPasskey)})
	case "/api/people/code/show", "/api/people/code/setup":
		return js(t, map[string]any{"id": e.aysel.ID})
	case "/api/people/code/finish":
		return js(t, map[string]any{"id": e.aysel.ID, "code": factor.Code(e.ayselKey, l.now)})
	case "/api/groups":
		return js(t, map[string]any{"name": "Design", "places": []string{e.files}, "open": []string{e.files}, "window": "4", "people": []string{e.aysel.ID}})
	case "/api/groups/change":
		return js(t, map[string]any{"id": e.eng.ID, "name": "Engineering", "places": []string{e.git, e.files}, "open": []string{e.files}, "window": "24", "people": []string{e.rauf.ID}})
	case "/api/groups/remove":
		return js(t, map[string]any{"id": e.eng.ID})
	case "/api/devices":
		return js(t, map[string]any{"person": e.aysel.ID, "name": "Aysel's phone", "key": ""})
	case "/api/devices/assign":
		return js(t, map[string]any{"id": e.laptop.ID, "person": e.aysel.ID, "name": "Laptop"})
	case "/api/devices/revoke":
		return js(t, map[string]any{"id": e.phone.ID})
	case "/api/devices/lock":
		return js(t, map[string]any{"id": e.laptop.ID})
	case "/api/devices/end":
		return js(t, map[string]any{"id": e.laptop.ID, "until": unix(l.now.Add(24 * time.Hour).Unix())})
	case "/api/places":
		return js(t, map[string]any{"name": "Wiki", "where": "10.20.3.4:443", "icon": "i-doc", "how": "direct"})
	case "/api/places/remove":
		return js(t, map[string]any{"id": e.files})
	case "/api/places/look":
		return js(t, map[string]any{"label": "wiki", "app": "https://10.20.3.4"})
	case "/api/places/look/again":
		return js(t, map[string]any{"id": e.stopped})
	case "/api/places/ask":
		return js(t, map[string]any{"id": e.notes})
	case "/api/places/trust":
		return js(t, map[string]any{"id": e.stopped, "cert": ownCert.ID()})
	}
	t.Fatalf("no valid body for %s", path)
	return ""
}

// use is Leyla's passkey used for path, as her page sends it, for a
// challenge begin asks for. It is made the first time path asks for it in
// a world, so a world holds only the challenges its tests use.
func (e exitWorld) use(l *lab, path string, begin call) string {
	l.t.Helper()
	if body, ok := e.used[path]; ok {
		return body
	}
	w := l.do(begin)
	var b begun
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &b) != nil {
		l.t.Fatalf("beginning to use a passkey for %s: %d %s", path, w.Code, w.Body)
	}
	e.used[path] = assertionBody(e.leylasAuth.Get(unb64(l.t, b.Challenge), e.leylasPasskey))
	return e.used[path]
}

// asLeyla is a change as Leyla's page sends it.
func (e exitWorld) asLeyla(path, body string) call {
	return call{method: "POST", path: path, from: leylaAt, cookie: e.token, body: body, header: map[string]string{CSRFHeader: e.csrf}}
}

// objects is every record the store keeps but the audit log, so a test
// sees whether a request changed anything the log does not say.
func (l *lab) objects() map[string]string {
	l.t.Helper()
	out := map[string]string{}
	var walk func(prefix string, b *bolt.Bucket) error
	walk = func(prefix string, b *bolt.Bucket) error {
		return b.ForEach(func(k, v []byte) error {
			if v == nil {
				return walk(prefix+string(k)+"/", b.Bucket(k))
			}
			out[prefix+string(k)] = string(v)
			return nil
		})
	}
	if err := l.db.View(func(tx *bolt.Tx) error {
		return tx.ForEach(func(name []byte, b *bolt.Bucket) error {
			if bytes.Equal(name, store.Audit) {
				return nil
			}
			return walk(string(name)+"/", b)
		})
	}); err != nil {
		l.t.Fatal(err)
	}
	delete(out, string(store.Meta)+"/audit-head")
	return out
}

// untouched checks that nothing changed since before but refusals in the
// audit log, and that borte-netd was asked nothing.
func (l *lab) untouched(label string, before map[string]string, records int) {
	l.t.Helper()
	if after := l.objects(); !maps.Equal(before, after) {
		for k := range after {
			if before[k] != after[k] {
				l.t.Errorf("%s changed %s", label, k)
			}
		}
		for k := range before {
			if _, ok := after[k]; !ok {
				l.t.Errorf("%s removed %s", label, k)
			}
		}
	}
	all := l.all()
	for _, r := range all[records:] {
		if r.Outcome != audit.Refused {
			l.t.Errorf("%s recorded %q, which is not a refusal", label, r.Say)
		}
	}
	if asked := l.netd.took(); len(asked) > 0 {
		l.t.Errorf("%s asked borte-netd %d things", label, len(asked))
	}
}

// Every page needs a session from the device it began on, while its admin
// and device hold. Without one it sends the browser to sign in, shows
// nothing and changes nothing.
func TestEveryPageNeedsASessionFromItsDevice(t *testing.T) {
	cases := map[string]func(l *lab, e exitWorld) call{
		"without a session":    func(*lab, exitWorld) call { return call{from: leylaAt} },
		"with a made-up token": func(*lab, exitWorld) call { return call{from: leylaAt, cookie: strings.Repeat("A", 43)} },
		"with Leyla's token from Kamal's device": func(_ *lab, e exitWorld) call {
			return call{from: kamalAt, cookie: e.token}
		},
		"with Leyla's token once her device left the set": func(l *lab, e exitWorld) call {
			delete(l.inSet, leylaAt)
			return call{from: leylaAt, cookie: e.token}
		},
		"with Leyla's token once she was removed": func(l *lab, e exitWorld) call {
			if err := l.db.Update(func(tx *bolt.Tx) error { return admins.Remove(tx, l.ids["Leyla Aliyeva"]) }); err != nil {
				l.t.Fatal(err)
			}
			return call{from: leylaAt, cookie: e.token}
		},
		"with Leyla's token after fifteen idle minutes": func(l *lab, e exitWorld) call {
			l.now = l.now.Add(15*time.Minute + time.Second)
			return call{from: leylaAt, cookie: e.token}
		},
	}
	for _, rt := range routesOf(t, page) {
		for label, prep := range cases {
			l := newLab(t)
			e := newExitWorld(l)
			c := prep(l, e)
			before, records := l.objects(), len(l.all())
			c.method, c.path, c.header = rt.method, e.at(rt.path), map[string]string{"Sec-Fetch-Site": "same-origin"}
			w := l.do(c)
			if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/sign-in" || w.Body.Len() > 64 {
				t.Errorf("%s %s: %d %q\n%s", rt, label, w.Code, w.Header().Get("Location"), w.Body)
			}
			l.untouched(rt.String()+" "+label, before, records)
			// The session stays ended, even back on its own device.
			l.inSet[leylaAt] = [32]byte{1, 9}
			if w := l.do(call{method: rt.method, path: e.at(rt.path), from: leylaAt, cookie: e.token,
				header: map[string]string{"Sec-Fetch-Site": "same-origin"}}); label != "without a session" &&
				label != "with a made-up token" && w.Code != http.StatusSeeOther {
				t.Errorf("%s %s: the session came back: %d", rt, label, w.Code)
			}
		}
		// With its session, the page answers.
		l := newLab(t)
		e := newExitWorld(l)
		if w := l.do(call{method: rt.method, path: e.at(rt.path), from: leylaAt, cookie: e.token,
			header: map[string]string{"Sec-Fetch-Site": "same-origin"}}); w.Code != http.StatusOK {
			t.Errorf("%s with its session: %d", rt, w.Code)
		}
	}
	// Open routes answer without one.
	for _, rt := range routesOf(t, open) {
		if rt.method != http.MethodGet {
			continue
		}
		l := newLab(t)
		if w := l.do(call{method: rt.method, path: rt.path, from: leylaAt}); w.Code != http.StatusOK {
			t.Errorf("%s without a session: %d", rt, w.Code)
		}
	}
}

// refusal is a change sent one way these pages never send it.
type refusal struct {
	label  string
	status int
	call   func(e exitWorld, c call) call
}

func setHeader(k, v string) func(exitWorld, call) call {
	return func(_ exitWorld, c call) call {
		c.edit = func(r *http.Request) {
			if v == "" {
				r.Header.Del(k)
			} else {
				r.Header.Set(k, v)
			}
		}
		return c
	}
}

func addHeader(k, v string) func(exitWorld, call) call {
	return func(_ exitWorld, c call) call {
		c.edit = func(r *http.Request) { r.Header.Add(k, v) }
		return c
	}
}

// refusals are the ways a change can come but from these pages, in this
// session, with its token. The last one ends Leyla's session.
var refusals = []refusal{
	{"without Sec-Fetch-Site", http.StatusForbidden, setHeader("Sec-Fetch-Site", "")},
	{"from a web place (same-site)", http.StatusForbidden, setHeader("Sec-Fetch-Site", "same-site")},
	{"from another site", http.StatusForbidden, setHeader("Sec-Fetch-Site", "cross-site")},
	{"typed in", http.StatusForbidden, setHeader("Sec-Fetch-Site", "none")},
	{"with Sec-Fetch-Site twice", http.StatusForbidden, addHeader("Sec-Fetch-Site", "same-origin")},
	{"without Origin", http.StatusForbidden, setHeader("Origin", "")},
	{"from another origin", http.StatusForbidden, setHeader("Origin", "https://evil.example")},
	{"from a web place's origin", http.StatusForbidden, setHeader("Origin", "https://wiki."+name)},
	{"from the name over HTTP", http.StatusForbidden, setHeader("Origin", "http://"+name)},
	{"from an opaque origin", http.StatusForbidden, setHeader("Origin", "null")},
	{"with Origin twice", http.StatusForbidden, addHeader("Origin", "https://"+name)},
	{"as a form", http.StatusUnsupportedMediaType, setHeader("Content-Type", "application/x-www-form-urlencoded")},
	{"as a multipart form", http.StatusUnsupportedMediaType, setHeader("Content-Type", "multipart/form-data; boundary=x")},
	{"as plain text", http.StatusUnsupportedMediaType, setHeader("Content-Type", "text/plain")},
	{"without a type", http.StatusUnsupportedMediaType, setHeader("Content-Type", "")},
	{"with the type twice", http.StatusUnsupportedMediaType, addHeader("Content-Type", "application/json")},
	{"without a session", http.StatusUnauthorized, func(_ exitWorld, c call) call { c.cookie = ""; return c }},
	{"with a made-up session", http.StatusUnauthorized, func(_ exitWorld, c call) call { c.cookie = strings.Repeat("A", 43); return c }},
	{"without the CSRF token", http.StatusForbidden, setHeader(CSRFHeader, "")},
	{"with a made-up CSRF token", http.StatusForbidden, setHeader(CSRFHeader, strings.Repeat("A", 43))},
	{"with Kamal's CSRF token", http.StatusForbidden, func(e exitWorld, c call) call { c.header = map[string]string{CSRFHeader: e.kamalCSRF}; return c }},
	{"in Kamal's session with Leyla's CSRF token", http.StatusForbidden, func(e exitWorld, c call) call {
		c.from, c.cookie = kamalAt, e.kamal
		return c
	}},
	{"with the CSRF token twice", http.StatusForbidden, func(e exitWorld, c call) call {
		c.edit = func(r *http.Request) { r.Header.Add(CSRFHeader, e.csrf) }
		return c
	}},
	{"in Leyla's session from Kamal's device", http.StatusUnauthorized, func(_ exitWorld, c call) call { c.from = kamalAt; return c }},
}

// Every change needs these pages' origin, JSON, a session from its device
// and the session's own CSRF token. Without any one of them it is refused
// before it is read, and nothing changes.
func TestEveryChangeNeedsThesePagesASessionAndItsToken(t *testing.T) {
	for _, rt := range routesOf(t, change) {
		l := newLab(t)
		e := newExitWorld(l)
		for _, f := range refusals {
			before, records := l.objects(), len(l.all())
			c := f.call(e, e.asLeyla(rt.path, e.valid(l, rt.path)))
			w := l.do(c)
			if w.Code != f.status {
				t.Errorf("%s %s: %d, want %d: %s", rt, f.label, w.Code, f.status, w.Body)
			}
			l.untouched(rt.String()+" "+f.label, before, records)
		}
	}
}

// firstField is the first key of a JSON object, if it has one.
func firstField(body string) (string, bool) {
	d := json.NewDecoder(strings.NewReader(body))
	if t, err := d.Token(); err != nil || t != json.Delim('{') {
		return "", false
	}
	k, err := d.Token()
	key, ok := k.(string)
	return key, err == nil && ok
}

// with adds a field before a body's own.
func with(field string) func(string) (string, bool) {
	return func(body string) (string, bool) {
		if body == "{}" {
			return "{" + field + "}", true
		}
		return "{" + field + "," + body[1:], true
	}
}

// foreign are bodies made from a change's own: each adds a field the
// change does not take, or breaks its one form.
var foreign = []struct {
	label string
	body  func(valid string) (string, bool)
}{
	{"with an admin flag", with(`"admin":true`)},
	{"with a role", with(`"role":"admin"`)},
	{"with an owner", with(`"owner":"Kamal"`)},
	{"with a prototype", with(`"__proto__":{"admin":true}`)},
	{"with its first field in capitals", func(v string) (string, bool) {
		k, ok := firstField(v)
		if !ok || k == "" {
			return "", false
		}
		return strings.Replace(v, `"`+k+`":`, `"`+strings.ToUpper(k[:1])+k[1:]+`":`, 1), true
	}},
	{"with its first field twice", func(v string) (string, bool) {
		k, ok := firstField(v)
		return `{"` + k + `":"x",` + v[1:], ok
	}},
	{"with a number for its first field", func(v string) (string, bool) {
		k, ok := firstField(v)
		var fields map[string]any
		if !ok || json.Unmarshal([]byte(v), &fields) != nil {
			return "", false
		}
		fields[k] = 1
		b, err := json.Marshal(fields)
		return string(b), err == nil
	}},
	{"followed by another object", func(v string) (string, bool) { return v + "{}", true }},
	{"inside a list", func(v string) (string, bool) { return "[" + v + "]", true }},
	{"as null", func(string) (string, bool) { return "null", true }},
	{"empty", func(string) (string, bool) { return "", true }},
}

// Every change, signing in included, takes one object of its own fields,
// each exactly as written and once. A field it does not take, such as an
// admin flag, is refused before anything is read further, and nothing is
// kept or recorded; the same body without it is kept.
func TestEveryChangeTakesOnlyItsOwnFields(t *testing.T) {
	routes := append(routesOf(t, change), served{method: "POST", path: "/api/sign-in", access: open})
	for _, rt := range routes {
		l := newLab(t)
		e := newExitWorld(l)
		send := func(body string) *httptest.ResponseRecorder {
			c := e.asLeyla(rt.path, body)
			if rt.access == open {
				c.cookie, c.header = "", nil
			}
			return l.do(c)
		}
		valid := e.valid(l, rt.path)
		for _, f := range foreign {
			body, ok := f.body(valid)
			if !ok {
				continue
			}
			if json.Valid([]byte(body)) && body == valid {
				t.Fatalf("%s %s: the body did not change", rt, f.label)
			}
			before, records, open := l.objects(), len(l.all()), l.sessions.Count()
			w := send(body)
			if w.Code != http.StatusBadRequest || said(t, w).Say != sayRead {
				t.Errorf("%s %s: %d %s\n%s", rt, f.label, w.Code, w.Body, body)
			}
			l.untouched(rt.String()+" "+f.label, before, records)
			if len(l.all()) != records || l.sessions.Count() != open {
				t.Errorf("%s %s was recorded or opened a session", rt, f.label)
			}
		}
		if w := send(e.valid(l, rt.path)); w.Code != http.StatusOK {
			t.Errorf("%s with its own fields: %d %s", rt, w.Code, w.Body)
		}
	}
}

// named are the fields of the changes that name an object, with the kind
// of object each must name.
var named = []struct{ path, field, kind string }{
	{"/api/people", "groups", "group"},
	{"/api/people/change", "id", "person"},
	{"/api/people/change", "groups", "group"},
	{"/api/people/remove", "id", "person"},
	{"/api/people/lock", "id", "person"},
	{"/api/people/code/wait", "id", "person"},
	{"/api/people/code/reset", "id", "person"},
	{"/api/people/passkey/remove", "id", "person"},
	{"/api/people/code/show", "id", "person"},
	{"/api/people/code/finish", "id", "person"},
	{"/api/people/code/setup", "id", "person"},
	{"/api/groups", "places", "place"},
	{"/api/groups", "open", "place"},
	{"/api/groups", "people", "person"},
	{"/api/groups/change", "id", "group"},
	{"/api/groups/change", "places", "place"},
	{"/api/groups/change", "open", "place"},
	{"/api/groups/change", "people", "person"},
	{"/api/groups/remove", "id", "group"},
	{"/api/devices", "person", "person"},
	{"/api/devices/assign", "id", "device"},
	{"/api/devices/assign", "person", "person"},
	{"/api/devices/revoke", "id", "device"},
	{"/api/devices/end", "id", "device"},
	{"/api/devices/lock", "id", "device"},
	{"/api/places/remove", "id", "place"},
	{"/api/places/look/again", "id", "place"},
	{"/api/places/ask", "id", "place"},
	{"/api/places/trust", "id", "place"},
}

// Every object a change names is named by a random ID and checked against
// its kind: another kind's ID, an admin's, one no object holds, or none is
// refused, and nothing changes but a refusal in the audit log.
func TestEveryChangeNamesOnlyObjectsOfItsOwnKind(t *testing.T) {
	// Every field that names an object is in the table.
	l := newLab(t)
	e := newExitWorld(l)
	for _, rt := range routesOf(t, change) {
		var fields map[string]any
		if err := json.Unmarshal([]byte(e.valid(l, rt.path)), &fields); err != nil {
			t.Fatal(err)
		}
		for k := range fields {
			if !slices.Contains([]string{"id", "person", "people", "groups", "places", "open"}, k) {
				continue
			}
			// A new passkey's own ID names no object: only its owner's list
			// holds it, and TestAnAdminChangesOnlyTheirOwnPasskeys tries that.
			if rt.path == "/api/passkeys/add" && k == "id" {
				continue
			}
			// A used passkey's ID names one of the admin's own, and
			// TestAnAdminUsesOnlyTheirOwnPasskeys tries another's.
			if strings.HasSuffix(rt.path, "/passkey") && k == "id" {
				continue
			}
			if !slices.ContainsFunc(named, func(n struct{ path, field, kind string }) bool { return n.path == rt.path && n.field == k }) {
				t.Errorf("%s names an object in %q, which the suite does not try", rt, k)
			}
		}
	}
	unknown, err := store.NewID()
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range named {
		l := newLab(t)
		e := newExitWorld(l)
		objects := map[string]string{"person": e.aysel.ID, "group": e.eng.ID, "place": e.git, "device": e.laptop.ID,
			"admin": l.ids["Kamal"], "unknown": unknown, "none": ""}
		valid := e.valid(l, n.path)
		for kind, id := range objects {
			if kind == n.kind {
				continue
			}
			var fields map[string]any
			if err := json.Unmarshal([]byte(valid), &fields); err != nil {
				t.Fatal(err)
			}
			if _, list := fields[n.field].([]any); list {
				fields[n.field] = []string{id}
			} else {
				fields[n.field] = id
			}
			before, records := l.objects(), len(l.all())
			w := l.do(e.asLeyla(n.path, js(t, fields)))
			if w.Code < 400 || w.Code >= 500 {
				t.Errorf("%s with %s for %s: %d %s", n.path, kind, n.field, w.Code, w.Body)
			}
			l.untouched(n.path+" with "+kind+" for "+n.field, before, records)
		}
		if w := l.do(e.asLeyla(n.path, valid)); w.Code != http.StatusOK {
			t.Errorf("%s with its own %s: %d %s", n.path, n.kind, w.Code, w.Body)
		}
	}
}

// answered is one request the sweep sent and its answer.
type answered struct {
	route served
	label string
	req   *http.Request
	w     *httptest.ResponseRecorder
}

// swept is every answer of a sweep and the secrets its worlds held.
type swept struct {
	answers []answered
	// tokens are the sessions' tokens: only the Set-Cookie of a sign-in
	// may carry one.
	tokens []string
	// csrf are the sessions' CSRF tokens: only their pages may carry one.
	csrf []string
	// secrets may be nowhere: sign-in keys, recovery codes, the sealing
	// key, preshared keys, and the key shown for a person's code, which goes
	// out only as a QR code.
	secrets []string
	// setups are the setup codes made: only the answer that made one may
	// carry it.
	setups []string
	logs   []byte
}

// forms are the ways a secret may be written.
func forms(raw []byte) []string {
	return []string{string(raw), hex.EncodeToString(raw), base64.StdEncoding.EncodeToString(raw), base64.RawStdEncoding.EncodeToString(raw),
		base64.URLEncoding.EncodeToString(raw), base64.RawURLEncoding.EncodeToString(raw), base32.StdEncoding.EncodeToString(raw)}
}

// sweep calls every route as the pages call it and in the ways the pages
// refuse, each in a new exit world, and keeps every answer, those of the
// worlds' own sign-ins included.
func sweep(t *testing.T) swept {
	t.Helper()
	var s swept
	for _, rt := range routesServed(t) {
		l := newLab(t)
		label := "setting up"
		l.tap = func(_ call, r *http.Request, w *httptest.ResponseRecorder) {
			s.answers = append(s.answers, answered{route: rt, label: label, req: r, w: w})
			var made setupMade
			if r.URL.Path == "/api/people/code/setup" && w.Code == http.StatusOK && json.Unmarshal(w.Body.Bytes(), &made) == nil {
				s.setups = append(s.setups, made.Setup, strings.ReplaceAll(made.Setup, "-", ""))
			}
			for _, c := range w.Result().Cookies() {
				if c.Name == SessionCookie && c.Value != "" {
					s.tokens = append(s.tokens, c.Value)
				}
			}
		}
		e := newExitWorld(l)
		s.tokens = append(s.tokens, e.token, e.kamal)
		s.csrf = append(s.csrf, e.csrf, e.kamalCSRF)
		for _, who := range []string{"Leyla Aliyeva", "Kamal"} {
			seed := l.seeds[who]
			s.secrets = append(s.secrets, forms(seed[:])...)
			s.secrets = append(s.secrets, seed.Text(), strings.ToLower(seed.Text()))
			for _, c := range l.codes[who] {
				s.secrets = append(s.secrets, c, strings.ReplaceAll(c, "-", ""), strings.ToLower(c))
			}
		}
		s.secrets = append(s.secrets, forms(e.ayselKey[:])...)
		s.secrets = append(s.secrets, e.ayselKey.Text(), strings.ToLower(e.ayselKey.Text()))
		s.secrets = append(s.secrets, forms(labPSK[:])...)
		s.secrets = append(s.secrets, forms(bytes.Repeat([]byte{7}, 32))...)
		at := func(l string) { label = l }
		get := call{method: rt.method, path: e.at(rt.path), from: leylaAt, header: map[string]string{"Sec-Fetch-Site": "same-origin"}}
		switch {
		case rt.access == open && rt.method == http.MethodGet:
			at("as the pages ask")
			l.do(get)
			at("in a session")
			get.cookie = e.token
			l.do(get)
		case rt.access == open:
			at("with a wrong code")
			l.do(call{method: "POST", path: rt.path, from: leylaAt, body: `{"code":"` + l.wrong("Leyla Aliyeva") + `"}`})
			at("with a recovery code")
			l.do(call{method: "POST", path: rt.path, from: leylaAt, body: `{"recovery":"` + l.codes["Leyla Aliyeva"][2] + `"}`})
			at("from a device that is no admin's")
			l.do(call{method: "POST", path: rt.path, from: otherAt, body: `{"code":"` + l.code("Kamal") + `"}`})
			at("as the pages ask")
			l.do(call{method: "POST", path: rt.path, from: leylaAt, body: e.valid(l, rt.path)})
		case rt.access == page:
			check := call{method: rt.method, path: e.at(rt.path), from: leylaAt, header: map[string]string{"Sec-Fetch-Site": "same-origin", liveHeader: "1"}}
			at("checked without a session")
			l.do(check)
			at("without a session")
			l.do(get)
			at("as the pages ask")
			get.cookie = e.token
			l.do(get)
			at("checked as the pages check")
			check.cookie = e.token
			l.do(check)
		default:
			at("without a session")
			l.do(call{method: "POST", path: rt.path, from: leylaAt, body: e.valid(l, rt.path)})
			at("with Kamal's CSRF token")
			l.do(call{method: "POST", path: rt.path, from: leylaAt, cookie: e.token, body: e.valid(l, rt.path), header: map[string]string{CSRFHeader: e.kamalCSRF}})
			if strings.Contains(e.valid(l, rt.path), `"code"`) {
				at("with a wrong code")
				l.do(e.asLeyla(rt.path, `{"code":"`+l.wrong("Leyla Aliyeva")+`"}`))
			}
			at("as the pages ask")
			l.do(e.asLeyla(rt.path, e.valid(l, rt.path)))
		}
		at("for another name")
		l.do(call{method: rt.method, path: rt.path, from: leylaAt, edit: func(r *http.Request) { r.Host = "10.77.0.1" }})
		s.logs = append(s.logs, l.logs.Bytes()...)
	}
	return s
}

// No answer of any route carries a secret: no sign-in key, recovery code,
// sealing key or preshared key in any form, a session's token only in the
// cookie a sign-in sets, and a CSRF token only in its own session's pages.
// Nor does the log.
func TestNoAnswerCarriesASecret(t *testing.T) {
	s := sweep(t)
	if len(s.answers) < 3*len(suite) {
		t.Fatalf("the sweep sent only %d requests", len(s.answers))
	}
	for _, a := range s.answers {
		label := a.route.String() + " " + a.label
		body := a.w.Body.String()
		html := strings.HasPrefix(a.w.Header().Get("Content-Type"), "text/html")
		signIn := (a.req.URL.Path == "/api/sign-in" || a.req.URL.Path == "/api/sign-in/passkey") && a.w.Code == http.StatusOK
		for _, secret := range s.secrets {
			if strings.Contains(body, secret) {
				t.Errorf("%s: the answer carries a secret", label)
			}
		}
		made := a.req.URL.Path == "/api/people/code/setup" && a.w.Code == http.StatusOK
		for _, setup := range s.setups {
			if strings.Contains(body, setup) && !made {
				t.Errorf("%s: the answer carries a setup code", label)
			}
		}
		for _, token := range s.tokens {
			if strings.Contains(body, token) {
				t.Errorf("%s: the answer carries a session's token", label)
			}
		}
		for _, csrf := range s.csrf {
			if strings.Contains(body, csrf) && (!html || !strings.Contains(body, `<meta name="borte-csrf" content="`+csrf+`">`)) {
				t.Errorf("%s: a CSRF token outside its page", label)
			}
		}
		for k, vs := range a.w.Header() {
			for _, v := range vs {
				for _, secret := range append(slices.Clone(s.secrets), s.csrf...) {
					if strings.Contains(v, secret) {
						t.Errorf("%s: %s carries a secret", label, k)
					}
				}
				for _, token := range s.tokens {
					if strings.Contains(v, token) && (k != "Set-Cookie" || !signIn) {
						t.Errorf("%s: %s carries a session's token", label, k)
					}
				}
			}
		}
	}
	if len(s.setups) == 0 {
		t.Fatal("the sweep made no setup code")
	}
	for _, secret := range append(append(append(slices.Clone(s.secrets), s.tokens...), s.csrf...), s.setups...) {
		if bytes.Contains(s.logs, []byte(secret)) {
			t.Fatalf("the log carries a secret:\n%s", s.logs)
		}
	}
}

// Every answer of every route, refusals included, carries the pages'
// headers; only the pages' files may be kept, and only signing in and out
// set a cookie, the session's, exactly as ADR 0007 says. Every JSON answer
// is the API's one reply, or the one enrolment answer.
func TestEveryAnswerCarriesTheHeadersAndOnlyTheSessionsCookie(t *testing.T) {
	s := sweep(t)
	set := regexp.MustCompile(`^__Host-borte=[A-Za-z0-9_-]{43}; Path=/; Max-Age=28800; HttpOnly; Secure; SameSite=Strict$`)
	const cleared = "__Host-borte=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Strict"
	for _, a := range s.answers {
		label := a.route.String() + " " + a.label
		h := a.w.Header()
		checkHeaders(t, label, h)
		store := "no-store"
		if _, file := assets[a.req.URL.Path]; file && (a.w.Code == http.StatusOK || a.w.Code == http.StatusNotModified) {
			store = "no-cache"
		}
		if got := h.Values("Cache-Control"); len(got) != 1 || got[0] != store {
			t.Errorf("%s: Cache-Control %q", label, got)
		}
		if a.w.Code != http.StatusNotModified && h.Get("Content-Type") == "" {
			t.Errorf("%s: no Content-Type", label)
		}
		cookies := h.Values("Set-Cookie")
		switch {
		case (a.req.URL.Path == "/api/sign-in" || a.req.URL.Path == "/api/sign-in/passkey") && a.w.Code == http.StatusOK:
			if len(cookies) != 1 || !set.MatchString(cookies[0]) {
				t.Errorf("%s: the session's cookie is %q", label, cookies)
			}
		case (a.req.URL.Path == "/api/sign-out" || a.req.URL.Path == "/api/everyone-out" || a.req.URL.Path == "/api/everyone-out/passkey") && a.w.Code == http.StatusOK:
			if len(cookies) != 1 || cookies[0] != cleared {
				t.Errorf("%s: the cookie is cleared as %q", label, cookies)
			}
		case len(cookies) > 0:
			t.Errorf("%s sets a cookie: %q", label, cookies)
		}
		if h.Get("Content-Type") != "application/json" {
			continue
		}
		d := json.NewDecoder(bytes.NewReader(a.w.Body.Bytes()))
		d.DisallowUnknownFields()
		var err error
		switch ok := a.w.Code == http.StatusOK; {
		case ok && a.req.URL.Path == "/api/devices":
			err = d.Decode(&enrolled{})
		case ok && a.req.URL.Path == "/api/people/code/show":
			err = d.Decode(&keyShown{})
		case ok && a.req.URL.Path == "/api/people/code/setup":
			err = d.Decode(&setupMade{})
		case ok && slices.Contains([]string{"/api/passkeys/add/begin", "/api/passkeys/use/begin", "/api/sign-in/passkey/begin"}, a.req.URL.Path):
			err = d.Decode(&passkeyAsk{})
		case ok && checking(a.req):
			var s struct {
				Live string `json:"live"`
			}
			if err = d.Decode(&s); err == nil && !regexp.MustCompile(`^[0-9a-f]{32}$`).MatchString(s.Live) {
				err = errors.New("the state is " + strconv.Quote(s.Live))
			}
		default:
			err = d.Decode(&reply{})
		}
		if err != nil || d.More() {
			t.Errorf("%s: an answer of another shape: %v\n%s", label, err, a.w.Body)
		}
	}
}

// Every route answers only for the pages' name, over a connection made for
// it: another Host, a connection made for another name or for none, or no
// TLS gets 421 before anything is read, and nothing changes.
func TestEveryRouteAnswersOnlyThePagesName(t *testing.T) {
	type wrong struct {
		label string
		edit  func(*http.Request)
	}
	var ways []wrong
	for _, h := range []string{"10.77.0.1", "10.77.0.1:443", "[fd77::1]", name + ":443", name + ".", "GATE.example.org", "wiki." + name, "evil.example", ""} {
		ways = append(ways, wrong{"Host " + h, func(r *http.Request) { r.Host = h }})
	}
	for _, sni := range []string{"wiki." + name, "evil.example", ""} {
		ways = append(ways, wrong{"a connection for " + sni, func(r *http.Request) { r.TLS = &tls.ConnectionState{ServerName: sni} }})
	}
	ways = append(ways, wrong{"no TLS", func(r *http.Request) { r.TLS = nil }})
	for _, rt := range routesServed(t) {
		l := newLab(t)
		e := newExitWorld(l)
		for _, way := range ways {
			var c call
			switch rt.access {
			case open:
				c = call{method: rt.method, path: rt.path, from: leylaAt}
				if rt.method == http.MethodPost {
					c.body = e.valid(l, rt.path)
				}
			case page:
				c = call{method: rt.method, path: e.at(rt.path), from: leylaAt, cookie: e.token, header: map[string]string{"Sec-Fetch-Site": "same-origin"}}
			default:
				c = e.asLeyla(rt.path, e.valid(l, rt.path))
			}
			c.edit = way.edit
			before, records, open := l.objects(), len(l.all()), l.sessions.Count()
			w := l.do(c)
			if w.Code != http.StatusMisdirectedRequest || w.Header().Get("Set-Cookie") != "" {
				t.Errorf("%s with %s: %d", rt, way.label, w.Code)
			}
			l.untouched(rt.String()+" with "+way.label, before, records)
			if len(l.all()) != records || l.sessions.Count() != open {
				t.Errorf("%s with %s was recorded or opened a session", rt, way.label)
			}
		}
	}
}
