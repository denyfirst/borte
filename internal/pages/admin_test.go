package pages

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/admins"
	"github.com/denyfirst/borte/internal/appcert"
	"github.com/denyfirst/borte/internal/audit"
	"github.com/denyfirst/borte/internal/ceiling"
	"github.com/denyfirst/borte/internal/factor"
	"github.com/denyfirst/borte/internal/grants"
	"github.com/denyfirst/borte/internal/netwire"
	"github.com/denyfirst/borte/internal/notice"
	"github.com/denyfirst/borte/internal/passkey"
	"github.com/denyfirst/borte/internal/seal"
	"github.com/denyfirst/borte/internal/session"
	"github.com/denyfirst/borte/internal/store"
	"github.com/denyfirst/borte/internal/store/storetest"
	"github.com/denyfirst/borte/internal/why"
	"github.com/denyfirst/borte/internal/window"
)

var (
	leylaAt = netip.MustParseAddr("10.77.0.10")
	kamalAt = netip.MustParseAddr("10.77.0.11")
	otherAt = netip.MustParseAddr("10.77.0.12")
	t0      = time.Unix(1_800_000_015, 0)
)

// labCeiling is the ceiling the lab's pages run under.
const labCeiling = "borte-ceiling v1\nallow 10.20.0.0/16 tcp 22,80,443,445,631\nallow 10.20.0.0/16 udp 53\n"

// The lab's settings: its gateway, resolver and tunnel block, as the
// installer would write them for 10.77.0.0/24.
var (
	labEnrol = Enrolment{Endpoint: "gate.example.org:51820", DNS: netip.MustParseAddr("10.77.0.1"),
		AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.77.0.1/32"), netip.MustParsePrefix("10.20.0.0/16")},
		Addrs: func(yield func(netip.Addr) bool) {
			for n := 4; n < 255; n++ {
				if !yield(netip.AddrFrom4([4]byte{10, 77, 0, byte(n)})) {
					return
				}
			}
		}}
	labGate      = Gate{Block: netip.MustParsePrefix("10.77.0.0/24"), Installed: time.Date(2026, 11, 30, 23, 41, 7, 0, time.UTC)}
	labServerKey = [32]byte{0x5e, 0x77}
	labPSK       = [32]byte{0x9a, 0x51, 0xc0}
)

// lab is the admin pages over a real store, with a clock and an
// admin-device set the test moves.
type lab struct {
	t         *testing.T
	db        *store.Store
	keys      *seal.Keys
	sessions  *session.Store
	passkeys  *passkey.Challenges // shared by the admin pages and the unlock page, as in borted
	h         http.Handler
	now       time.Time
	inSet     map[netip.Addr][32]byte
	seeds     map[string]factor.Seed
	ids       map[string]string
	codes     map[string]factor.Codes
	ceiling   *ceiling.Ceiling
	enrolment Enrolment
	gate      Gate
	netd      *fakeNetd
	peers     []netwire.PeerInfo // borte-netd's devices, as last read
	syncer    *grants.Syncer
	windows   *window.Windows
	logs      *bytes.Buffer // what the pages logged
	log       *slog.Logger
	// tap sees each request the lab sends and its answer.
	tap func(call, *http.Request, *httptest.ResponseRecorder)
	// revoked is each device the pages took out of the admin-device set,
	// as its address and its key's first byte, and enrolled each one they
	// said was added since the last read.
	revoked  []string
	enrolled []netwire.PeerInfo
	// cert is what borted says of the pages' certificate; nil says nothing.
	cert func(*bolt.Tx) Cert
	// renew is borted's Renew now; nil offers none.
	renew func(record func() error) error
	// placesCert is what borted says of the web places' certificate; nil,
	// or false, shows no card for it.
	placesCert func(*bolt.Tx) (Cert, bool)
	// renewPlaces is borted's Renew now for the web places; nil offers none.
	renewPlaces func(record func() error) error
	// askRecord is borted's question for the records by hand; nil offers none.
	askRecord func(record func() error) error
	// look offers places Borte opens, and looks at their apps' certificates,
	// which borted does not yet.
	look func(ctx context.Context, at netip.AddrPort, name string) (appcert.Cert, error)
	// release is the one that runs here; "" says nothing of newer ones.
	release string
	// signs is what borted remembers of each device, by its address and
	// key; a device not here was read a moment ago, and never heard. fresh
	// counts how often the pages had the devices read anew.
	signs map[signsOf]why.Signs
	fresh int
}

type signsOf struct {
	addr netip.Addr
	key  [32]byte
}

// fakeNetd answers every request with one status and records each, as
// borte-netd's client would carry them.
type fakeNetd struct {
	mu     sync.Mutex
	asked  []netwire.Request
	status netwire.Status
	down   bool
	held   map[netip.Addr]bool             // addresses AddPeer refuses, as quarantined
	noKey  bool                            // AddPeer answers OK without the server's key
	verbs  map[netwire.Verb]netwire.Status // a status for one verb, over status
}

func (n *fakeNetd) Ask(_ context.Context, req netwire.Request) (netwire.Reply, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.down {
		return netwire.Reply{}, errors.New("borte-netd did not answer")
	}
	n.asked = append(n.asked, req)
	if req.Verb == netwire.AddPeer && n.held[req.Addr] {
		return netwire.Reply{Status: netwire.Invalid}, nil
	}
	status := n.status
	if s, ok := n.verbs[req.Verb]; ok {
		status = s
	}
	reply := netwire.Reply{Status: status}
	if req.Verb == netwire.AddPeer && status == netwire.OK {
		if !n.noKey {
			reply.ServerKey = labServerKey
		}
		if req.WithPSK {
			reply.PSK = labPSK
		}
	}
	return reply, nil
}

// took returns the requests asked since the last call, and forgets them.
func (n *fakeNetd) took() []netwire.Request {
	n.mu.Lock()
	defer n.mu.Unlock()
	out := n.asked
	n.asked = nil
	return out
}

func newLab(t *testing.T) *lab {
	t.Helper()
	db, err := store.Open(storetest.Dir(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	keys, err := seal.New(bytes.Repeat([]byte{7}, seal.KeySize))
	if err != nil {
		t.Fatal(err)
	}
	l := &lab{t: t, db: db, keys: keys, sessions: &session.Store{}, now: t0, inSet: map[netip.Addr][32]byte{},
		seeds: map[string]factor.Seed{}, ids: map[string]string{}, codes: map[string]factor.Codes{}, netd: &fakeNetd{}}
	l.enrolment, l.gate = labEnrol, labGate
	l.passkeys = passkey.NewChallenges(func() time.Time { return l.now })
	l.logs = &bytes.Buffer{}
	l.log = slog.New(slog.NewTextHandler(l.logs, nil))
	l.ceiling, err = ceiling.Parse([]byte(labCeiling))
	if err != nil {
		t.Fatal(err)
	}
	l.serve()
	l.add("Leyla Aliyeva", leylaAt, 1)
	l.add("Kamal", kamalAt, 2)
	l.now = t0.Add(factor.Step * time.Second)
	return l
}

// serve builds the admin pages over the lab's store, under its ceiling.
func (l *lab) serve() {
	now := func() time.Time { return l.now }
	l.syncer = &grants.Syncer{Store: l.db, Ceiling: l.ceiling, Netd: l.netd, Now: now, Log: slog.New(slog.DiscardHandler)}
	// Each window borte-netd takes is said in the lab's devices at once,
	// as borted does.
	l.windows = &window.Windows{Store: l.db, Ceiling: l.ceiling, Netd: l.netd, Now: now, Log: l.log,
		Taken: func(addr netip.Addr, key [32]byte, until int64) {
			for i := range l.peers {
				if l.peers[i].Addr == addr && l.peers[i].Key == key {
					l.peers[i].Unlocked = until
				}
			}
		}}
	l.h = l.adminPagesAt(name, "")
}

// adminPagesAt builds the admin pages over the lab's store at host, whose
// pages' origin is origin, or https:// and host when it is empty.
func (l *lab) adminPagesAt(host, origin string) http.Handler {
	return Guard(host, AdminRoutes(l.config(host, origin)))
}

// config is the admin pages' over the lab's store, as borted has it.
func (l *lab) config(host, origin string) AdminConfig {
	now := func() time.Time { return l.now }
	return AdminConfig{Name: host, Origin: origin, Store: l.db, Keys: l.keys, Sessions: l.sessions,
		InSet: func(a netip.Addr, k [32]byte) bool { got, ok := l.inSet[a]; return ok && got == k },
		Revoked: func(a netip.Addr, k [32]byte) {
			l.revoked = append(l.revoked, a.String()+" "+string(rune('0'+k[0]%10)))
			if got, ok := l.inSet[a]; ok && got == k {
				delete(l.inSet, a)
			}
			l.peers = slices.DeleteFunc(slices.Clone(l.peers), func(p netwire.PeerInfo) bool { return p.Addr == a && p.Key == k })
		},
		Added: func(a netip.Addr, k [32]byte) {
			l.enrolled = append(l.enrolled, netwire.PeerInfo{Addr: a, Key: k})
			l.peers = append(slices.Clone(l.peers), netwire.PeerInfo{Addr: a, Key: k})
			slices.SortFunc(l.peers, func(p, q netwire.PeerInfo) int { return p.Addr.Compare(q.Addr) })
		},
		Ceiling: l.ceiling, Grants: l.syncer, Windows: l.windows, Peers: func() []netwire.PeerInfo { return l.peers },
		Enrol: l.enrolment, Gate: l.gate, Release: l.release, Certificate: l.cert, RenewNow: l.renew, PlacesCertificate: l.placesCert, RenewPlaces: l.renewPlaces, AskRecord: l.askRecord, Look: l.look, Now: now, Log: l.log, Passkeys: l.passkeys,
		Signs: func(a netip.Addr, k [32]byte) why.Signs {
			if s, ok := l.signs[signsOf{a, k}]; ok {
				return s
			}
			return why.Signs{Since: l.now.Add(-24 * time.Hour), Read: l.now}
		},
		Fresh: func(context.Context) { l.fresh++ }}
}

// devicePages builds the pages' listener, the unlock page, over the lab's
// store and devices.
func (l *lab) devicePages() http.Handler {
	return DeviceRoutes(DeviceConfig{Name: name, Store: l.db, Keys: l.keys, Ceiling: l.ceiling, Windows: l.windows,
		Peers: func() []netwire.PeerInfo { return l.peers }, Now: func() time.Time { return l.now }, Log: l.log,
		Passkeys: l.passkeys, PlacesCertificate: l.saidOfPlaces})
}

// saidOfPlaces is what borted says of the web places' wildcard now.
func (l *lab) saidOfPlaces(tx *bolt.Tx) (Cert, bool) {
	if l.placesCert == nil {
		return Cert{}, false
	}
	return l.placesCert(tx)
}

func (l *lab) add(who string, at netip.Addr, n byte) {
	seed, err := factor.NewSeed()
	if err != nil {
		l.t.Fatal(err)
	}
	key := [32]byte{n, 9}
	if err := l.db.Update(func(tx *bolt.Tx) error {
		a, codes, err := admins.Add(tx, l.keys, admins.New{Name: who, Device: at, DeviceKey: key, Seed: seed, Code: factor.Code(seed, t0)}, t0)
		l.ids[who], l.codes[who] = a.ID, codes
		return err
	}); err != nil {
		l.t.Fatal(err)
	}
	l.seeds[who] = seed
	l.inSet[at] = key
}

// code is the code who's app shows now.
func (l *lab) code(who string) string { return factor.Code(l.seeds[who], l.now) }

// wrong is a code who's app shows at no step tried now.
func (l *lab) wrong(who string) string {
	for i := 0; ; i++ {
		c := fmt.Sprintf("%06d", i)
		ok := true
		for _, d := range []time.Duration{-1, 0, 1} {
			if factor.Code(l.seeds[who], l.now.Add(d*factor.Step*time.Second)) == c {
				ok = false
			}
		}
		if ok {
			return c
		}
	}
}

type call struct {
	method, path, body string
	from               netip.Addr
	cookie             string
	header             map[string]string
	bare               bool                // no same-origin headers
	edit               func(*http.Request) // a last change to the request, as a test needs
	raw                bool                // a page as served, its icons linked by version
}

// do sends one request as a browser on the device at from would.
func (l *lab) do(c call) *httptest.ResponseRecorder {
	l.t.Helper()
	r := httptest.NewRequest(c.method, "https://"+name+c.path, strings.NewReader(c.body))
	r.TLS = &tls.ConnectionState{ServerName: name}
	r.RemoteAddr = netip.AddrPortFrom(c.from, 51234).String()
	if c.method == http.MethodPost && !c.bare {
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		r.Header.Set("Origin", "https://"+name)
		r.Header.Set("Content-Type", "application/json")
	}
	if c.cookie != "" {
		r.AddCookie(&http.Cookie{Name: SessionCookie, Value: c.cookie})
	}
	for k, v := range c.header {
		if v == "" {
			r.Header.Del(k)
		} else {
			r.Header.Set(k, v)
		}
	}
	if c.edit != nil {
		c.edit(r)
	}
	w := httptest.NewRecorder()
	l.h.ServeHTTP(w, r)
	if l.tap != nil {
		l.tap(c, r, w)
	}
	if !c.raw {
		plainIcons(w)
	}
	return w
}

// plainIcons writes a page's icon links as their plain path, which the
// tests of what a page says expect; TestThePagesLinkEachStaticFileByItsVersion
// checks the versioned links themselves.
func plainIcons(w *httptest.ResponseRecorder) {
	if !strings.HasPrefix(w.Header().Get("Content-Type"), "text/html") {
		return
	}
	plain := bytes.ReplaceAll(w.Body.Bytes(), []byte(versioned(iconsPath)+"#"), []byte(iconsPath+"#"))
	w.Body.Reset()
	w.Body.Write(plain)
}

func said(t *testing.T, w *httptest.ResponseRecorder) reply {
	t.Helper()
	var r reply
	if err := json.Unmarshal(w.Body.Bytes(), &r); err != nil {
		t.Fatalf("not JSON (%d): %q", w.Code, w.Body.String())
	}
	return r
}

// signIn signs who in and returns the session's token and its page's CSRF
// token.
func (l *lab) signIn(who string, at netip.Addr) (string, string) {
	l.t.Helper()
	w := l.do(call{method: "POST", path: "/api/sign-in", from: at, body: `{"code":"` + l.code(who) + `"}`})
	if w.Code != http.StatusOK {
		l.t.Fatalf("sign-in: %d %s", w.Code, w.Body)
	}
	var token string
	for _, c := range w.Result().Cookies() {
		if c.Name == SessionCookie {
			token = c.Value
		}
	}
	page := l.do(call{method: "GET", path: "/", from: at, cookie: token})
	m := regexp.MustCompile(`<meta name="borte-csrf" content="([^"]+)">`).FindStringSubmatch(page.Body.String())
	if page.Code != http.StatusOK || m == nil {
		l.t.Fatalf("the gate's page: %d, CSRF %v", page.Code, m)
	}
	return token, m[1]
}

func (l *lab) record(who string) admins.Admin {
	l.t.Helper()
	var a admins.Admin
	if err := l.db.View(func(tx *bolt.Tx) error {
		var err error
		a, err = admins.ByID(tx, l.ids[who])
		return err
	}); err != nil {
		l.t.Fatal(err)
	}
	return a
}

func (l *lab) audit() []audit.Record {
	l.t.Helper()
	var out []audit.Record
	if err := l.db.View(func(tx *bolt.Tx) error {
		var err error
		out, err = audit.Newest(tx, 0, 100)
		return err
	}); err != nil {
		l.t.Fatal(err)
	}
	return out
}

func TestAnAdminSignsInFromTheirDeviceIntoAStrictCookie(t *testing.T) {
	l := newLab(t)
	page := l.do(call{method: "GET", path: "/sign-in", from: leylaAt})
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "Leyla Aliyeva") ||
		!strings.Contains(page.Body.String(), "An admin device, at 10.77.0.10") || strings.Contains(page.Body.String(), "Kamal") {
		t.Fatalf("the sign-in page: %d\n%s", page.Code, page.Body)
	}
	// The device wears the shield an admin's device wears on Devices.
	holds(t, page.Body.String(), `<span class="kind admin"><svg class="icon" aria-hidden="true"><use href="/assets/icons.svg#i-devices"/></svg><span class="kind-mark"><svg class="icon" aria-hidden="true"><use href="/assets/icons.svg#i-shield"/></svg></span></span>`)
	w := l.do(call{method: "POST", path: "/api/sign-in", from: leylaAt, body: `{"code":"` + l.code("Leyla Aliyeva") + `"}`})
	if w.Code != http.StatusOK || said(t, w).Next != "/" {
		t.Fatalf("sign-in: %d %s", w.Code, w.Body)
	}
	set := w.Header().Values("Set-Cookie")
	if len(set) != 1 {
		t.Fatalf("Set-Cookie: %q", set)
	}
	m := regexp.MustCompile(`^__Host-borte=([A-Za-z0-9_-]{43}); Path=/; Max-Age=28800; HttpOnly; Secure; SameSite=Strict$`).FindStringSubmatch(set[0])
	if m == nil {
		t.Fatalf("the cookie is %q", set[0])
	}
	if l.sessions.Count() != 1 || l.record("Leyla Aliyeva").SignedIn != l.now.Unix() {
		t.Fatal("no session, or the sign-in was not kept")
	}
	// They land on "Who can reach what"; the gate's page names every admin.
	first := l.do(call{method: "GET", path: "/", from: leylaAt, cookie: m[1]})
	if body := first.Body.String(); first.Code != http.StatusOK || !strings.Contains(body, "<h1>Who can reach what</h1>") ||
		!strings.Contains(body, `<meta name="borte-csrf"`) || !strings.Contains(body, "Signs out in 15 min") {
		t.Fatalf("the first page: %d\n%s", first.Code, body)
	}
	gate := l.do(call{method: "GET", path: "/gate", from: leylaAt, cookie: m[1]})
	body := gate.Body.String()
	if gate.Code != http.StatusOK || !strings.Contains(body, "Leyla Aliyeva") || !strings.Contains(body, "Kamal") ||
		!strings.Contains(body, `<meta name="borte-csrf"`) || !strings.Contains(body, "· this one") || !strings.Contains(body, "Signs out in 15 min") {
		t.Fatalf("the gate's page: %d\n%s", gate.Code, body)
	}
	// A signed-in admin who asks for the sign-in page goes to the first.
	if again := l.do(call{method: "GET", path: "/sign-in", from: leylaAt, cookie: m[1]}); again.Code != http.StatusSeeOther || again.Header().Get("Location") != "/" {
		t.Fatalf("sign-in page when signed in: %d %s", again.Code, again.Header().Get("Location"))
	}
	if r := l.audit()[0]; r.Action != "sign-in" || r.Outcome != audit.Done || r.Actor != "Leyla Aliyeva" || r.Device != leylaAt {
		t.Fatalf("audit: %+v", r)
	}
}

func TestOnlyAnAdminDeviceSignsAnyoneIn(t *testing.T) {
	l := newLab(t)
	// No admin's device, and an admin's device out of the set or under
	// another key, sign no one in.
	delete(l.inSet, kamalAt)
	l.inSet[otherAt] = [32]byte{3}
	for _, at := range []netip.Addr{otherAt, kamalAt} {
		page := l.do(call{method: "GET", path: "/sign-in", from: at})
		if page.Code != http.StatusForbidden || !strings.Contains(page.Body.String(), "This device signs no one in") || strings.Contains(page.Body.String(), "Kamal") {
			t.Fatalf("%v: %d\n%s", at, page.Code, page.Body)
		}
		// The device is shown barred, by its address, with no admin's mark.
		holds(t, page.Body.String(), `<span class="kind barred"><svg class="icon" aria-hidden="true"><use href="/assets/icons.svg#i-devices"/></svg><span class="kind-mark"><svg class="icon" aria-hidden="true"><use href="/assets/icons.svg#i-ban"/></svg></span></span>`,
			`<span class="cell-title mono">`+at.String()+`</span><span class="cell-sub">Not an admin device</span>`)
		if strings.Contains(page.Body.String(), "kind admin") {
			t.Fatalf("%v: a barred device wears an admin's mark", at)
		}
		w := l.do(call{method: "POST", path: "/api/sign-in", from: at, body: `{"code":"` + l.code("Kamal") + `"}`})
		if w.Code != http.StatusForbidden || said(t, w).Say != sayNotAdmin {
			t.Fatalf("%v: sign-in %d %s", at, w.Code, w.Body)
		}
	}
	l.inSet[kamalAt] = [32]byte{2, 8}
	if w := l.do(call{method: "POST", path: "/api/sign-in", from: kamalAt, body: `{"code":"` + l.code("Kamal") + `"}`}); w.Code != http.StatusForbidden {
		t.Fatalf("another key at Kamal's address: %d", w.Code)
	}
	if l.sessions.Count() != 0 || l.record("Kamal").Failures != 0 || len(l.audit()) != 0 {
		t.Fatal("a refused device opened a session or was counted")
	}
	// Leyla's code from Kamal's device signs Kamal in or no one.
	l.inSet[kamalAt] = [32]byte{2, 9}
	if w := l.do(call{method: "POST", path: "/api/sign-in", from: kamalAt, body: `{"code":"` + l.code("Leyla Aliyeva") + `"}`}); w.Code != http.StatusUnauthorized {
		t.Fatalf("Leyla's code on Kamal's device: %d", w.Code)
	}
}

func TestSignInTakesRequestsOnlyFromThesePages(t *testing.T) {
	l := newLab(t)
	good := `{"code":"` + l.code("Leyla Aliyeva") + `"}`
	for _, h := range []map[string]string{
		{"Sec-Fetch-Site": ""},
		{"Sec-Fetch-Site": "same-site"},
		{"Sec-Fetch-Site": "cross-site"},
		{"Sec-Fetch-Site": "none"},
		{"Origin": ""},
		{"Origin": "null"},
		{"Origin": "http://" + name},
		{"Origin": "https://" + name + ":443"},
		{"Origin": "https://www." + name},
		{"Origin": "https://" + strings.ToUpper(name)},
		{"Content-Type": ""},
		{"Content-Type": "text/plain"},
		{"Content-Type": "application/x-www-form-urlencoded"},
		{"Content-Type": "application/json; charset=utf-8"},
	} {
		w := l.do(call{method: "POST", path: "/api/sign-in", from: leylaAt, body: good, header: h})
		if w.Code != http.StatusForbidden && w.Code != http.StatusUnsupportedMediaType {
			t.Errorf("%v: %d %s", h, w.Code, w.Body)
		}
	}
	// Two Origin headers, the second the pages' own.
	r := httptest.NewRequest("POST", "https://"+name+"/api/sign-in", strings.NewReader(good))
	r.TLS, r.RemoteAddr = &tls.ConnectionState{ServerName: name}, leylaAt.String()+":1"
	r.Header["Origin"] = []string{"https://evil.example", "https://" + name}
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	l.h.ServeHTTP(w, r)
	if w.Code != http.StatusForbidden {
		t.Errorf("two Origins: %d", w.Code)
	}
	if l.sessions.Count() != 0 || l.record("Leyla Aliyeva").Failures != 0 {
		t.Fatal("a refused request opened a session or was counted")
	}
}

func TestSignInReadsOneExactForm(t *testing.T) {
	l := newLab(t)
	code := l.code("Leyla Aliyeva")
	for _, body := range []string{
		``, `{}x`, `[]`, `null`, `"` + code + `"`,
		`{"Code":"` + code + `"}`, `{"CODE":"` + code + `"}`, `{"code":` + code + `}`, `{"code":null}`,
		`{"code":"` + code + `","code":"` + code + `"}`, `{"code":"` + code + `","x":"1"}`,
		`{"code":"` + code + `"}{}`, `{"code":"` + code + `"} []`, `{"code":["` + code + `"]}`,
		`{"code":"` + code + `","pad":"` + strings.Repeat("a", 1100) + `"}`,
	} {
		w := l.do(call{method: "POST", path: "/api/sign-in", from: leylaAt, body: body})
		if w.Code != http.StatusBadRequest {
			t.Errorf("%.40q: %d %s", body, w.Code, w.Body)
		}
	}
	// Well formed but not a code: refused, and not counted.
	for _, body := range []string{`{}`, `{"code":""}`, `{"code":"12345"}`, `{"code":"12a456"}`, `{"recovery":"ABCD"}`,
		`{"code":"` + code + `","recovery":"` + l.codes["Leyla Aliyeva"][0] + `"}`} {
		if w := l.do(call{method: "POST", path: "/api/sign-in", from: leylaAt, body: body}); w.Code != http.StatusBadRequest {
			t.Errorf("%.40q: %d %s", body, w.Code, w.Body)
		}
	}
	if l.sessions.Count() != 0 || l.record("Leyla Aliyeva").Failures != 0 || len(l.audit()) != 0 {
		t.Fatal("malformed input opened a session, was counted or was recorded")
	}
}

func TestWrongCodesCloseSignInAndSayUntilWhen(t *testing.T) {
	l := newLab(t)
	for i := 1; i <= admins.FreeWrong; i++ {
		w := l.do(call{method: "POST", path: "/api/sign-in", from: leylaAt, body: `{"code":"` + l.wrong("Leyla Aliyeva") + `"}`})
		want := http.StatusUnauthorized
		if i == admins.FreeWrong {
			want = http.StatusTooManyRequests
		}
		if w.Code != want {
			t.Fatalf("wrong code %d: %d %s", i, w.Code, w.Body)
		}
		if i == admins.FreeWrong {
			r := said(t, w)
			if r.Until != l.now.Add(admins.FirstWait).Unix() || w.Header().Get("Retry-After") != "900" {
				t.Fatalf("closing reply: %+v, Retry-After %q", r, w.Header().Get("Retry-After"))
			}
		}
	}
	// Even the right code waits, and the page says so before anything is
	// typed.
	l.now = l.now.Add(time.Minute)
	if w := l.do(call{method: "POST", path: "/api/sign-in", from: leylaAt, body: `{"code":"` + l.code("Leyla Aliyeva") + `"}`}); w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") != "840" {
		t.Fatalf("the right code while closed: %d, Retry-After %q", w.Code, w.Header().Get("Retry-After"))
	}
	page := l.do(call{method: "GET", path: "/sign-in", from: leylaAt}).Body.String()
	if !strings.Contains(page, `data-until="`) || !strings.Contains(page, "sign-in is closed until") {
		t.Fatalf("the sign-in page while closed:\n%s", page)
	}
	// Kamal is not held up by Leyla's wrong codes.
	if w := l.do(call{method: "POST", path: "/api/sign-in", from: kamalAt, body: `{"code":"` + l.code("Kamal") + `"}`}); w.Code != http.StatusOK {
		t.Fatalf("Kamal: %d", w.Code)
	}
	recs := l.audit()
	refused := 0
	for _, r := range recs {
		if r.Action == "sign-in" && r.Outcome == audit.Refused {
			refused++
			toldAs(t, r, 0)
		}
	}
	if refused != admins.FreeWrong-1 || !strings.Contains(recs[1].Say, "the fifth in a row") {
		t.Fatalf("%d refusals recorded, last says %q", refused, recs[1].Say)
	}
	toldAs(t, recs[1], notice.AdminClosed)
	toldAs(t, recs[0], 0) // Kamal signed in
	l.now = l.now.Add(admins.FirstWait)
	if w := l.do(call{method: "POST", path: "/api/sign-in", from: leylaAt, body: `{"code":"` + l.code("Leyla Aliyeva") + `"}`}); w.Code != http.StatusOK {
		t.Fatalf("after the wait: %d %s", w.Code, w.Body)
	}
}

func TestARecoveryCodeSignsInOnce(t *testing.T) {
	l := newLab(t)
	c := strings.ToLower(l.codes["Leyla Aliyeva"][4])
	if w := l.do(call{method: "POST", path: "/api/sign-in", from: leylaAt, body: `{"recovery":"` + c + `"}`}); w.Code != http.StatusOK {
		t.Fatalf("a recovery code: %d %s", w.Code, w.Body)
	}
	if r := l.audit()[0]; !strings.Contains(r.Say, "recovery code; 9 are left") {
		t.Fatalf("audit says %q", r.Say)
	}
	toldAs(t, l.audit()[0], notice.RecoveryUsed)
	w := l.do(call{method: "POST", path: "/api/sign-in", from: leylaAt, body: `{"recovery":"` + c + `"}`})
	if w.Code != http.StatusUnauthorized || said(t, w).Say != sayWrongSaved {
		t.Fatalf("the same code again: %d %s", w.Code, w.Body)
	}
	toldAs(t, l.audit()[0], 0)
	// Kamal's code is no use on Leyla's device.
	if w := l.do(call{method: "POST", path: "/api/sign-in", from: leylaAt, body: `{"recovery":"` + l.codes["Kamal"][0] + `"}`}); w.Code != http.StatusUnauthorized {
		t.Fatalf("Kamal's code: %d", w.Code)
	}
}

func TestASessionWorksOnlyFromTheDeviceItBeganOn(t *testing.T) {
	l := newLab(t)
	token, _ := l.signIn("Leyla Aliyeva", leylaAt)
	// The cookie, taken to Kamal's admin device, ends the session.
	if w := l.do(call{method: "GET", path: "/", from: kamalAt, cookie: token}); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/sign-in" {
		t.Fatalf("from another device: %d", w.Code)
	}
	if w := l.do(call{method: "GET", path: "/", from: leylaAt, cookie: token}); w.Code != http.StatusSeeOther {
		t.Fatalf("the session outlived its move: %d", w.Code)
	}
	if r := l.audit()[0]; r.Action != "session-moved" || r.Outcome != audit.Refused || r.Device != kamalAt || r.Actor != "Leyla Aliyeva" {
		t.Fatalf("audit: %+v", r)
	}
}

func TestASessionEndsWithItsDeviceInTheSetAndItsAdmin(t *testing.T) {
	l := newLab(t)
	token, _ := l.signIn("Leyla Aliyeva", leylaAt)
	key := l.inSet[leylaAt]
	delete(l.inSet, leylaAt)
	if w := l.do(call{method: "GET", path: "/", from: leylaAt, cookie: token}); w.Code != http.StatusSeeOther {
		t.Fatalf("out of the set: %d", w.Code)
	}
	l.inSet[leylaAt] = key
	if w := l.do(call{method: "GET", path: "/", from: leylaAt, cookie: token}); w.Code != http.StatusSeeOther {
		t.Fatalf("back in the set, the ended session came back: %d", w.Code)
	}
	l.now = l.now.Add(factor.Step * time.Second)
	token, _ = l.signIn("Leyla Aliyeva", leylaAt)
	if err := l.db.Update(func(tx *bolt.Tx) error { return admins.Remove(tx, l.ids["Leyla Aliyeva"]) }); err != nil {
		t.Fatal(err)
	}
	if w := l.do(call{method: "GET", path: "/", from: leylaAt, cookie: token}); w.Code != http.StatusSeeOther {
		t.Fatalf("admin removed: %d", w.Code)
	}
}

func TestASessionEndsIdleAndAfterEightHours(t *testing.T) {
	l := newLab(t)
	token, _ := l.signIn("Leyla Aliyeva", leylaAt)
	l.now = l.now.Add(session.Idle)
	if w := l.do(call{method: "GET", path: "/", from: leylaAt, cookie: token}); w.Code != http.StatusSeeOther {
		t.Fatalf("idle: %d", w.Code)
	}
	for _, bad := range []string{"", "x", strings.Repeat("A", 43), token} {
		if w := l.do(call{method: "GET", path: "/", from: leylaAt, cookie: bad}); w.Code != http.StatusSeeOther {
			t.Errorf("cookie %.10q: %d", bad, w.Code)
		}
	}
}

func TestChangesNeedTheSessionsOwnCSRFToken(t *testing.T) {
	l := newLab(t)
	token, csrf := l.signIn("Leyla Aliyeva", leylaAt)
	_, kamals := l.signIn("Kamal", kamalAt)
	for _, h := range []map[string]string{nil, {CSRFHeader: "x"}, {CSRFHeader: kamals}, {CSRFHeader: token}, {CSRFHeader: strings.ToLower(csrf)}} {
		if strings.ToLower(csrf) == csrf && h != nil && h[CSRFHeader] == csrf {
			continue
		}
		w := l.do(call{method: "POST", path: "/api/sign-out", from: leylaAt, cookie: token, body: `{}`, header: h})
		if w.Code != http.StatusForbidden {
			t.Errorf("%v: %d", h, w.Code)
		}
	}
	// The token without the same-origin headers is refused too.
	if w := l.do(call{method: "POST", path: "/api/sign-out", from: leylaAt, cookie: token, body: `{}`, bare: true, header: map[string]string{CSRFHeader: csrf}}); w.Code != http.StatusForbidden {
		t.Fatalf("without the origin headers: %d", w.Code)
	}
	if w := l.do(call{method: "GET", path: "/", from: leylaAt, cookie: token}); w.Code != http.StatusOK {
		t.Fatal("a refused sign-out ended the session")
	}
	w := l.do(call{method: "POST", path: "/api/sign-out", from: leylaAt, cookie: token, body: `{}`, header: map[string]string{CSRFHeader: csrf}})
	if w.Code != http.StatusOK || said(t, w).Next != "/sign-in" || !strings.Contains(w.Header().Get("Set-Cookie"), "__Host-borte=; Path=/; Max-Age=0") {
		t.Fatalf("sign-out: %d %s %q", w.Code, w.Body, w.Header().Get("Set-Cookie"))
	}
	if w := l.do(call{method: "GET", path: "/", from: leylaAt, cookie: token}); w.Code != http.StatusSeeOther {
		t.Fatal("signing out left the session open")
	}
	if w := l.do(call{method: "POST", path: "/api/sign-out", from: leylaAt, cookie: token, body: `{}`, header: map[string]string{CSRFHeader: csrf}}); w.Code != http.StatusUnauthorized {
		t.Fatalf("a second sign-out: %d", w.Code)
	}
	if r := l.audit()[0]; r.Action != "sign-out" || r.Actor != "Leyla Aliyeva" {
		t.Fatalf("audit: %+v", r)
	}
}

func TestAFreshCodeRenewsTheFreshFactor(t *testing.T) {
	l := newLab(t)
	token, csrf := l.signIn("Leyla Aliyeva", leylaAt)
	h := map[string]string{CSRFHeader: csrf}
	l.now = l.now.Add(11 * time.Minute)
	s, err := l.sessions.Find(token, leylaAt, l.now)
	if err != nil || s.IsFresh(l.now) {
		t.Fatalf("eleven minutes on: %v, fresh %v", err, s.IsFresh(l.now))
	}
	for _, body := range []string{`{"recovery":"` + l.codes["Leyla Aliyeva"][0] + `"}`, `{"code":"1"}`, `{}`} {
		if w := l.do(call{method: "POST", path: "/api/fresh", from: leylaAt, cookie: token, body: body, header: h}); w.Code != http.StatusBadRequest {
			t.Errorf("%s: %d %s", body, w.Code, w.Body)
		}
	}
	if w := l.do(call{method: "POST", path: "/api/fresh", from: leylaAt, cookie: token, body: `{"code":"` + l.wrong("Leyla Aliyeva") + `"}`, header: h}); w.Code != http.StatusUnauthorized {
		t.Fatalf("a wrong fresh code: %d", w.Code)
	}
	if l.record("Leyla Aliyeva").Failures != 1 {
		t.Fatal("a wrong fresh code was not counted")
	}
	w := l.do(call{method: "POST", path: "/api/fresh", from: leylaAt, cookie: token, body: `{"code":"` + l.code("Leyla Aliyeva") + `"}`, header: h})
	if w.Code != http.StatusOK || said(t, w).FreshUntil != l.now.Add(session.FreshFor).Unix() {
		t.Fatalf("a fresh code: %d %s", w.Code, w.Body)
	}
	if s, _ := l.sessions.Find(token, leylaAt, l.now); !s.IsFresh(l.now) {
		t.Fatal("the session is not fresh")
	}
	if a := l.record("Leyla Aliyeva"); a.Failures != 0 || a.SignedIn != t0.Add(factor.Step*time.Second).Unix() {
		t.Fatalf("after a fresh code: %+v", a)
	}
	// Without a session, no fresh code is taken.
	if w := l.do(call{method: "POST", path: "/api/fresh", from: leylaAt, body: `{"code":"` + l.code("Leyla Aliyeva") + `"}`, header: h}); w.Code != http.StatusUnauthorized {
		t.Fatalf("no session: %d", w.Code)
	}
}

func TestTheAdminPagesAnswerNoSecret(t *testing.T) {
	l := newLab(t)
	var bodies []string
	w := l.do(call{method: "POST", path: "/api/sign-in", from: leylaAt, body: `{"code":"` + l.code("Leyla Aliyeva") + `"}`})
	bodies = append(bodies, w.Body.String())
	token := ""
	for _, c := range w.Result().Cookies() {
		token = c.Value
	}
	for _, c := range []call{{method: "GET", path: "/", cookie: token}, {method: "GET", path: "/sign-in"},
		{method: "POST", path: "/api/sign-in", body: `{"recovery":"` + l.codes["Leyla Aliyeva"][1] + `"}`}} {
		c.from = leylaAt
		bodies = append(bodies, l.do(c).Body.String())
	}
	for _, b := range bodies {
		if strings.Contains(b, token) || strings.Contains(b, l.seeds["Leyla Aliyeva"].Text()) {
			t.Fatalf("an answer carries the token or the sign-in key:\n%s", b)
		}
		for _, c := range l.codes["Leyla Aliyeva"] {
			if strings.Contains(b, c) {
				t.Fatalf("an answer carries a recovery code:\n%s", b)
			}
		}
	}
}

func TestTheGatesPageEscapesWhatAdminsAreCalled(t *testing.T) {
	l := newLab(t)
	l.add(`<img src=x>"'&`, otherAt, 3)
	token, _ := l.signIn("Leyla Aliyeva", leylaAt)
	body := l.do(call{method: "GET", path: "/gate", from: leylaAt, cookie: token}).Body.String()
	if strings.Contains(body, "<img src=x>") || !strings.Contains(body, "&lt;img src=x&gt;&#34;&#39;&amp;") {
		t.Fatalf("the name was not escaped:\n%s", body)
	}
}

// TestTheGatesPageShowsEachAdminsSignInAndCodesAsMarks: each admin's row
// marks whether they are signed in now, how long ago they last were, that
// they never were, or that wrong codes closed their sign-in; and their
// recovery codes are ten marks, filled for each one left, amber from three
// left and red at none.
func TestTheGatesPageShowsEachAdminsSignInAndCodesAsMarks(t *testing.T) {
	l := newLab(t)
	zaurAt := netip.MustParseAddr("10.77.0.13")
	l.add("Nərmin", otherAt, 3)
	l.add("Zaur", zaurAt, 4)
	recovery := func(who string, at netip.Addr, n int) {
		t.Helper()
		for i := range n {
			if w := l.do(call{method: "POST", path: "/api/sign-in", from: at, body: `{"recovery":"` + l.codes[who][i] + `"}`}); w.Code != http.StatusOK {
				t.Fatalf("%s's recovery code %d: %d %s", who, i, w.Code, w.Body)
			}
		}
	}
	// Kamal signs in with seven of his codes and Nərmin with all ten, then
	// two hours pass, past their sessions' end.
	recovery("Kamal", kamalAt, 7)
	kamalIn := l.now
	recovery("Nərmin", otherAt, 10)
	l.now = l.now.Add(2 * time.Hour)
	// Five wrong codes in a row close Nərmin's sign-in for fifteen minutes.
	for range admins.FreeWrong {
		if w := l.do(call{method: "POST", path: "/api/sign-in", from: otherAt, body: `{"code":"` + l.wrong("Nərmin") + `"}`}); w.Code == http.StatusOK {
			t.Fatal("a wrong code signed Nərmin in")
		}
	}
	token, _ := l.signIn("Leyla Aliyeva", leylaAt)
	page := l.page(token, "/gate")
	row := func(who string) string {
		t.Helper()
		i := strings.Index(page, `<span class="cell-title">`+who+`</span>`)
		if i < 0 {
			t.Fatalf("no row for %s:\n%s", who, page)
		}
		rest := page[i:]
		if j := strings.Index(rest, `<div class="list-row">`); j > 0 {
			rest = rest[:j]
		}
		return rest
	}
	codes := func(tone string, left int) string {
		return `<span class="codes-left` + tone + `" title="` + strconv.Itoa(left) + ` of 10 recovery codes left"><span class="pips" aria-hidden="true">` +
			strings.Repeat(`<i class="left"></i>`, left) + strings.Repeat(`<i></i>`, 10-left) + `</span>`
	}
	closed := l.now.Add(admins.FirstWait).UTC()
	for who, want := range map[string][]string{
		"Leyla Aliyeva": {`<span class="meta"><span class="state on">Signed in</span><span class="when">now</span><button class="passkey-own" type="button" data-own-passkeys data-passkey-only hidden><svg class="icon" aria-hidden="true"><use href="/assets/icons.svg#i-passkey"/></svg>Add a passkey</button></span>`, codes("", 10) + "10 left</span>"},
		"Kamal": {`<span class="meta"><span class="state off">Signed in</span><span class="when" title="` + when(kamalIn) + `" data-ticks>2 h ago</span></span>`,
			codes(" warn", 3) + "3 left</span>"},
		"Nərmin": {`<span class="meta"><span class="state bad">Sign-in closed</span><span class="when">until <time datetime="` + closed.Format(time.RFC3339) +
			`" data-local="clock">` + closed.Format("15:04 UTC") + `</time></span></span>`, codes(" bad", 0) + "None left</span>"},
		"Zaur": {`<span class="meta"><span class="state off">Never signed in</span></span>`, codes("", 10) + "10 left</span>"},
	} {
		r := row(who)
		for _, s := range want {
			if !strings.Contains(r, s) {
				t.Errorf("%s's row lacks %q:\n%s", who, s, r)
			}
		}
	}
	// Four is the last count before amber.
	recovery("Zaur", zaurAt, 6)
	if r := l.page(token, "/gate"); !strings.Contains(r, codes("", 4)+"4 left</span>") {
		t.Errorf("four codes left:\n%s", r)
	}
}

// TestTheGatesPageSaysWhatTheInternetSees: the gate's page opens with the
// gate itself, from the settings: the endpoint devices dial and its UDP
// port, the tunnel's block, these pages' name, and the day root installed
// Borte, in UTC until the page's script says it in the reader's zone.
func TestTheGatesPageSaysWhatTheInternetSees(t *testing.T) {
	l := newLab(t)
	// An endpoint apart from the pages' name, so each fact is its own.
	l.enrolment.Endpoint = "203.0.113.10:51820"
	l.serve()
	token, _ := l.signIn("Leyla Aliyeva", leylaAt)
	// Each fact is named beside its icon; the port stands apart, as the
	// one door the map on "Who can reach what" draws.
	holds(t, l.page(token, "/gate"), `<dl class="card facts">`,
		`#i-globe"/></svg>The internet sees</dt><dd><span class="mono">203.0.113.10</span><span class="port" title="The one port the internet sees"><svg class="icon" aria-hidden="true"><use href="/assets/icons.svg#i-keyhole"/></svg>UDP 51820</span></dd>`,
		`#i-devices"/></svg>Tunnel addresses</dt><dd><span class="mono">10.77.0.0/24</span></dd>`,
		`#i-lock"/></svg>These pages</dt><dd><span class="mono">`+name+`</span></dd>`,
		`#i-terminal"/></svg>Installed</dt><dd><time datetime="2026-11-30T23:41:07Z" data-local="dated">30 Nov 2026</time><span class="fact-sub">by root</span></dd>`)

	// An IPv6 endpoint is said without the brackets a configuration needs,
	// and a time kept in another zone is said in UTC.
	l.enrolment.Endpoint = "[2001:db8::10]:443"
	l.gate.Installed = time.Date(2026, 12, 1, 2, 30, 0, 0, time.FixedZone("AZT", 4*60*60))
	l.serve()
	holds(t, l.page(token, "/gate"), `<span class="mono">2001:db8::10</span><span class="port"`, `#i-keyhole"/></svg>UDP 443</span></dd>`,
		`<time datetime="2026-11-30T22:30:00Z" data-local="dated">30 Nov 2026</time>`)

	// What the settings say is escaped like any other text.
	l.enrolment.Endpoint = `<b>gate</b>:51820`
	l.serve()
	page := l.page(token, "/gate")
	if strings.Contains(page, "<b>gate</b>") || !strings.Contains(page, `<span class="mono">&lt;b&gt;gate&lt;/b&gt;</span><span class="port"`) {
		t.Fatalf("the endpoint was not escaped:\n%s", page)
	}
}

func TestThePagesListenerReadsNoSession(t *testing.T) {
	l := newLab(t)
	token, _ := l.signIn("Leyla Aliyeva", leylaAt)
	h := Guard(name, l.devicePages())
	for _, path := range []string{"/", "/sign-in", "/api/sign-in", "/gate", "/devices"} {
		r := httptest.NewRequest("GET", "https://"+name+path, nil)
		r.TLS, r.RemoteAddr = &tls.ConnectionState{ServerName: name}, leylaAt.String()+":1"
		r.AddCookie(&http.Cookie{Name: SessionCookie, Value: token})
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		// The root is the card any device sees, signed in or not: it names
		// no admin and carries no session's token.
		if path == "/" {
			if body := w.Body.String(); w.Code != http.StatusOK || strings.Contains(body, "Leyla") || strings.Contains(body, "borte-csrf") ||
				strings.Contains(body, "data-ends") || len(w.Result().Cookies()) != 0 {
				t.Errorf("/ on the pages' listener: %d\n%s", w.Code, body)
			}
			continue
		}
		if w.Code != http.StatusNotFound {
			t.Errorf("%s on the pages' listener: %d", path, w.Code)
		}
	}
}

func TestTheAdminPagesServeOnlyTheirRoutes(t *testing.T) {
	l := newLab(t)
	for _, c := range []call{{method: "GET", path: "/api/sign-in"}, {method: "GET", path: "/admin"}, {method: "GET", path: "/sign-in/x"},
		{method: "PUT", path: "/api/sign-in", body: `{}`}, {method: "GET", path: "/assets/missing.css"}} {
		c.from = leylaAt
		if w := l.do(c); w.Code != http.StatusNotFound && w.Code != http.StatusMethodNotAllowed {
			t.Errorf("%s %s: %d", c.method, c.path, w.Code)
		}
	}
	if w := l.do(call{method: "GET", path: "/assets/borte.js", from: otherAt}); w.Code != http.StatusOK || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/javascript") {
		t.Fatalf("the script: %d %q", w.Code, w.Header().Get("Content-Type"))
	}
	// Every page carries the policy and is not stored.
	w := l.do(call{method: "GET", path: "/sign-in", from: leylaAt})
	if w.Header().Get("Content-Security-Policy") != CSP || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("the sign-in page lacks the policy or is stored")
	}
}

func TestTheThemeCookieTakesOnlyItsTwoValues(t *testing.T) {
	for v, want := range map[string]string{"dark": `data-theme="dark"`, "light": `data-theme="light"`, "Dark": "", "system": "", "darkness": "", "": ""} {
		r := httptest.NewRequest("GET", "/", nil)
		if v != "" {
			r.AddCookie(&http.Cookie{Name: ThemeCookie, Value: v})
		}
		got := theme(r)
		if (want == "") != (got == "") {
			t.Errorf("theme(%q) = %q", v, got)
		}
	}
}

// The handler reads the body only once and never past maxJSON.
func TestObjectStopsReadingPastItsBound(t *testing.T) {
	r := httptest.NewRequest("POST", "/", io.MultiReader(strings.NewReader(`{"code":"`), endless{}))
	if _, ok := object(r, "code"); ok {
		t.Fatal("an endless body was taken")
	}
}

type endless struct{}

func (endless) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 'a'
	}
	return len(p), nil
}

// The API's reader takes only what the standard decoder reads the same way:
// one object of strings, each key allowed and once, within maxJSON.
func FuzzAdminAPIObject(f *testing.F) {
	for _, s := range []string{`{"code":"123456"}`, `{"recovery":"ABCD-EFGH-JKLM"}`, `{}`, `{"code":"1","code":"2"}`,
		`{"Code":"1"}`, `{"code":1}`, `{"code":"1"}{}`, `[]`, `{"code":"\u0000"}`, `{"code":"1",}`} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, body []byte) {
		r := httptest.NewRequest("POST", "/", bytes.NewReader(body))
		got, ok := object(r, "code", "recovery")
		if !ok {
			return
		}
		if len(body) > maxJSON {
			t.Fatalf("took %d bytes", len(body))
		}
		for k := range got {
			if k != "code" && k != "recovery" {
				t.Fatalf("took the key %q", k)
			}
		}
		var std map[string]string
		if err := json.Unmarshal(body, &std); err != nil || len(std) != len(got) {
			t.Fatalf("the standard decoder reads %q otherwise: %v, %v", body, std, err)
		}
		for k, v := range std {
			if got[k] != v {
				t.Fatalf("%q: %q, the standard decoder %q", k, got[k], v)
			}
		}
	})
}

// A session ends when its admin's admin device is no longer the one it
// began on, by address or by key, even while that device stays in the set.
func TestASessionEndsWhenItsAdminsDeviceChanges(t *testing.T) {
	for _, change := range []func(map[string]any){
		func(r map[string]any) { r["device"] = kamalAt.Next().String() },
		func(r map[string]any) { r["device_key"] = bytes.Repeat([]byte{4}, 32) },
	} {
		l := newLab(t)
		token, _ := l.signIn("Leyla Aliyeva", leylaAt)
		id := []byte(l.ids["Leyla Aliyeva"])
		if err := l.db.Update(func(tx *bolt.Tx) error {
			var r map[string]any
			if err := json.Unmarshal(tx.Bucket(store.Admins).Get(id), &r); err != nil {
				return err
			}
			change(r)
			v, err := json.Marshal(r)
			if err != nil {
				return err
			}
			return tx.Bucket(store.Admins).Put(id, v)
		}); err != nil {
			t.Fatal(err)
		}
		if w := l.do(call{method: "GET", path: "/", from: leylaAt, cookie: token}); w.Code != http.StatusSeeOther {
			t.Fatalf("after the admin's device changed: %d", w.Code)
		}
	}
}

// The reader takes a body up to maxJSON bytes and none longer, even when
// it is otherwise one allowed key.
func TestObjectTakesNoBodyPastItsBound(t *testing.T) {
	for _, c := range []struct {
		size int
		ok   bool
	}{{maxJSON, true}, {maxJSON + 1, false}, {4 * maxJSON, false}} {
		body := `{"recovery":"` + strings.Repeat("A", c.size-len(`{"recovery":""}`)) + `"}`
		r := httptest.NewRequest("POST", "/", strings.NewReader(body))
		if _, ok := object(r, "recovery"); ok != c.ok || len(body) != c.size {
			t.Errorf("%d bytes: taken %v", len(body), ok)
		}
	}
}
