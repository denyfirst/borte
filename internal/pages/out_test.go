package pages

import (
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/admins"
	"github.com/denyfirst/borte/internal/audit"
	"github.com/denyfirst/borte/internal/factor"
	"github.com/denyfirst/borte/internal/netwire"
	"github.com/denyfirst/borte/internal/notice"
	"github.com/denyfirst/borte/internal/people"
)

// outWorld is newWorld with Rauf's laptop his, both admin devices among
// the devices Borte keeps, Kamal signed in too, and a code step later, so
// Leyla's app shows a code she has not used yet.
func outWorld(l *lab) (world, string) {
	l.t.Helper()
	w := newWorld(l)
	if r := l.assign(w, w.laptop.ID, w.rauf.ID, "Rauf's laptop"); r.StatusCode != http.StatusOK {
		l.t.Fatal(r.Status)
	}
	l.adminDevices()
	kamal, _ := l.signIn("Kamal", kamalAt)
	l.now = l.now.Add(factor.Step * time.Second)
	l.netd.took()
	return w, kamal
}

// out asks for "Everyone out" inside Leyla's session.
func (l *lab) out(w world, body string) (int, reply) {
	l.t.Helper()
	res := l.change(w.token, w.csrf, "/api/everyone-out", body)
	return res.Code, said(l.t, res)
}

func (l *lab) admins() []admins.Admin {
	l.t.Helper()
	var all []admins.Admin
	if err := l.db.View(func(tx *bolt.Tx) error {
		var err error
		all, err = admins.List(tx)
		return err
	}); err != nil {
		l.t.Fatal(err)
	}
	return all
}

func (l *lab) sent() map[string]people.Holding {
	l.t.Helper()
	var all map[string]people.Holding
	if err := l.db.View(func(tx *bolt.Tx) error {
		var err error
		all, err = people.Sent(tx)
		return err
	}); err != nil {
		l.t.Fatal(err)
	}
	return all
}

// kept is what "Everyone out" must leave or take: how many devices,
// admins and devices with grants borte-netd took, and the people, groups
// and places.
func (l *lab) kept() (devices, admins, sent, rest int) {
	return len(l.devices()), len(l.admins()), len(l.sent()), len(l.everyone()) + len(l.groups()) + len(l.places())
}

func TestEveryoneOutSendsEveryDeviceOutAndGivesTheServerANewKey(t *testing.T) {
	l := newLab(t)
	w, kamal := outWorld(l)
	if d, a, s, rest := l.kept(); d != 5 || a != 2 || s != 1 || rest != 5 {
		t.Fatalf("before: %d devices, %d admins, %d sent, %d people, groups and places", d, a, s, rest)
	}
	// A read of borte-netd's devices that began before is not adopted after.
	mark := l.syncer.Mark()
	before := l.peers
	res := l.change(w.token, w.csrf, "/api/everyone-out", `{"code":"`+l.code("Leyla Aliyeva")+`"}`)
	if r := said(t, res); res.Code != http.StatusOK || r.Next != "/sign-in" || r.Say != "" {
		t.Fatalf("%d %+v", res.Code, r)
	}
	if c := res.Header().Get("Set-Cookie"); !strings.Contains(c, "__Host-borte=; Path=/; Max-Age=0") {
		t.Fatalf("the cookie stays: %q", c)
	}
	// borte-netd was asked once, for the new key, which revokes every
	// device it holds in its four steps first.
	if got := l.verbs(); got != "new server key" {
		t.Fatalf("borte-netd was asked:\n%s", got)
	}
	// Every device and admin is forgotten, with what borte-netd took for
	// them; people, groups and places stay.
	if d, a, s, rest := l.kept(); d != 0 || a != 0 || s != 0 || rest != 5 {
		t.Fatalf("after: %d devices, %d admins, %d sent, %d people, groups and places", d, a, s, rest)
	}
	// No session goes on, Kamal's on another device neither.
	if l.sessions.Count() != 0 {
		t.Fatal("a session goes on")
	}
	for _, s := range []struct {
		token string
		at    any
	}{{w.token, leylaAt}, {kamal, kamalAt}} {
		if res := l.do(call{method: "GET", path: "/gate", from: leylaAt, cookie: s.token}); res.Code != http.StatusSeeOther {
			t.Fatalf("%v: %d", s.at, res.Code)
		}
	}
	// The audit log keeps who, from which device and when, after the code.
	got := l.audit()
	if r := got[0]; r.Action != "everyone-out" || r.Outcome != audit.Done || r.Actor != "Leyla Aliyeva" || r.Device != leylaAt || r.Time != l.now.Unix() ||
		r.Say != "Leyla Aliyeva sent everyone out: every device left, and the server has a new key. Borte forgot 5 devices and 2 admins." {
		t.Fatalf("%+v", r)
	}
	toldAs(t, got[0], notice.EveryoneOut)
	if r := got[1]; r.Action != "fresh-code" || r.Outcome != audit.Done || r.Say != "Leyla Aliyeva typed a code to send everyone out." {
		t.Fatalf("%+v", r)
	}
	if err := l.syncer.Adopt(before, mark); err != nil || len(l.devices()) != 0 {
		t.Fatalf("a read that began before brought %d devices back: %v", len(l.devices()), err)
	}
	// borte-netd's next read finds nothing, and so records nothing gone.
	l.enrol()
	if n := len(l.audit()); n != len(got) {
		t.Fatalf("the next read recorded %d more", n-len(got))
	}
	// Root adds an admin again by the same name, on the same address once
	// its day in quarantine is over, and no one signs in meanwhile.
	if err := l.db.View(func(tx *bolt.Tx) error { return admins.Vacant(tx, "Leyla Aliyeva", leylaAt, [32]byte{1, 9}) }); err != nil {
		t.Fatal(err)
	}
	if res := l.do(call{method: "POST", path: "/api/sign-in", from: leylaAt, body: `{"code":"` + l.code("Leyla Aliyeva") + `"}`}); res.Code != http.StatusForbidden {
		t.Fatalf("a sign-in after: %d", res.Code)
	}
}

func TestEveryoneOutTakesOnlyACodeTypedInItsDialog(t *testing.T) {
	l := newLab(t)
	w, kamal := outWorld(l)
	records := len(l.audit())
	// The code typed to sign in made the session fresh, which is not
	// enough: the request carries a code of its own.
	if s, _ := l.sessions.Find(w.token, leylaAt, l.now); !s.IsFresh(l.now) {
		t.Fatal("the session should be fresh")
	}
	for _, body := range []string{`{}`, `{"code":""}`, `{"code":"12345"}`, `{"code":"1234567"}`, `{"code":"12a456"}`,
		`{"recovery":"` + l.codes["Leyla Aliyeva"][0] + `"}`, `{"code":"` + l.code("Leyla Aliyeva") + `","all":"yes"}`,
		`{"code":["123456"]}`, `[]`, `"123456"`, `{"code":"123456"`, `{"code":"` + strings.Repeat("1", 2*maxJSON) + `"}`} {
		if code, r := l.out(w, body); code != http.StatusBadRequest || (r.Say != sayRead && r.Say != sayCode) {
			t.Errorf("%s: %d %+v", body, code, r)
		}
	}
	if len(l.audit()) != records || l.record("Leyla Aliyeva").Failures != 0 {
		t.Fatal("input that names no code was recorded or counted")
	}
	// A wrong code is refused and counted, and changes nothing else.
	if code, r := l.out(w, `{"code":"`+l.wrong("Leyla Aliyeva")+`"}`); code != http.StatusUnauthorized || r.Say != sayWrongCode {
		t.Fatalf("a wrong code: %d %+v", code, r)
	}
	if l.record("Leyla Aliyeva").Failures != 1 {
		t.Fatal("a wrong code was not counted")
	}
	if r := l.audit()[0]; r.Action != "fresh-code" || r.Outcome != audit.Refused || r.Say != "A wrong code for Leyla Aliyeva." {
		t.Fatalf("%+v", r)
	}
	// Kamal's code is not Leyla's.
	if l.code("Kamal") != l.code("Leyla Aliyeva") {
		if code, _ := l.out(w, `{"code":"`+l.code("Kamal")+`"}`); code != http.StatusUnauthorized {
			t.Fatalf("Kamal's code: %d", code)
		}
	}
	if got := l.verbs(); got != "" {
		t.Fatalf("borte-netd was asked:\n%s", got)
	}
	if d, a, s, rest := l.kept(); d != 5 || a != 2 || s != 1 || rest != 5 {
		t.Fatalf("after refusals: %d devices, %d admins, %d sent, %d people, groups and places", d, a, s, rest)
	}
	if _, err := l.sessions.Find(kamal, kamalAt, l.now); err != nil || l.sessions.Count() != 2 {
		t.Fatal("a refusal ended a session:", err)
	}
	// The right code still goes through after the wrong ones.
	if code, _ := l.out(w, `{"code":"`+l.code("Leyla Aliyeva")+`"}`); code != http.StatusOK {
		t.Fatal(code)
	}
}

func TestEveryoneOutNeedsTheSessionItsDeviceAndThesePages(t *testing.T) {
	l := newLab(t)
	w, kamal := outWorld(l)
	body := `{"code":"` + l.code("Leyla Aliyeva") + `"}`
	own := map[string]string{CSRFHeader: w.csrf}
	with := func(k, v string) map[string]string { return map[string]string{CSRFHeader: w.csrf, k: v} }
	// A token one letter off. Putting an x first leaves a token that starts
	// with x as it was, one run in 64; such a token gets a y instead.
	wrong := "x" + w.csrf[1:]
	if wrong == w.csrf {
		wrong = "y" + w.csrf[1:]
	}
	// In this order: the last two end the sessions they name.
	for _, c := range []struct {
		name   string
		call   call
		status int
	}{
		{"no session", call{from: leylaAt, header: own}, http.StatusUnauthorized},
		{"no CSRF token", call{from: leylaAt, cookie: w.token}, http.StatusForbidden},
		{"a wrong CSRF token", call{from: leylaAt, cookie: w.token, header: map[string]string{CSRFHeader: wrong}}, http.StatusForbidden},
		{"no origin headers", call{from: leylaAt, cookie: w.token, bare: true, header: own}, http.StatusForbidden},
		{"another site", call{from: leylaAt, cookie: w.token, header: with("Sec-Fetch-Site", "cross-site")}, http.StatusForbidden},
		{"another origin", call{from: leylaAt, cookie: w.token, header: with("Origin", "https://evil.example")}, http.StatusForbidden},
		{"not JSON", call{from: leylaAt, cookie: w.token, header: with("Content-Type", "text/plain")}, http.StatusUnsupportedMediaType},
		{"Kamal's session from Leyla's device", call{from: leylaAt, cookie: kamal, header: own}, http.StatusUnauthorized},
		{"Leyla's session from another device", call{from: otherAt, cookie: w.token, header: own}, http.StatusUnauthorized},
	} {
		c.call.method, c.call.path, c.call.body = http.MethodPost, "/api/everyone-out", body
		if res := l.do(c.call); res.Code != c.status {
			t.Errorf("%s: %d, not %d", c.name, res.Code, c.status)
		}
	}
	if res := l.do(call{method: http.MethodGet, path: "/api/everyone-out", from: leylaAt}); res.Code != http.StatusNotFound {
		t.Errorf("GET: %d", res.Code)
	}
	if got := l.verbs(); got != "" {
		t.Fatalf("borte-netd was asked:\n%s", got)
	}
	if d, a, _, _ := l.kept(); d != 5 || a != 2 || l.record("Leyla Aliyeva").Failures != 0 {
		t.Fatalf("%d devices, %d admins", d, a)
	}
	for _, r := range l.audit() {
		if r.Action == "everyone-out" || r.Action == "fresh-code" {
			t.Fatalf("recorded: %+v", r)
		}
	}
}

func TestEveryoneOutChangesNothingWhenBorteNetdDoesNotDoIt(t *testing.T) {
	for _, c := range []struct {
		name   string
		break_ func(*fakeNetd)
		status int
		say    string
		record string
	}{
		{"refused", func(n *fakeNetd) { n.verbs = map[netwire.Verb]netwire.Status{netwire.RotateServerKey: netwire.Failed} }, http.StatusBadGateway, sayNetdRefused,
			"Leyla Aliyeva asked to send everyone out, but borte-netd could not do it, so Borte kept its records as they were."},
		{"down", func(n *fakeNetd) { n.down = true }, http.StatusServiceUnavailable, sayNetd,
			"Leyla Aliyeva asked to send everyone out, but borte-netd did not answer, so Borte kept its records as they were."},
	} {
		t.Run(c.name, func(t *testing.T) {
			l := newLab(t)
			w, _ := outWorld(l)
			signedIn := l.record("Leyla Aliyeva").SignedIn
			c.break_(l.netd)
			code, r := l.out(w, `{"code":"`+l.code("Leyla Aliyeva")+`"}`)
			if code != c.status || r.Say != c.say {
				t.Fatalf("%d %+v", code, r)
			}
			if d, a, s, rest := l.kept(); d != 5 || a != 2 || s != 1 || rest != 5 {
				t.Fatalf("%d devices, %d admins, %d sent, %d people, groups and places", d, a, s, rest)
			}
			if l.sessions.Count() != 2 {
				t.Fatal("a session ended")
			}
			if l.record("Leyla Aliyeva").SignedIn != signedIn {
				t.Fatal("the code counted as a sign-in")
			}
			got := l.audit()
			if got[0].Action != "everyone-out" || got[0].Outcome != audit.Failed || toldAs(t, got[0], 0) || got[0].Say != c.record || got[0].Device != leylaAt {
				t.Fatalf("%+v", got[0])
			}
			if got[1].Action != "fresh-code" || got[1].Outcome != audit.Done {
				t.Fatalf("%+v", got[1])
			}
			// The code it took works once, even though nothing changed.
			l.netd.verbs, l.netd.down = nil, false
			if code, r := l.out(w, `{"code":"`+l.code("Leyla Aliyeva")+`"}`); code != http.StatusUnauthorized || r.Say != sayWrongCode {
				t.Fatalf("the same code again: %d %+v", code, r)
			}
			// Once borte-netd does it, the next code sends everyone out.
			l.now = l.now.Add(factor.Step * time.Second)
			if code, _ := l.out(w, `{"code":"`+l.code("Leyla Aliyeva")+`"}`); code != http.StatusOK {
				t.Fatal(code)
			}
			if d, a, _, _ := l.kept(); d != 0 || a != 0 {
				t.Fatalf("%d devices, %d admins", d, a)
			}
		})
	}
}

func TestEveryoneOutStopsAfterTooManyWrongCodes(t *testing.T) {
	l := newLab(t)
	w, _ := outWorld(l)
	var code int
	var r reply
	for range 10 {
		if code, r = l.out(w, `{"code":"`+l.wrong("Leyla Aliyeva")+`"}`); code == http.StatusTooManyRequests {
			break
		}
	}
	if code != http.StatusTooManyRequests || r.Until <= l.now.Unix() {
		t.Fatalf("%d %+v", code, r)
	}
	// Closed means closed: the right code waits too.
	if code, r := l.out(w, `{"code":"`+l.code("Leyla Aliyeva")+`"}`); code != http.StatusTooManyRequests {
		t.Fatalf("the right code while closed: %d %+v", code, r)
	}
	if got := l.verbs(); got != "" {
		t.Fatalf("borte-netd was asked:\n%s", got)
	}
	if d, a, _, _ := l.kept(); d != 5 || a != 2 {
		t.Fatalf("%d devices, %d admins", d, a)
	}
}

func TestTheGatesPageAsksBeforeEveryoneOut(t *testing.T) {
	l := newLab(t)
	token, _ := l.signIn("Leyla Aliyeva", leylaAt)
	gate := func() string {
		return l.do(call{method: "GET", path: "/gate", from: leylaAt, cookie: token}).Body.String()
	}
	page := gate()
	holds(t, page, "<h3>Everyone out</h3>", "data-everyone-out", `data-dialog="everyone-out"`,
		`<h2 id="out-title" data-title>Send every device out?</h2>`, "<strong>Every device leaves at once,</strong> this one too",
		"To go on, the six-digit code from your authenticator app", "Keep everyone in", "Send everyone out",
		"root runs <code>sudo borte admin add</code> on the server, and each admin gets a new sign-in key.")
	// Six boxes in its own dialog; the fresh code's dialog has its own.
	dialog := page[strings.Index(page, `data-dialog="everyone-out"`):]
	dialog = dialog[:strings.Index(dialog, `data-dialog="fresh"`)]
	if n := strings.Count(dialog, `inputmode="numeric"`); n != 6 {
		t.Fatalf("%d code boxes", n)
	}
	l.enrol(device(40, 0))
	holds(t, gate(), "Send every device out?")
	l.enrol(device(40, 0), device(41, 0))
	holds(t, gate(), `Send all 2 devices out?`, "<strong>All 2 devices leave at once,</strong> this one too")
	if got := outSays(1024); got.Title != "Send all 1024 devices out?" {
		t.Fatal(got)
	}
	if !slices.Contains([]string{"Send every device out?"}, outSays(0).Title) {
		t.Fatal(outSays(0))
	}
}
