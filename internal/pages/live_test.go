package pages

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/denyfirst/borte/internal/session"
	"github.com/denyfirst/borte/internal/unlock"
)

// livePaths are the admin pages that keep up with the gate.
var livePaths = []string{"/", "/gate", "/people", "/devices", "/places", "/audit"}

// livePages are those and the page of each device of l's.
func (l *lab) livePages() []string {
	out := slices.Clone(livePaths)
	for _, d := range l.devices() {
		out = append(out, whyPath+"?device="+d.ID)
	}
	return out
}

// checkAsks are what a page's script sends to check its state.
func checkAsks() map[string]string {
	return map[string]string{liveHeader: "1", "Sec-Fetch-Site": "same-origin", "Sec-Fetch-Mode": "cors", "Sec-Fetch-Dest": "empty"}
}

// check is a page's check of its own state, from the device at from.
func (l *lab) check(token, path string, from netip.Addr) *httptest.ResponseRecorder {
	l.t.Helper()
	return l.do(call{method: "GET", path: path, from: from, cookie: token, header: checkAsks()})
}

// loaded is a page the browser loads at from: anew by itself when asked is
// false, as a person asks for it otherwise.
func (l *lab) loaded(token, path string, from netip.Addr, asked bool) *httptest.ResponseRecorder {
	l.t.Helper()
	h := map[string]string{"Sec-Fetch-Site": "same-origin", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document"}
	if asked {
		h["Sec-Fetch-User"] = "?1"
	}
	return l.do(call{method: "GET", path: path, from: from, cookie: token, header: h})
}

var carried = regexp.MustCompile(`<meta name="borte-live" content="([0-9a-f]{32})"></head>`)

// stateIn is the state a page was drawn with.
func stateIn(t *testing.T, page string) string {
	t.Helper()
	m := carried.FindAllStringSubmatch(page, -1)
	if len(m) != 1 {
		t.Fatalf("the page carries %d states", len(m))
	}
	return m[0][1]
}

// stateSaid is the state a check was answered with.
func stateSaid(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "application/json" || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("a check: %d %q %q\n%.200s", w.Code, w.Header().Get("Content-Type"), w.Header().Get("Cache-Control"), w.Body)
	}
	var s struct {
		Live string `json:"live"`
	}
	d := json.NewDecoder(bytes.NewReader(w.Body.Bytes()))
	d.DisallowUnknownFields()
	if err := d.Decode(&s); err != nil || d.More() || !regexp.MustCompile(`^[0-9a-f]{32}$`).MatchString(s.Live) {
		t.Fatalf("a check's answer: %v %q", err, w.Body)
	}
	return s.Live
}

// liveWorld is newWorld with Kamal signed in two hours before Leyla, Rauf's
// devices his, his phone connected, and a device last seen three hours ago:
// pages with times that tick.
func liveWorld(t *testing.T) (*lab, world) {
	t.Helper()
	l := newLab(t)
	l.signIn("Kamal", kamalAt)
	l.now = l.now.Add(2 * time.Hour)
	w := newWorld(l)
	for _, c := range [][3]string{{w.laptop.ID, w.rauf.ID, "Laptop"}, {w.phone.ID, w.rauf.ID, "Rauf's phone"}} {
		if r := l.assign(w, c[0], c[1], c[2]); r.StatusCode != http.StatusOK {
			t.Fatal(r.Status)
		}
	}
	return l, w
}

// TestEachPageCarriesTheStateItsCheckAnswers: each admin page, the unlock
// page and the sign-in page carry their state, once, in their head, and a
// check of the page answers that state alone, as JSON no cache keeps. What
// ticks is marked so the state leaves it out, and the marks hold plain
// text, so nothing of them is left behind.
func TestEachPageCarriesTheStateItsCheckAnswers(t *testing.T) {
	l, w := liveWorld(t)
	for _, path := range l.livePages() {
		page := l.page(w.token, path)
		state := stateIn(t, page)
		if got := stateSaid(t, l.check(w.token, path, leylaAt)); got != state {
			t.Errorf("%s: drawn with %s, checked as %s", path, state, got)
		}
		if strings.Contains(string(ticking.ReplaceAll([]byte(page), nil)), "data-ticks") {
			t.Errorf("%s: a part that ticks holds more than text, so the state keeps it", path)
		}
	}
	// The pages that tick do mark it.
	for path, ticks := range map[string]string{
		"/gate":    `<span class="when" title="` + when(l.now.Add(-2*time.Hour)) + `" data-ticks>2 h ago</span>`,
		"/devices": `<span class="state off">Tunnel off</span><span class="when" data-ticks>last seen 3 h ago</span>`,
		"/people":  `data-fresh-until="`,
		"/":        `data-ticks>Signs out in 15 min</span>`,
	} {
		holds(t, l.page(w.token, path), ticks)
	}
	// The unlock page does too.
	u := newUnlockLab(t)
	page := u.page(phoneAt)
	if got := stateSaid(t, u.on(call{method: "GET", path: "/", from: phoneAt, header: checkAsks()})); got != stateIn(t, page) {
		t.Fatalf("the unlock page: drawn with %s, checked as %s", stateIn(t, page), got)
	}
	// And so does the sign-in page, which holds the challenge for a passkey
	// before the tap (ADR 0011).
	signIn := l.do(call{method: "GET", path: "/sign-in", from: kamalAt})
	if signIn.Code != http.StatusOK || !strings.Contains(signIn.Body.String(), "data-sign-in") {
		t.Fatalf("the sign-in page: %d %.200s", signIn.Code, signIn.Body)
	}
	if got := stateSaid(t, l.do(call{method: "GET", path: "/sign-in", from: kamalAt, header: checkAsks()})); got != stateIn(t, signIn.Body.String()) {
		t.Fatalf("the sign-in page: drawn with %s, checked as %s", stateIn(t, signIn.Body.String()), got)
	}
}

// TestAPagesStateKeepsWithTheClockAndTheAdminsOwnClicks: with nothing
// changed, a page's state stays the same minute after minute, though its
// times tick, and when the admin's own click moves when they are signed out.
// The unlock page's stays as its window runs down.
func TestAPagesStateKeepsWithTheClockAndTheAdminsOwnClicks(t *testing.T) {
	l, w := liveWorld(t)
	alive := func() { l.peers[1].Handshake = l.now.Unix() - 30 } // Rauf's phone keeps its tunnel up
	states := map[string]string{}
	for _, path := range l.livePages() {
		states[path] = stateSaid(t, l.check(w.token, path, leylaAt))
	}
	for _, step := range []time.Duration{time.Minute, 6 * time.Minute, 7 * time.Minute} {
		l.now = l.now.Add(step)
		alive()
		for _, path := range l.livePages() {
			if got := stateSaid(t, l.check(w.token, path, leylaAt)); got != states[path] {
				t.Errorf("%s changed after %v with nothing changed", path, step)
			}
		}
		l.page(w.token, "/places") // her own click
	}

	u := newUnlockLab(t)
	if res := u.unlock(phoneAt, u.codeOf(u.nigar)); res.Code != http.StatusOK {
		t.Fatal(res.Code, res.Body)
	}
	check := call{method: "GET", path: "/", from: phoneAt, header: checkAsks()}
	unlocked := u.now
	was := stateSaid(t, u.on(check))
	for _, step := range []time.Duration{time.Minute, 3 * time.Minute, 5 * time.Minute} {
		u.now = u.now.Add(step)
		if got := stateSaid(t, u.on(check)); got != was {
			t.Errorf("the open unlock page changed after %v with nothing changed", u.now.Sub(unlocked))
		}
	}
	// Ten minutes after the unlock, the offer of a passkey ends: that is a
	// change. Then the window runs down, and nothing else changes.
	u.now = unlocked.Add(unlock.AddWithin)
	if got := stateSaid(t, u.on(check)); got == was {
		t.Error("the page still offers a passkey after the ten minutes")
	}
	was = stateSaid(t, u.on(check))
	for _, step := range []time.Duration{time.Minute, 30 * time.Minute, 2 * time.Hour} {
		u.now = u.now.Add(step)
		if got := stateSaid(t, u.on(check)); got != was {
			t.Errorf("the open unlock page changed after %v with nothing changed", u.now.Sub(unlocked))
		}
	}
}

// TestAPagesStateChangesWithTheGate: what an admin or a person does, and a
// device that connects, change the state of the pages that show it.
func TestAPagesStateChangesWithTheGate(t *testing.T) {
	l, w := liveWorld(t)
	stateOfPage := func(path string) string { return stateSaid(t, l.check(w.token, path, leylaAt)) }
	people, devices := stateOfPage("/people"), stateOfPage("/devices")
	l.keeps(w.token, w.csrf, "/api/people", `{"name":"Nərgiz"}`)
	if stateOfPage("/people") == people {
		t.Error("a new person leaves the People page as it was")
	}
	l.peers[2].Handshake = l.now.Unix() - 10
	if stateOfPage("/devices") == devices {
		t.Error("a device that connects leaves the Devices page as it was")
	}

	// The person's page changes when an admin locks the device.
	u := newUnlockLab(t)
	if res := u.unlock(phoneAt, u.codeOf(u.nigar)); res.Code != http.StatusOK {
		t.Fatal(res.Code, res.Body)
	}
	check := call{method: "GET", path: "/", from: phoneAt, header: checkAsks()}
	open := stateSaid(t, u.on(check))
	u.lockAll()
	if stateSaid(t, u.on(check)) == open {
		t.Error("a locked device's page stays as it was open")
	}
}

// TestNoCheckOrPageLoadedByItselfKeepsASessionOpen: an admin page left
// open checks every 15 seconds and may load anew by itself; neither counts
// as a click, so the session ends 15 minutes after the last one. A page a
// person asks for counts, and so does one asked with no word of where it
// came from, as before.
func TestNoCheckOrPageLoadedByItselfKeepsASessionOpen(t *testing.T) {
	l := newLab(t)
	start := l.now
	token, _ := l.signIn("Leyla Aliyeva", leylaAt)
	for l.now = start.Add(15 * time.Second); l.now.Before(start.Add(session.Idle)); l.now = l.now.Add(15 * time.Second) {
		stateSaid(t, l.check(token, "/gate", leylaAt))
		if l.now.Sub(start)%time.Minute == 0 {
			if res := l.loaded(token, "/gate", leylaAt, false); res.Code != http.StatusOK {
				t.Fatalf("loaded anew at %v: %d", l.now.Sub(start), res.Code)
			}
		}
	}
	l.now = start.Add(session.Idle)
	if res := l.check(token, "/gate", leylaAt); res.Code != http.StatusSeeOther || res.Header().Get("Location") != "/sign-in" || strings.Contains(res.Body.String(), "live") {
		t.Fatalf("a check once idle: %d %q", res.Code, res.Header().Get("Location"))
	}
	if res := l.loaded(token, "/gate", leylaAt, true); res.Code != http.StatusSeeOther {
		t.Fatalf("a page once idle: %d", res.Code)
	}

	// A page she asks for counts as a click; so does a request that says
	// nothing of where it came from.
	for _, ask := range []func(token string) *httptest.ResponseRecorder{
		func(token string) *httptest.ResponseRecorder { return l.loaded(token, "/people", leylaAt, true) },
		func(token string) *httptest.ResponseRecorder {
			return l.do(call{method: "GET", path: "/people", from: leylaAt, cookie: token})
		},
	} {
		start = l.now
		token, _ = l.signIn("Leyla Aliyeva", leylaAt)
		l.now = start.Add(10 * time.Minute)
		if res := ask(token); res.Code != http.StatusOK {
			t.Fatal(res.Code)
		}
		l.now = start.Add(24 * time.Minute)
		stateSaid(t, l.check(token, "/gate", leylaAt))
		l.now = start.Add(25 * time.Minute)
		if res := l.check(token, "/gate", leylaAt); res.Code != http.StatusSeeOther {
			t.Fatalf("15 minutes after the click: %d", res.Code)
		}
	}
}

// TestACheckHoldsEveryRuleOfASession: a check from another device ends
// the session and is recorded, as any request from there does; one with no
// session or a wrong token gets the way to the sign-in page and no state.
func TestACheckHoldsEveryRuleOfASession(t *testing.T) {
	l := newLab(t)
	token, _ := l.signIn("Leyla Aliyeva", leylaAt)
	for _, bad := range []string{"", "x", strings.Repeat("A", 43)} {
		if res := l.check(bad, "/gate", leylaAt); res.Code != http.StatusSeeOther || strings.Contains(res.Body.String(), "live") {
			t.Errorf("checked with %q: %d %s", bad, res.Code, res.Body)
		}
	}
	if res := l.check(token, "/gate", kamalAt); res.Code != http.StatusSeeOther {
		t.Fatalf("checked from Kamal's device: %d", res.Code)
	}
	if r := l.audit()[0]; r.Action != "session-moved" {
		t.Fatalf("not recorded: %+v", r)
	}
	if res := l.check(token, "/gate", leylaAt); res.Code != http.StatusSeeOther {
		t.Fatalf("after a check from elsewhere, the session is still open: %d", res.Code)
	}
}

// TestOnlyAPagesOwnCheckIsAnsweredWithItsState: a check is a GET that says
// Borte-Live: 1 and that the browser says came from these pages. Anything
// else that asks for the page gets the page, and no check changes
// anything: a POST to a page is not one.
func TestOnlyAPagesOwnCheckIsAnsweredWithItsState(t *testing.T) {
	l := newLab(t)
	token, _ := l.signIn("Leyla Aliyeva", leylaAt)
	for label, h := range map[string]map[string]string{
		"Borte-Live: 0":         {liveHeader: "0", "Sec-Fetch-Site": "same-origin"},
		"Borte-Live: yes":       {liveHeader: "yes", "Sec-Fetch-Site": "same-origin"},
		"Borte-Live: 1 1":       {liveHeader: "1 1", "Sec-Fetch-Site": "same-origin"},
		"from no site it names": {liveHeader: "1"},
		"from the same site":    {liveHeader: "1", "Sec-Fetch-Site": "same-site"},
		"from another site":     {liveHeader: "1", "Sec-Fetch-Site": "cross-site"},
	} {
		res := l.do(call{method: "GET", path: "/gate", from: leylaAt, cookie: token, header: h})
		if res.Code != http.StatusOK || !strings.HasPrefix(res.Header().Get("Content-Type"), "text/html") {
			t.Errorf("%s: %d %q", label, res.Code, res.Header().Get("Content-Type"))
		}
	}
	res := l.do(call{method: "HEAD", path: "/gate", from: leylaAt, cookie: token, header: checkAsks()})
	if res.Code != http.StatusOK || res.Header().Get("Content-Type") == "application/json" {
		t.Errorf("a HEAD with the check's header: %d %q", res.Code, res.Header().Get("Content-Type"))
	}
	res = l.do(call{method: "POST", path: "/gate", from: leylaAt, cookie: token, body: `{}`, header: checkAsks()})
	if res.Code != http.StatusNotFound || strings.Contains(res.Body.String(), "live") {
		t.Errorf("a POST with the check's header: %d %s", res.Code, res.Body)
	}
	// The sign-in page and the audit log's copy are not pages that keep up.
	if page := l.do(call{method: "GET", path: "/sign-in", from: otherAt}).Body.String(); strings.Contains(page, "borte-live") {
		t.Error("the sign-in page carries a state")
	}
	if res := l.check(token, "/audit/download", leylaAt); res.Header().Get("Content-Type") == "application/json" {
		t.Error("the audit log's copy answers a check with a state")
	}
}

// TestAPageSaysTheLengthOfWhatIsSent: a page drawn with its length is sent
// with no length but that of what goes out, the page with its state or the
// state alone, so no browser reads a body cut short or runs on.
func TestAPageSaysTheLengthOfWhatIsSent(t *testing.T) {
	const page = "<!doctype html><html><head><title>Gate</title></head><body>Gate</body></html>"
	h := keepingUp(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Length", strconv.Itoa(len(page)))
		_, _ = w.Write([]byte(page))
	})
	for label, asks := range map[string]http.Header{
		"drawn":   {},
		"checked": {liveHeader: {"1"}, "Sec-Fetch-Site": {"same-origin"}},
	} {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.Header = asks
		w := httptest.NewRecorder()
		h(w, r)
		if n := w.Header().Get("Content-Length"); n != "" && n != strconv.Itoa(w.Body.Len()) {
			t.Errorf("%s: says %s bytes, sends %d", label, n, w.Body.Len())
		}
		if w.Body.Len() == len(page) {
			t.Errorf("%s: sent the page as drawn", label)
		}
	}
}

// TestAPagesStateChangesWhenBorteStartsAgain: each start of borted draws
// its own boot, so a page drawn before borted started again holds a state
// no page has now and loads anew, asking again for the challenges it keeps
// for the tap ([ADR 0011]). Within one start a page keeps its state.
func TestAPagesStateChangesWhenBorteStartsAgain(t *testing.T) {
	if boot == [16]byte{} {
		t.Fatal("no boot was drawn")
	}
	u := newUnlockLab(t)
	check := call{method: "GET", path: "/", from: phoneAt, header: checkAsks()}
	before := stateSaid(t, u.on(check))
	if stateSaid(t, u.on(check)) != before {
		t.Fatal("a page's state changes within one start")
	}
	was := boot
	t.Cleanup(func() { boot = was })
	boot = [16]byte{1}
	if stateSaid(t, u.on(check)) == before {
		t.Error("borted started again and the page's state stays")
	}
}
