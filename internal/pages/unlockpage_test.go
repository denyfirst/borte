package pages

import (
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/audit"
	"github.com/denyfirst/borte/internal/factor"
	"github.com/denyfirst/borte/internal/netwire"
	"github.com/denyfirst/borte/internal/notice"
	"github.com/denyfirst/borte/internal/passkey"
	"github.com/denyfirst/borte/internal/people"
	"github.com/denyfirst/borte/internal/places"
	"github.com/denyfirst/borte/internal/unlock"
)

// unlockLab is the lab's store with people who unlock, served on the
// pages' listener. Nigar holds a phone and a laptop, and Rauf a phone;
// both are in Ops, which asks a code for Git and Files with a ten-hour
// window and keeps the Printer always open, and both have a code. Sona is
// in Ops with no code yet; Lale is in Lobby, which keeps its one place
// always open; Idris is in no group; and one device is no one's.
type unlockLab struct {
	*lab
	pages                    http.Handler
	nigar, rauf, sona        people.Person
	phone, laptop, his, tabs people.Device
	lale, idris, free        people.Device
	seeds                    map[string]factor.Seed // by person ID
	challenges               *passkey.Challenges
	// meanwhile runs once, at the unlock handler's first look at the
	// clock: after it found the device and before it opens the window.
	meanwhile func()
}

var (
	phoneAt  = netip.MustParseAddr("10.77.0.20")
	laptopAt = netip.MustParseAddr("10.77.0.21")
	hisAt    = netip.MustParseAddr("10.77.0.22")
	sonaAt   = netip.MustParseAddr("10.77.0.23")
	laleAt   = netip.MustParseAddr("10.77.0.24")
	idrisAt  = netip.MustParseAddr("10.77.0.25")
	freeAt   = netip.MustParseAddr("10.77.0.26")
)

func newUnlockLab(t *testing.T) *unlockLab {
	t.Helper()
	u := &unlockLab{lab: newLab(t), seeds: map[string]factor.Seed{}}
	u.challenges = passkey.NewChallenges(func() time.Time { return u.now })
	u.pages = u.unlockPagesAt(name, "")
	at := []netip.Addr{phoneAt, laptopAt, hisAt, sonaAt, laleAt, idrisAt, freeAt}
	if err := u.db.Update(func(tx *bolt.Tx) error {
		ids := map[string]string{}
		for placeName, typed := range map[string]string{"Git": "10.20.1.0/24:22", "Files": "10.20.2.5:445", "Printer": "10.20.4.9:631", "Hall": "10.20.5.0/24:80"} {
			w, err := places.ParseWhere(typed)
			if err != nil {
				return err
			}
			p, err := places.Add(tx, u.ceiling, placeName, w, places.Guess(w), u.now)
			if err != nil {
				return err
			}
			ids[placeName] = p.ID
		}
		ops, err := people.AddGroup(tx, people.Opening{Name: "Ops", Places: []string{ids["Git"], ids["Files"], ids["Printer"]},
			AlwaysOpen: []string{ids["Printer"]}, Window: 10 * time.Hour}, u.now)
		if err != nil {
			return err
		}
		lobby, err := people.AddGroup(tx, people.Opening{Name: "Lobby", Places: []string{ids["Hall"]}, AlwaysOpen: []string{ids["Hall"]},
			Window: time.Hour}, u.now)
		if err != nil {
			return err
		}
		person := func(name string, groups ...string) (people.Person, error) {
			return people.Add(tx, people.Details{Name: name, Groups: append([]string{}, groups...)}, u.now)
		}
		if u.nigar, err = person("Nigar", ops.ID); err != nil {
			return err
		}
		if u.rauf, err = person("Rauf", ops.ID); err != nil {
			return err
		}
		if u.sona, err = person("Sona", ops.ID); err != nil {
			return err
		}
		lale, err := person("Lale", lobby.ID)
		if err != nil {
			return err
		}
		idris, err := person("Idris")
		if err != nil {
			return err
		}
		var seen []people.Seen
		for _, a := range at {
			seen = append(seen, people.Seen{Key: [32]byte{a.As4()[3], 1}, Addr: a})
		}
		if _, _, _, err := people.Adopt(tx, seen, u.now); err != nil {
			return err
		}
		all, err := people.Devices(tx)
		if err != nil {
			return err
		}
		byAddr := map[netip.Addr]string{}
		for _, d := range all {
			byAddr[d.Addr] = d.ID
		}
		for _, give := range []struct {
			at     netip.Addr
			person string
			name   string
			into   *people.Device
		}{
			{phoneAt, u.nigar.ID, "Phone", &u.phone}, {laptopAt, u.nigar.ID, "Laptop", &u.laptop}, {hisAt, u.rauf.ID, "Phone", &u.his},
			{sonaAt, u.sona.ID, "Tablet", &u.tabs}, {laleAt, lale.ID, "Phone", &u.lale}, {idrisAt, idris.ID, "Phone", &u.idris},
		} {
			if _, *give.into, err = people.Assign(tx, byAddr[give.at], give.person, give.name); err != nil {
				return err
			}
		}
		u.free, err = people.DeviceByID(tx, byAddr[freeAt])
		if err != nil {
			return err
		}
		// Nigar and Rauf set up their codes in Leyla's dialog.
		for _, p := range []people.Person{u.nigar, u.rauf} {
			seed, err := unlock.ShowInPerson(tx, u.keys, p.ID, u.ids["Leyla Aliyeva"], u.now)
			if err != nil {
				return err
			}
			if err := unlock.FinishInPerson(tx, u.keys, p.ID, u.ids["Leyla Aliyeva"], factor.Code(seed, u.now), u.now); err != nil {
				return err
			}
			u.seeds[p.ID] = seed
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	// borte-netd holds every device where Borte keeps it.
	for _, a := range at {
		u.peers = append(u.peers, netwire.PeerInfo{Key: [32]byte{a.As4()[3], 1}, Addr: a})
	}
	slices.SortFunc(u.peers, func(a, b netwire.PeerInfo) int { return a.Addr.Compare(b.Addr) })
	u.now = u.now.Add(factor.Step * time.Second)
	u.netd.took()
	return u
}

// unlockPagesAt builds the pages' listener, the unlock page, over the
// lab's store at host, whose pages' origin is origin, or https:// and host
// when it is empty.
func (u *unlockLab) unlockPagesAt(host, origin string) http.Handler {
	return Guard(host, DeviceRoutes(DeviceConfig{Name: host, Origin: origin, Store: u.db, Keys: u.keys, Ceiling: u.ceiling, Windows: u.windows,
		Peers: func() []netwire.PeerInfo { return u.peers }, Now: u.clock, Log: u.log, Passkeys: u.challenges, PlacesCertificate: u.saidOfPlaces}))
}

// clock is the lab's time, after what runs meanwhile.
func (u *unlockLab) clock() time.Time {
	if f := u.meanwhile; f != nil {
		u.meanwhile = nil
		f()
	}
	return u.now
}

// on sends a request to the pages' listener as a browser on the device at
// from would.
func (u *unlockLab) on(c call) *httptest.ResponseRecorder {
	u.t.Helper()
	saved := u.h
	u.h = u.pages
	defer func() { u.h = saved }()
	return u.do(c)
}

// page is the pages' root as the device at from sees it.
func (u *unlockLab) page(from netip.Addr) string {
	u.t.Helper()
	w := u.on(call{method: "GET", path: "/", from: from})
	if w.Code != http.StatusOK {
		u.t.Fatalf("the page at %v: %d", from, w.Code)
	}
	return w.Body.String()
}

// unlock types code on the device at from.
func (u *unlockLab) unlock(from netip.Addr, code string) *httptest.ResponseRecorder {
	u.t.Helper()
	return u.on(call{method: "POST", path: "/api/unlock", from: from, body: `{"code":"` + code + `"}`})
}

// codeOf is the code a person's app shows now, and wrongOf one it shows at
// no step tried now.
func (u *unlockLab) codeOf(p people.Person) string { return factor.Code(u.seeds[p.ID], u.now) }

func (u *unlockLab) wrongOf(p people.Person) string {
	for i := 0; ; i++ {
		c := fmt.Sprintf("%06d", i)
		taken := false
		for _, d := range []time.Duration{-1, 0, 1} {
			taken = taken || factor.Code(u.seeds[p.ID], u.now.Add(d*factor.Step*time.Second)) == c
		}
		if !taken {
			return c
		}
	}
}

// codeState is a person's code as the store keeps it.
func (u *unlockLab) codeState(p people.Person) unlock.Code {
	u.t.Helper()
	var c unlock.Code
	if err := u.db.View(func(tx *bolt.Tx) error {
		var err error
		c, err = unlock.Of(tx, p.ID)
		return err
	}); err != nil {
		u.t.Fatal(err)
	}
	return c
}

// unlocks are the unlocks borte-netd was asked since the last call.
func (u *unlockLab) unlocks() []netwire.Request {
	var out []netwire.Request
	for _, r := range u.netd.took() {
		if r.Verb == netwire.Unlock {
			out = append(out, r)
		}
	}
	return out
}

func shows(t *testing.T, label, page string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(page, w) {
			t.Fatalf("%s lacks %q:\n%s", label, w, page)
		}
	}
}

// digests are a page's own: its state, another one at each start, and the
// versions of its files. By chance they hold any short number.
var digests = regexp.MustCompile(`(name="borte-live" content="|\?v=)[0-9a-f]+`)

func showsNot(t *testing.T, label, page string, unwanted ...string) {
	t.Helper()
	page = digests.ReplaceAllString(page, "$1")
	for _, w := range unwanted {
		if strings.Contains(page, w) {
			t.Fatalf("%s has %q:\n%s", label, w, page)
		}
	}
}

// TestAPersonUnlocksTheirDeviceWithTheirCode: the locked page names the
// places behind the code and those always open; the right code opens the
// window of the device it was typed on alone, named to borte-netd by its
// key and address, and the audit log says who, which device and until when;
// the page then says until when it is open. A code works once, so the same
// code on the person's other device is a wrong one; the next one opens that
// device too. Neither the code nor its key reaches the log or the record.
func TestAPersonUnlocksTheirDeviceWithTheirCode(t *testing.T) {
	u := newUnlockLab(t)
	page := u.page(phoneAt)
	shows(t, "the locked page", page, "<h1>Unlock your places</h1>", `<span class="tunnel-name">Phone</span>`,
		`<span class="tunnel-addr mono">10.77.0.20</span>`, `<span class="tunnel-name">2 places</span>`, `<span class="tunnel-addr">need your code</span>`,
		`#i-phone"/>`, "With your code", ">Files</span>", ">Git</span>", "Always open", ">Printer</span>", "data-unlock",
		"Unlock for 10 hours</span></button>", `autocomplete="one-time-code"`)
	showsNot(t, "the locked page", page, "borte-csrf", "data-window", "data-again", "Hall", "Nigar")
	if strings.Index(page, ">Files<") > strings.Index(page, ">Git<") || strings.Index(page, ">Git<") > strings.Index(page, "Always open") {
		t.Fatalf("the places are not in order, or not under their labels:\n%s", page)
	}

	code := u.codeOf(u.nigar)
	w := u.unlock(phoneAt, code)
	if w.Code != http.StatusOK || said(t, w).Next != "/" {
		t.Fatalf("the right code: %d %s", w.Code, w.Body)
	}
	until := u.now.Add(10 * time.Hour)
	if got := u.unlocks(); len(got) != 1 || got[0].Key != u.phone.Key || got[0].Addr != phoneAt || got[0].Until != until.Unix() {
		t.Fatalf("asked borte-netd %+v", got)
	}
	r := u.audit()
	if r[0].Action != "unlock" || r[0].Outcome != audit.Done || r[0].Actor != "Nigar" || r[0].Device != phoneAt ||
		r[0].Say != "Nigar unlocked Phone (10.77.0.20, Nigar's) by typing their code, until "+clock(until)+"." {
		t.Fatalf("audit: %+v", r[0])
	}
	if c := u.codeState(u.nigar); c.Unlocked != u.now.Unix() || c.UnlockedOn != u.phone.ID {
		t.Fatalf("the code's last unlock: %+v", c)
	}
	page = u.page(phoneAt)
	shows(t, "the open page", page, "<h1>Open until <time datetime=\""+until.UTC().Format(time.RFC3339)+`" data-local="soon">`,
		`<span class="tunnel-addr">open now</span>`, "Open with your code", `<span class="chip ok">`, `data-window="`+fmt.Sprint(until.Unix())+`"`,
		`data-length="36000"`, `<span class="window-big" data-left data-ticks>10 h left</span>`, "of 10 hours", `width="1000"`, "data-again",
		"Unlock again for 10 hours</span></button>", "even with this phone off.")
	u.now = u.now.Add(28*time.Minute + 30*time.Second)
	shows(t, "the open page later", u.page(phoneAt), "9 h 32 min left", `width="952"`)

	// The laptop is still locked; the same code there is a wrong one.
	shows(t, "the laptop", u.page(laptopAt), "<h1>Unlock your places</h1>")
	u.now = u.now.Add(-(28*time.Minute + 30*time.Second))
	if w := u.unlock(laptopAt, code); w.Code != http.StatusUnauthorized || said(t, w).Say != sayWrongCode {
		t.Fatalf("the same code again: %d %s", w.Code, w.Body)
	}
	if got := u.unlocks(); len(got) != 0 {
		t.Fatalf("a used code unlocked %+v", got)
	}
	if r := u.audit(); r[0].Outcome != audit.Refused || r[0].Say != "A wrong code for Nigar on Laptop (10.77.0.21, Nigar's)." || u.codeState(u.nigar).Failures != 1 {
		t.Fatalf("audit: %+v; code %+v", r[0], u.codeState(u.nigar))
	}
	u.now = u.now.Add(factor.Step * time.Second)
	if w := u.unlock(laptopAt, u.codeOf(u.nigar)); w.Code != http.StatusOK {
		t.Fatalf("the next code on the laptop: %d %s", w.Code, w.Body)
	}
	if got := u.unlocks(); len(got) != 1 || got[0].Addr != laptopAt || got[0].Key != u.laptop.Key || u.codeState(u.nigar).Failures != 0 {
		t.Fatalf("asked %+v; code %+v", got, u.codeState(u.nigar))
	}
	shows(t, "the laptop open", u.page(laptopAt), "even with this device off.")

	// Neither the code nor anything of the key was written anywhere.
	key := u.seeds[u.nigar.ID]
	seed := fmt.Sprintf("%x", key[:])
	for _, rec := range u.audit() {
		showsNot(t, "the audit log", rec.Say, code, seed)
	}
	showsNot(t, "the log", u.logs.String(), code, seed)
}

// TestWrongCodesCountAcrossThePersonsDevicesAndClose: wrong codes count
// for the person, whichever of their devices they come from; the fifth
// closes unlocking for 15 minutes and says until when, and the page waits
// for then. While it is closed even the right code is not tried, and
// nothing is written. Another person is not held back. After the wait the
// right code opens the device and starts the count anew.
func TestWrongCodesCountAcrossThePersonsDevicesAndClose(t *testing.T) {
	u := newUnlockLab(t)
	records := len(u.audit())
	for i, at := range []netip.Addr{phoneAt, laptopAt, phoneAt, laptopAt} {
		if w := u.unlock(at, u.wrongOf(u.nigar)); w.Code != http.StatusUnauthorized {
			t.Fatalf("wrong code %d: %d %s", i+1, w.Code, w.Body)
		}
	}
	w := u.unlock(laptopAt, u.wrongOf(u.nigar))
	wait := u.now.Add(15 * time.Minute)
	if got := said(t, w); w.Code != http.StatusTooManyRequests || got.Until != wait.Unix() || w.Header().Get("Retry-After") != "900" ||
		got.Say != sayUnlockUp+clock(wait)+"." {
		t.Fatalf("the fifth wrong code: %d %+v %q", w.Code, got, w.Header().Get("Retry-After"))
	}
	r := u.audit()
	if len(r) != records+5 || r[0].Say != "A wrong code for Nigar on Laptop (10.77.0.21, Nigar's), the fifth in a row, so their unlocking is closed until "+clock(wait)+"." {
		t.Fatalf("%d records after %d: %+v", len(r), records, r[0])
	}
	toldAs(t, r[0], notice.PersonClosed)
	toldAs(t, r[1], 0)
	if c := u.codeState(u.nigar); c.Failures != 5 || c.Wait != wait.Unix() || c.WrongOn != u.laptop.ID {
		t.Fatalf("the code: %+v", c)
	}
	page := u.page(phoneAt)
	shows(t, "the waiting page", page, "<h1>Try again at <time", `data-until="`+fmt.Sprint(wait.Unix())+`"`,
		`<span class="tunnel-addr">need your code</span>`, "Five wrong codes in a row close unlocking for 15 minutes",
		`aria-disabled="true"`, `aria-label="Digit 1" disabled`, `type="submit" disabled><span>Unlock at <time`)
	showsNot(t, "the waiting page", page, "autofocus", "With your code")

	// While it is closed, the right code is not tried.
	if w := u.unlock(phoneAt, u.codeOf(u.nigar)); w.Code != http.StatusTooManyRequests || said(t, w).Until != wait.Unix() {
		t.Fatalf("the right code while closed: %d %s", w.Code, w.Body)
	}
	if len(u.audit()) != records+5 || len(u.unlocks()) != 0 || u.codeState(u.nigar).Failures != 5 {
		t.Fatal("a code was tried while unlocking was closed")
	}
	// Rauf is not held back.
	if w := u.unlock(hisAt, u.codeOf(u.rauf)); w.Code != http.StatusOK {
		t.Fatalf("Rauf: %d %s", w.Code, w.Body)
	}
	u.unlocks()
	// A sixth wrong code after the wait doubles it.
	u.now = wait
	if w := u.unlock(phoneAt, u.wrongOf(u.nigar)); w.Code != http.StatusTooManyRequests || said(t, w).Until != u.now.Add(30*time.Minute).Unix() {
		t.Fatalf("the sixth wrong code: %d %s", w.Code, w.Body)
	}
	u.now = u.now.Add(30 * time.Minute)
	if w := u.unlock(phoneAt, u.codeOf(u.nigar)); w.Code != http.StatusOK {
		t.Fatalf("the right code after the wait: %d %s", w.Code, w.Body)
	}
	if c := u.codeState(u.nigar); c.Failures != 0 || c.Wait != 0 || len(u.unlocks()) != 1 {
		t.Fatalf("the code after a right one: %+v", c)
	}
}

// TestUnlockRefusesMalformedRequestsUnreadAndUncounted: anything but one
// JSON object with one key, "code", holding six ASCII digits is refused
// before a code is tried: nothing is counted, recorded or asked.
func TestUnlockRefusesMalformedRequestsUnreadAndUncounted(t *testing.T) {
	u := newUnlockLab(t)
	right := u.codeOf(u.nigar)
	records := len(u.audit())
	for _, body := range []string{
		``, `null`, `[]`, `"` + right + `"`, `{}`, `{"code":` + right + `}`, `{"code":null}`, `{"code":["` + right + `"]}`,
		`{"code":"12345"}`, `{"code":"1234567"}`, `{"code":"12a456"}`, `{"code":" 123456"}`, `{"code":"123456 "}`, `{"code":"١٢٣٤٥٦"}`,
		`{"code":"１２３４５６"}`, `{"Code":"` + right + `"}`, `{"code":"` + right + `","code":"` + right + `"}`,
		`{"code":"` + right + `","person":"` + u.rauf.ID + `"}`, `{"code":"` + right + `","device":"` + u.his.ID + `"}`,
		`{"code":"` + right + `"} {}`, `{"code":"` + right + `"`, `{"code":"` + right + `"}x`,
		`{"code":"` + strings.Repeat("1", 2000) + `"}`,
	} {
		w := u.on(call{method: "POST", path: "/api/unlock", from: phoneAt, body: body})
		if w.Code != http.StatusBadRequest || (said(t, w).Say != sayRead && said(t, w).Say != sayCode) {
			t.Fatalf("%q: %d %s", body, w.Code, w.Body)
		}
	}
	if len(u.audit()) != records || len(u.netd.took()) != 0 || u.codeState(u.nigar).Failures != 0 {
		t.Fatal("a malformed request was counted, recorded or sent on")
	}
	// The code that was right all along still is.
	if w := u.unlock(phoneAt, right); w.Code != http.StatusOK {
		t.Fatalf("the right code after: %d %s", w.Code, w.Body)
	}
}

// deviceSuite is every route of the pages' listener and the access it
// needs. A new route must be added here, and so is called as its access
// says.
var deviceSuite = map[string]access{
	"GET /{$}":                            open,
	"POST /api/unlock":                    asked,
	"POST /api/setup":                     asked,
	"POST /api/setup/finish":              asked,
	"POST /api/passkey/unlock/begin":      asked,
	"POST /api/passkey/unlock":            asked,
	"POST /api/passkey/add/begin":         asked,
	"POST /api/passkey/add":               asked,
	"POST /api/passkey/remove":            asked,
	"GET /assets/borte.css":               open,
	"GET /assets/icons.svg":               open,
	"GET /assets/borte.js":                open,
	"GET /assets/schibsted-grotesk.woff2": open,
	"GET /favicon.svg":                    open,
}

// TestEveryDeviceRouteIsInTheExitSuite: the pages' listener serves exactly
// the routes the suite lists, each with the access it lists.
func TestEveryDeviceRouteIsInTheExitSuite(t *testing.T) {
	got := map[string]access{}
	for _, r := range (&devicePages{}).routes() {
		got[r.pattern] = r.access
	}
	if !maps.Equal(got, deviceSuite) {
		t.Fatalf("the pages' listener serves %v; the suite lists %v", got, deviceSuite)
	}
}

// TestEveryDeviceRequestComesOnlyFromThesePages: every route of the unlock
// page's API refuses a request the browser did not say came from these
// pages, with exactly their origin, as JSON, before it is read, even with
// the right code. A web place under the pages' name is same-site, and is
// refused too.
func TestEveryDeviceRequestComesOnlyFromThesePages(t *testing.T) {
	u := newUnlockLab(t)
	records := len(u.audit())
	right := `{"code":"` + u.codeOf(u.nigar) + `"}`
	var routes []string
	for _, r := range (&devicePages{}).routes() {
		if r.access == asked {
			routes = append(routes, strings.TrimPrefix(r.pattern, "POST "))
		}
	}
	if len(routes) == 0 {
		t.Fatal("no route of the unlock page's API")
	}
	for _, path := range routes {
		for label, c := range map[string]call{
			"a web place":            {header: map[string]string{"Sec-Fetch-Site": "same-site", "Origin": "https://wiki." + name}},
			"a web place, same-site": {header: map[string]string{"Sec-Fetch-Site": "same-site"}},
			"another site":           {header: map[string]string{"Sec-Fetch-Site": "cross-site", "Origin": "https://evil.example"}},
			"no site":                {header: map[string]string{"Sec-Fetch-Site": ""}},
			"no origin":              {header: map[string]string{"Origin": ""}},
			"a plain origin":         {header: map[string]string{"Origin": "http://" + name}},
			"a null origin":          {header: map[string]string{"Origin": "null"}},
			"an origin with a port":  {header: map[string]string{"Origin": "https://" + name + ":443"}},
			"two origins":            {edit: func(r *http.Request) { r.Header.Add("Origin", "https://"+name) }},
			"a form":                 {header: map[string]string{"Content-Type": "application/x-www-form-urlencoded"}},
			"text":                   {header: map[string]string{"Content-Type": "text/plain"}},
			"JSON with a charset":    {header: map[string]string{"Content-Type": "application/json; charset=utf-8"}},
			"no headers at all":      {bare: true},
		} {
			c.method, c.path, c.from, c.body = "POST", path, phoneAt, right
			w := u.on(c)
			if w.Code != http.StatusForbidden && w.Code != http.StatusUnsupportedMediaType {
				t.Fatalf("%s %s: %d %s", path, label, w.Code, w.Body)
			}
			checkHeaders(t, path+" "+label, w.Header())
		}
		for _, method := range []string{"GET", "PUT", "DELETE"} {
			if w := u.on(call{method: method, path: path, from: phoneAt, body: right}); w.Code == http.StatusOK {
				t.Fatalf("%s %s: %d", method, path, w.Code)
			}
		}
	}
	if len(u.audit()) != records || len(u.netd.took()) != 0 || u.codeState(u.nigar).Failures != 0 {
		t.Fatal("a refused request was read")
	}
}

// TestACodeUnlocksOnlyTheDeviceItCameFrom: a device is its tunnel address,
// held by the key Borte keeps there. Nigar's code typed on Rauf's phone is
// a wrong code for Rauf. A device no one holds, an address no device has,
// one borte-netd last read under another key, at another address or not at
// all, and one borte-netd now holds under another key unlock nothing; the
// last keeps nothing of the try, so the code still works once borte-netd
// agrees.
func TestACodeUnlocksOnlyTheDeviceItCameFrom(t *testing.T) {
	u := newUnlockLab(t)
	if w := u.unlock(hisAt, u.codeOf(u.nigar)); w.Code != http.StatusUnauthorized {
		t.Fatalf("Nigar's code on Rauf's phone: %d %s", w.Code, w.Body)
	}
	if u.codeState(u.rauf).Failures != 1 || u.codeState(u.nigar).Failures != 0 || len(u.unlocks()) != 0 {
		t.Fatal("Nigar's code on Rauf's phone counted for the wrong person, or unlocked")
	}
	records := len(u.audit())
	for label, at := range map[string]netip.Addr{"no one's": freeAt, "no device": netip.MustParseAddr("10.77.0.99")} {
		if w := u.unlock(at, u.codeOf(u.nigar)); w.Code != http.StatusForbidden || said(t, w).Say != sayNoOnes {
			t.Fatalf("%s: %d %s", label, w.Code, w.Body)
		}
		shows(t, label, u.page(at), "<h1>This device is inside the tunnel</h1>")
	}
	// borte-netd's last read held the phone under another key, then not
	// at all.
	held := u.peers[0]
	u.peers[0].Key = [32]byte{9, 9}
	if w := u.unlock(phoneAt, u.codeOf(u.nigar)); w.Code != http.StatusForbidden {
		t.Fatalf("another key at the last read: %d", w.Code)
	}
	shows(t, "another key", u.page(phoneAt), "<h1>This device is inside the tunnel</h1>")
	u.peers = u.peers[1:]
	if w := u.unlock(phoneAt, u.codeOf(u.nigar)); w.Code != http.StatusForbidden {
		t.Fatalf("not at the last read: %d", w.Code)
	}
	shows(t, "not read", u.page(phoneAt), "<h1>This device is inside the tunnel</h1>")
	// Nor does it unlock when that read held the phone's key at the next
	// address, the laptop's.
	laptop := u.peers[0]
	u.peers[0].Key = held.Key
	if w := u.unlock(phoneAt, u.codeOf(u.nigar)); w.Code != http.StatusForbidden {
		t.Fatalf("its key at the next address: %d", w.Code)
	}
	shows(t, "its key elsewhere", u.page(phoneAt), "<h1>This device is inside the tunnel</h1>")
	u.peers[0] = laptop
	u.peers = append([]netwire.PeerInfo{held}, u.peers...)
	if len(u.audit()) != records || len(u.netd.took()) != 0 || u.codeState(u.nigar).Failures != 0 {
		t.Fatal("a device that is no one's here was tried")
	}
	// borte-netd now holds the phone's address under another key.
	u.netd.verbs = map[netwire.Verb]netwire.Status{netwire.Unlock: netwire.NotFound}
	code := u.codeOf(u.nigar)
	if w := u.unlock(phoneAt, code); w.Code != http.StatusForbidden || said(t, w).Say != sayNoOnes {
		t.Fatalf("borte-netd refusing: %d %s", w.Code, w.Body)
	}
	if len(u.audit()) != records || u.codeState(u.nigar).Unlocked != 0 {
		t.Fatal("an unlock borte-netd refused was kept")
	}
	u.netd.verbs = nil
	if w := u.unlock(phoneAt, code); w.Code != http.StatusOK {
		t.Fatalf("the same code once borte-netd agrees: %d %s", w.Code, w.Body)
	}
}

// TestADeviceThatChangesHandsMeanwhileUnlocksNothing: the unlock is proved
// against the device as it is when the window opens. One given to someone
// else after the page found it is no one's here: the code is not tried for
// either person, and nothing is written.
func TestADeviceThatChangesHandsMeanwhileUnlocksNothing(t *testing.T) {
	u := newUnlockLab(t)
	records := len(u.audit())
	u.meanwhile = func() {
		if err := u.db.Update(func(tx *bolt.Tx) error {
			if _, err := people.Remove(tx, u.nigar.ID); err != nil {
				return err
			}
			_, _, err := people.Assign(tx, u.phone.ID, u.rauf.ID, "Work phone")
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	if w := u.unlock(phoneAt, u.codeOf(u.nigar)); w.Code != http.StatusForbidden || said(t, w).Say != sayNoOnes {
		t.Fatalf("a device that changed hands: %d %s", w.Code, w.Body)
	}
	if u.meanwhile != nil {
		t.Fatal("the device never changed hands")
	}
	if len(u.audit()) != records || len(u.netd.took()) != 0 || u.codeState(u.rauf).Failures != 0 {
		t.Fatal("a code was tried for a device that changed hands")
	}
	// Rauf's own code there now unlocks it.
	if w := u.unlock(phoneAt, u.codeOf(u.rauf)); w.Code != http.StatusOK {
		t.Fatalf("Rauf's code on his new phone: %d %s", w.Code, w.Body)
	}
}

// TestTheUnlockPageSaysWhatEachDeviceMayKnow: a person with no code is
// asked to see their admin and shown what is open meanwhile; one whose
// places are all open is told nothing needs a code; one who reaches
// nothing, like a device no one holds, sees only that it is inside the
// tunnel. Nothing on any of them is a form. An unlock that the person's own
// end cuts short says so, a lone place is said as one, names are escaped,
// and HEAD draws nothing.
func TestTheUnlockPageSaysWhatEachDeviceMayKnow(t *testing.T) {
	u := newUnlockLab(t)
	page := u.page(sonaAt)
	shows(t, "no code", page, "<h1>Ask your admin for your code</h1>", `<span class="tunnel-addr">need a code</span>`,
		"in person or with a setup code. Until then, only these are open:", ">Printer</span>", `#i-places"/>`)
	showsNot(t, "no code", page, "<form", "code-label", "With your code")
	if w := u.unlock(sonaAt, "123456"); w.Code != http.StatusConflict || said(t, w).Say != sayNoCode {
		t.Fatalf("a code from a person with none: %d %s", w.Code, w.Body)
	}
	page = u.page(laleAt)
	shows(t, "nothing", page, "<h1>Nothing here needs a code</h1>", `<span class="tunnel-name">1 place</span>`,
		`<span class="tunnel-addr">always open</span>`, ">Hall</span>", "They are open whenever the tunnel is on.")
	showsNot(t, "nothing", page, "<form", "code-label")
	if w := u.unlock(laleAt, "123456"); w.Code != http.StatusConflict || said(t, w).Say != sayNothing {
		t.Fatalf("a code where nothing needs one: %d %s", w.Code, w.Body)
	}
	shows(t, "no group", u.page(idrisAt), "<h1>This device is inside the tunnel</h1>")
	if len(u.netd.took()) != 0 {
		t.Fatal("borte-netd was asked")
	}

	// Rauf moves to Wiki, whose one place has markup in its name and needs
	// a code, and his access ends in three hours.
	ends := u.now.Add(3 * time.Hour)
	if err := u.db.Update(func(tx *bolt.Tx) error {
		w, err := places.ParseWhere("10.20.6.0/24:443")
		if err != nil {
			return err
		}
		p, err := places.Add(tx, u.ceiling, "<b>Wiki</b>", w, places.Guess(w), u.now)
		if err != nil {
			return err
		}
		wiki, err := people.AddGroup(tx, people.Opening{Name: "Wiki", Places: []string{p.ID}, AlwaysOpen: []string{}, Window: 10 * time.Hour}, u.now)
		if err != nil {
			return err
		}
		_, _, err = people.Change(tx, u.rauf.ID, people.Details{Name: "Rauf", Groups: []string{wiki.ID}, Until: ends.Unix()}, u.now)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	page = u.page(hisAt)
	shows(t, "cut short", page, `<span class="tunnel-name">1 place</span>`, `<span class="tunnel-addr">needs your code</span>`,
		"&lt;b&gt;Wiki&lt;/b&gt;", "Unlock until <time datetime=\""+ends.UTC().Format(time.RFC3339)+`" data-local="soon">`)
	showsNot(t, "cut short", page, "<b>Wiki</b>", "for 10 hours", "Always open")
	if w := u.on(call{method: "HEAD", path: "/", from: hisAt}); w.Code != http.StatusOK || w.Body.Len() != 0 {
		t.Fatalf("HEAD: %d, %d bytes", w.Code, w.Body.Len())
	}
	if w := u.on(call{method: "GET", path: "/", from: hisAt}); len(w.Result().Cookies()) != 0 {
		t.Fatal("the unlock page set a cookie")
	}
}
