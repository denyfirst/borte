package pages

import (
	"encoding/json"
	"fmt"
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
	"github.com/denyfirst/borte/internal/people"
	"github.com/denyfirst/borte/internal/unlock"
)

// makeSetup is the setup code Sona's admin gives her.
func (u *unlockLab) makeSetup() string {
	u.t.Helper()
	var s factor.Setup
	if err := u.db.Update(func(tx *bolt.Tx) (err error) {
		s, _, err = unlock.MakeSetup(tx, u.keys, u.sona.ID, u.now)
		return err
	}); err != nil {
		u.t.Fatal(err)
	}
	return string(s)
}

// setup types a setup code, and finish a first code, on the device at from.
func (u *unlockLab) setup(from netip.Addr, typed string) *httptest.ResponseRecorder {
	u.t.Helper()
	b, _ := json.Marshal(map[string]string{"setup": typed})
	return u.on(call{method: "POST", path: "/api/setup", from: from, body: string(b)})
}

func (u *unlockLab) finish(from netip.Addr, code string) *httptest.ResponseRecorder {
	u.t.Helper()
	return u.on(call{method: "POST", path: "/api/setup/finish", from: from, body: `{"code":"` + code + `"}`})
}

// shown reads the key a right setup code showed: the answer holds exactly
// the key in fours, the link an app opens, the QR code's rows and the
// seconds it waits, and nothing else.
func shown(t *testing.T, w *httptest.ResponseRecorder) (shownKey, factor.Seed) {
	t.Helper()
	var all map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &all); err != nil || len(all) != 4 {
		t.Fatalf("the shown key's answer: %s", w.Body)
	}
	var k shownKey
	if err := json.Unmarshal(w.Body.Bytes(), &k); err != nil {
		t.Fatal(err)
	}
	seed, err := factor.ParseSeed(strings.ReplaceAll(k.Key, " ", ""))
	if err != nil || !regexp.MustCompile(`^[A-Z2-7]{4}( [A-Z2-7]{4})*$`).MatchString(k.Key) {
		t.Fatalf("the key %q: %v", k.Key, err)
	}
	return k, seed
}

// sonasCode is Sona's code as the store keeps it.
func (u *unlockLab) sonasCode() unlock.Code { return u.codeState(u.sona) }

// giveSona gives her the device no one holds, as her phone.
func (u *unlockLab) giveSona() people.Device {
	u.t.Helper()
	var d people.Device
	if err := u.db.Update(func(tx *bolt.Tx) (err error) {
		_, d, err = people.Assign(tx, u.free.ID, u.sona.ID, "Phone")
		return err
	}); err != nil {
		u.t.Fatal(err)
	}
	return d
}

// TestAPersonSetsUpTheirCodeFromAfarAndUnlocks: the setup code an admin
// gave, typed on one of the person's devices as people type it, shows the
// key once: as a link, in fours and as a QR code, in that one answer. The
// setup code is then used up, and a page loaded again asks only for the
// app's first code, showing no key. That code from another device of
// theirs is not taken, and a wrong one counts; the right one makes the key
// theirs and unlocks the device for the person's window, each in the audit
// log. The first code does not unlock twice, and the next one unlocks as
// any code does. The key reaches no log, record, page or other answer.
func TestAPersonSetsUpTheirCodeFromAfarAndUnlocks(t *testing.T) {
	u := newUnlockLab(t)
	setup := u.makeSetup()
	page := u.page(sonaAt)
	shows(t, "the setup page", page, "<h1>Set up your code</h1>", `data-setup="code"`, `data-mode="here"`, `id="setup"`,
		`maxlength="20"`, `autofocus`, `<span class="tunnel-addr">need a code</span>`, "Continue</button>", `data-step="shown" hidden`,
		"This tablet</button>", "Another device</button>")
	showsNot(t, "the setup page", page, "Try again", "disabled", "Finish setting up")

	w := u.setup(sonaAt, strings.ToLower(strings.ReplaceAll(setup, " ", "-")))
	if w.Code != http.StatusOK {
		t.Fatalf("the right setup code: %d %s", w.Code, w.Body)
	}
	k, seed := shown(t, w)
	text := strings.ReplaceAll(k.Key, " ", "")
	if k.Link != factor.URI(seed, "Sona@"+name) || k.Left != 600 || len(k.QR) < 21 || len(k.QR) != len(k.QR[0]) ||
		strings.Trim(strings.Join(k.QR, ""), "01") != "" {
		t.Fatalf("the shown key: %+v", k)
	}
	r := u.audit()
	if r[0].Action != "code-setup" || r[0].Outcome != audit.Done || r[0].Actor != "Sona" || r[0].Device != sonaAt ||
		r[0].Say != "Sona typed their setup code on Tablet (10.77.0.23, Sona's), and Borte showed the key for their app there, once." {
		t.Fatalf("audit: %+v", r[0])
	}
	if c := u.sonasCode(); c.SetupUntil != 0 || c.ShownOn != u.tabs.ID || c.ShownUntil != u.now.Add(unlock.Afar).Unix() || c.Set != 0 {
		t.Fatalf("Sona's code: %+v", c)
	}
	if w := u.setup(sonaAt, setup); w.Code != http.StatusConflict || said(t, w).Say != sayNoSetup {
		t.Fatalf("the setup code again: %d %s", w.Code, w.Body)
	}
	page = u.page(sonaAt)
	shows(t, "the finish page", page, "<h1>Finish setting up your code</h1>", `data-setup="key"`, "The key is not shown again",
		`aria-label="Digit 1" autofocus`, "Finish and unlock</span></button>")
	showsNot(t, "the finish page", page, `id="setup"`, `data-step="shown"`, text[:8], k.Key[:9])

	// Only on the device it was shown on, and a wrong one counts.
	// borte-netd holds the device no one held at its own address already.
	u.giveSona()
	if w := u.finish(freeAt, factor.Code(seed, u.now)); w.Code != http.StatusConflict || said(t, w).Say != sayShownGone {
		t.Fatalf("on another device of hers: %d %s", w.Code, w.Body)
	}
	shows(t, "her other device", u.page(freeAt), "<h1>Ask your admin for your code</h1>")
	records := len(u.audit())
	if w := u.finish(sonaAt, u.wrongCode(seed)); w.Code != http.StatusUnauthorized || said(t, w).Say != sayWrongCode {
		t.Fatalf("a wrong first code: %d %s", w.Code, w.Body)
	}
	if r := u.audit(); len(r) != records+1 || r[0].Outcome != audit.Refused || r[0].Action != "code-setup" ||
		r[0].Say != "A wrong first code for Sona on Tablet (10.77.0.23, Sona's)." || u.sonasCode().Failures != 1 {
		t.Fatalf("audit: %+v; code %+v", r[0], u.sonasCode())
	}
	if len(u.netd.took()) != 0 {
		t.Fatal("borte-netd was asked before the code was set up")
	}

	u.now = u.now.Add(4 * time.Minute)
	first := factor.Code(seed, u.now)
	if w := u.finish(sonaAt, first); w.Code != http.StatusOK || said(t, w).Next != "/" {
		t.Fatalf("the right first code: %d %s", w.Code, w.Body)
	}
	until := u.now.Add(10 * time.Hour)
	if got := u.unlocks(); len(got) != 1 || got[0].Key != u.tabs.Key || got[0].Addr != sonaAt || got[0].Until != until.Unix() {
		t.Fatalf("asked borte-netd %+v", got)
	}
	r = u.audit()
	if r[1].Action != "code-setup" || r[1].Outcome != audit.Done || r[1].Say != "Sona set up their code from afar, on Tablet (10.77.0.23, Sona's)." ||
		r[0].Action != "unlock" || r[0].Say != "Sona unlocked Tablet (10.77.0.23, Sona's) by finishing their code's setup, until "+clock(until)+"." {
		t.Fatalf("audit: %+v %+v", r[1], r[0])
	}
	if c := u.sonasCode(); c.Set != u.now.Unix() || !c.Afar || c.Failures != 0 || c.ShownOn != "" {
		t.Fatalf("Sona's code: %+v", c)
	}
	shows(t, "the open page", u.page(sonaAt), "<h1>Open until")
	if w := u.finish(sonaAt, first); w.Code != http.StatusConflict || said(t, w).Say != sayHasCode {
		t.Fatalf("the first code again: %d %s", w.Code, w.Body)
	}
	if w := u.unlock(sonaAt, first); w.Code != http.StatusUnauthorized {
		t.Fatalf("the first code unlocked twice: %d %s", w.Code, w.Body)
	}
	u.now = u.now.Add(factor.Step * time.Second)
	if w := u.unlock(freeAt, factor.Code(seed, u.now)); w.Code != http.StatusOK {
		t.Fatalf("the next code on her phone: %d %s", w.Code, w.Body)
	}

	// The key was in that one answer alone.
	for _, rec := range u.audit() {
		showsNot(t, "the audit log", rec.Say, text[:8], k.Key[:9], setup[:5])
	}
	showsNot(t, "the log", u.logs.String(), text[:8], k.Key[:9], setup[:5])
	for _, at := range []netip.Addr{sonaAt, freeAt} {
		showsNot(t, "the page", u.page(at), text[:8], k.Key[:9])
	}
}

// TestWrongSetupCodesAndFirstCodesCountAndClose: a wrong setup code counts
// as a wrong code, and the fifth closes unlocking by the admins' rule, said
// in the audit log and on the page; while it is closed, the right setup
// code is not tried and nothing is written. Wrong first codes count the
// same way; a key whose ten minutes end during the wait is gone, and the
// page asks for the admin again.
func TestWrongSetupCodesAndFirstCodesCountAndClose(t *testing.T) {
	u := newUnlockLab(t)
	setup := u.makeSetup()
	for i := range 4 {
		if w := u.setup(sonaAt, "ABCDE FGHJK"); w.Code != http.StatusUnauthorized || said(t, w).Say != sayWrongSetup {
			t.Fatalf("wrong setup code %d: %d %s", i+1, w.Code, w.Body)
		}
	}
	w := u.setup(sonaAt, "ABCDE FGHJK")
	wait := u.now.Add(15 * time.Minute)
	if got := said(t, w); w.Code != http.StatusTooManyRequests || got.Until != wait.Unix() || w.Header().Get("Retry-After") != "900" {
		t.Fatalf("the fifth wrong setup code: %d %s", w.Code, w.Body)
	}
	r := u.audit()
	if r[0].Say != "A wrong setup code for Sona on Tablet (10.77.0.23, Sona's), the fifth in a row, so their unlocking is closed until "+clock(wait)+"." ||
		r[1].Say != "A wrong setup code for Sona on Tablet (10.77.0.23, Sona's)." || r[0].Outcome != audit.Refused {
		t.Fatalf("audit: %+v %+v", r[0], r[1])
	}
	toldAs(t, r[0], notice.PersonClosed)
	toldAs(t, r[1], 0)
	page := u.page(sonaAt)
	shows(t, "the waiting page", page, "<h1>Try again at <time", `data-until="`+fmt.Sprint(wait.Unix())+`"`, `id="setup"`,
		`spellcheck="false" disabled>`, `type="submit" disabled><span>Continue at <time`)
	showsNot(t, "the waiting page", page, "autofocus")
	records, before := len(u.audit()), u.sonasCode()
	if w := u.setup(sonaAt, setup); w.Code != http.StatusTooManyRequests {
		t.Fatalf("the right setup code while closed: %d %s", w.Code, w.Body)
	}
	if len(u.audit()) != records || u.sonasCode() != before {
		t.Fatal("a setup code was tried while unlocking was closed")
	}

	u.now = wait
	w = u.setup(sonaAt, setup)
	if w.Code != http.StatusOK {
		t.Fatalf("the right setup code after the wait: %d %s", w.Code, w.Body)
	}
	_, seed := shown(t, w)
	if c := u.sonasCode(); c.Failures != 0 || c.Wait != 0 {
		t.Fatalf("a right setup code did not start the count anew: %+v", c)
	}
	for i := range 5 {
		w := u.finish(sonaAt, u.wrongCode(seed))
		if want := http.StatusUnauthorized; i == 4 {
			if w.Code != http.StatusTooManyRequests {
				t.Fatalf("the fifth wrong first code: %d %s", w.Code, w.Body)
			}
		} else if w.Code != want {
			t.Fatalf("wrong first code %d: %d %s", i+1, w.Code, w.Body)
		}
	}
	toldAs(t, u.audit()[0], notice.PersonClosed)
	toldAs(t, u.audit()[1], 0)
	shows(t, "closed while the key waits", u.page(sonaAt), "<h1>Try again at", `data-setup="key"`, `aria-label="Digit 1" disabled`,
		"Finish at <time")
	if w := u.finish(sonaAt, factor.Code(seed, u.now)); w.Code != http.StatusTooManyRequests {
		t.Fatalf("the right first code while closed: %d %s", w.Code, w.Body)
	}
	u.now = u.now.Add(15 * time.Minute)
	if w := u.finish(sonaAt, factor.Code(seed, u.now)); w.Code != http.StatusConflict || said(t, w).Say != sayShownGone {
		t.Fatalf("a key past its ten minutes: %d %s", w.Code, w.Body)
	}
	shows(t, "the key gone", u.page(sonaAt), "<h1>Ask your admin for your code</h1>")
	if len(u.unlocks()) != 0 || u.sonasCode().Set != 0 {
		t.Fatal("a key past its time was set up")
	}
}

// TestSetupRefusesMalformedRequestsUnreadAndUncounted: anything but one
// JSON object holding one setup code of ten letters, or one first code of
// six digits, is refused before it is tried.
func TestSetupRefusesMalformedRequestsUnreadAndUncounted(t *testing.T) {
	u := newUnlockLab(t)
	setup := u.makeSetup()
	records, before := len(u.audit()), u.sonasCode()
	for path, bodies := range map[string][]string{
		"/api/setup": {``, `null`, `[]`, `{}`, `{"setup":null}`, `{"setup":["` + setup + `"]}`, `{"setup":"ABCDE"}`,
			`{"setup":"ABCDE FGHJKL"}`, `{"setup":"ABCDE_FGHJK"}`, `{"setup":"ABCDE FGHJ0"}`, `{"setup":"ABCDE FGHJI"}`,
			`{"setup":"` + strings.Repeat("A", 21) + `"}`, `{"setup":"` + strings.Repeat(" ", 20) + `ABCDEFGHJK"}`,
			`{"setup":"ＡＢＣＤＥ ＦＧＨＪＫ"}`, `{"Setup":"` + setup + `"}`, `{"setup":"` + setup + `","setup":"` + setup + `"}`,
			`{"setup":"` + setup + `","person":"` + u.nigar.ID + `"}`, `{"code":"123456"}`, `{"setup":"` + setup + `"} {}`},
		"/api/setup/finish": {``, `null`, `{}`, `{"code":123456}`, `{"code":"12345"}`, `{"code":"1234567"}`, `{"code":"12 456"}`,
			`{"code":"١٢٣٤٥٦"}`, `{"Code":"123456"}`, `{"code":"123456","code":"123456"}`, `{"code":"123456","device":"` + u.his.ID + `"}`,
			`{"setup":"` + setup + `"}`},
	} {
		for _, body := range bodies {
			w := u.on(call{method: "POST", path: path, from: sonaAt, body: body})
			if w.Code != http.StatusBadRequest {
				t.Fatalf("%s %q: %d %s", path, body, w.Code, w.Body)
			}
		}
	}
	if len(u.audit()) != records || len(u.netd.took()) != 0 || u.sonasCode() != before {
		t.Fatal("a malformed request was tried, counted or recorded")
	}
	if w := u.setup(sonaAt, setup); w.Code != http.StatusOK {
		t.Fatalf("the right setup code after: %d %s", w.Code, w.Body)
	}
}

// TestASetupCodeWorksOnlyOnThePersonsOwnDevice: a setup code is tried only
// for the person whose device it is typed on. Typed on another person's
// device it is no code of theirs and is left as it was; on a device no one
// holds, one borte-netd holds under another key, or one given to someone
// else meanwhile, it is not tried, and nothing is written.
func TestASetupCodeWorksOnlyOnThePersonsOwnDevice(t *testing.T) {
	u := newUnlockLab(t)
	setup := u.makeSetup()
	before := u.sonasCode()
	if w := u.setup(hisAt, setup); w.Code != http.StatusConflict || said(t, w).Say != sayHasCode {
		t.Fatalf("on Rauf's phone, who has a code: %d %s", w.Code, w.Body)
	}
	if w := u.setup(laleAt, setup); w.Code != http.StatusConflict || said(t, w).Say != sayNoSetup {
		t.Fatalf("on Lale's phone, who has no setup code: %d %s", w.Code, w.Body)
	}
	if u.sonasCode() != before {
		t.Fatalf("a setup code typed on another person's device changed it: %+v", u.sonasCode())
	}
	records := len(u.audit())
	for label, at := range map[string]netip.Addr{"no one's": freeAt, "no device": netip.MustParseAddr("10.77.0.99")} {
		if w := u.setup(at, setup); w.Code != http.StatusForbidden || said(t, w).Say != sayNoOnes {
			t.Fatalf("%s: %d %s", label, w.Code, w.Body)
		}
	}
	i := slices.IndexFunc(u.peers, func(p netwire.PeerInfo) bool { return p.Addr == sonaAt })
	held := u.peers[i]
	u.peers[i].Key = [32]byte{9, 9}
	if w := u.setup(sonaAt, setup); w.Code != http.StatusForbidden {
		t.Fatalf("another key at the last read: %d %s", w.Code, w.Body)
	}
	u.peers[i] = held
	u.meanwhile = func() {
		if err := u.db.Update(func(tx *bolt.Tx) error {
			if _, err := people.Remove(tx, u.sona.ID); err != nil {
				return err
			}
			_, _, err := people.Assign(tx, u.tabs.ID, u.rauf.ID, "Tablet")
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	if w := u.setup(sonaAt, setup); w.Code != http.StatusForbidden || said(t, w).Say != sayNoOnes {
		t.Fatalf("a device that changed hands: %d %s", w.Code, w.Body)
	}
	if u.meanwhile != nil {
		t.Fatal("the device never changed hands")
	}
	if len(u.audit()) != records || len(u.netd.took()) != 0 || u.codeState(u.rauf).Failures != 0 {
		t.Fatal("a setup code was tried on a device that is no one's here")
	}
}

// wrongCode is a code the key gives at no step near now.
func (u *unlockLab) wrongCode(seed factor.Seed) string {
	for i := 0; ; i++ {
		c := fmt.Sprintf("%06d", i)
		taken := false
		for _, d := range []time.Duration{-1, 0, 1} {
			taken = taken || factor.Code(seed, u.now.Add(d*factor.Step*time.Second)) == c
		}
		if !taken {
			return c
		}
	}
}
