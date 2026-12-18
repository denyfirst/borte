package pages

import (
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/audit"
	"github.com/denyfirst/borte/internal/factor"
	"github.com/denyfirst/borte/internal/netwire"
	"github.com/denyfirst/borte/internal/people"
	"github.com/denyfirst/borte/internal/places"
)

// leylasLaptop makes Leyla's admin device the laptop of a person, Leyla, in
// Ops, which opens Git with a code for four hours at a time. It returns
// the device's ID.
func (l *lab) leylasLaptop() string {
	l.t.Helper()
	leyla, _ := l.adminDevices()
	if err := l.db.Update(func(tx *bolt.Tx) error {
		w, err := places.ParseWhere("10.20.1.0/24:22")
		if err != nil {
			return err
		}
		git, err := places.Add(tx, l.ceiling, "Git", w, places.Guess(w), l.now)
		if err != nil {
			return err
		}
		ops, err := people.AddGroup(tx, people.Opening{Name: "Ops", Places: []string{git.ID}, AlwaysOpen: []string{}, Window: 4 * time.Hour}, l.now)
		if err != nil {
			return err
		}
		p, err := people.Add(tx, people.Details{Name: "Leyla", Groups: []string{ops.ID}}, l.now)
		if err != nil {
			return err
		}
		_, _, err = people.Assign(tx, leyla, p.ID, "Laptop")
		return err
	}); err != nil {
		l.t.Fatal(err)
	}
	return leyla
}

// unlocked says what borte-netd was asked to unlock since the last call.
func (l *lab) unlocked() []netwire.Request {
	var out []netwire.Request
	for _, r := range l.netd.took() {
		if r.Verb == netwire.Unlock {
			out = append(out, r)
		}
	}
	return out
}

// TestTheMenuSaysTheAdminsOwnWindowAndUnlocksItAgain: an admin whose device
// is a person's, and reaches a place that needs their code, sees at the
// menu's foot until when their places are open, or that they are locked.
// A code typed in its dialog opens that device, and only it, for its
// person's window from now: the code counts as a fresh code, a wrong one
// opens nothing, and one used once is refused (ADR 0010).
func TestTheMenuSaysTheAdminsOwnWindowAndUnlocksItAgain(t *testing.T) {
	l := newLab(t)
	laptop := l.leylasLaptop()
	l.netd.took()
	token, csrf := l.signIn("Leyla Aliyeva", leylaAt)
	if got := l.unlocked(); len(got) != 1 {
		t.Fatalf("signing in unlocked %+v", got)
	}
	opened := l.now.Add(4 * time.Hour)
	page := l.page(token, "/people")
	holds(t, page, `<button class="me-open" type="button" data-unlock-own title="Unlock again with a code"><svg class="icon" aria-hidden="true"><use href="/assets/icons.svg#i-unlock"/></svg>Places open until <time datetime="`+opened.UTC().Format(time.RFC3339)+`" data-local="soon">`+opened.UTC().Format("15:04")+` UTC</time></button>`,
		`<div class="scrim" data-dialog="unlock-own" hidden>`, `<h2 id="unlock-own-title">Unlock again</h2>`,
		`opens your places on this device for up to 4 hours from now, in place of the window open now. Signing out leaves them open.</p>`)

	// Locked, the menu says so, and the dialog unlocks.
	if res := l.change(token, csrf, "/api/devices/lock", `{"id":"`+laptop+`"}`); res.Code != http.StatusOK {
		t.Fatal(res.Code, res.Body)
	}
	page = l.page(token, "/devices")
	holds(t, page, `<button class="me-open locked" type="button" data-unlock-own title="Unlock with a code"><svg class="icon" aria-hidden="true"><use href="/assets/icons.svg#i-lock"/></svg>Places locked</button>`,
		`<h2 id="unlock-own-title">Unlock your places</h2>`, `for up to 4 hours from now. Signing out leaves them open.</p>`)
	l.netd.took()

	// A wrong code opens nothing, and counts. The sign-in's code no longer
	// counts as fresh by then.
	l.now = l.now.Add(11 * time.Minute)
	records := len(l.all())
	if res := l.change(token, csrf, "/api/unlock", `{"code":"`+l.wrong("Leyla Aliyeva")+`"}`); res.Code != http.StatusUnauthorized {
		t.Fatal(res.Code, res.Body)
	}
	if got := l.unlocked(); len(got) != 0 {
		t.Fatalf("a wrong code unlocked %+v", got)
	}
	if all := l.audit(); len(l.all()) != records+1 || all[0].Action != "fresh-code" || all[0].Outcome != audit.Refused {
		t.Fatalf("a wrong code was not counted: %+v", all[0])
	}

	// The right code opens Ops's four hours from now on Leyla's own device
	// alone, and makes the session fresh.
	code := l.code("Leyla Aliyeva")
	res := l.change(token, csrf, "/api/unlock", `{"code":"`+code+`"}`)
	if res.Code != http.StatusOK || said(t, res).FreshUntil != l.now.Add(10*time.Minute).Unix() {
		t.Fatal(res.Code, res.Body)
	}
	got := l.unlocked()
	if len(got) != 1 || got[0].Key != [32]byte{1, 9} || got[0].Addr != leylaAt || got[0].Until != l.now.Add(4*time.Hour).Unix() {
		t.Fatalf("unlocked %+v", got)
	}
	all := l.audit()
	if all[0].Action != "unlock" || all[0].Actor != "Leyla Aliyeva" || all[0].Device != leylaAt ||
		all[0].Say != "Leyla Aliyeva unlocked Laptop (10.77.0.10, Leyla's) by typing a code on the admin pages, until "+l.now.Add(4*time.Hour).UTC().Format("2 Jan 2006 15:04 UTC")+"." ||
		all[1].Action != "fresh-code" || all[1].Outcome != audit.Done || all[1].Say != "Leyla Aliyeva typed a fresh code." {
		t.Fatalf("%+v\n%+v", all[0], all[1])
	}
	holds(t, l.page(token, "/"), `Places open until <time datetime="`+l.now.Add(4*time.Hour).UTC().Format(time.RFC3339)+`"`)
	holds(t, l.page(token, "/people"), `data-fresh-until="`+strconv.FormatInt(l.now.Add(10*time.Minute).Unix(), 10)+`"`)

	// The same code again is refused, and opens nothing.
	if res := l.change(token, csrf, "/api/unlock", `{"code":"`+code+`"}`); res.Code != http.StatusUnauthorized {
		t.Fatal(res.Code, res.Body)
	}
	if got := l.unlocked(); len(got) != 0 {
		t.Fatalf("a code used once unlocked %+v", got)
	}
}

// TestUnlockingAgainRefusesWhatCannotBeUnlocked: an admin whose device has
// nothing to unlock sees nothing of it, and is refused before their code is
// tried, so it is not used up. A request that is not one exact code is
// refused unread. borte-netd down or refusing opens nothing.
func TestUnlockingAgainRefusesWhatCannotBeUnlocked(t *testing.T) {
	l := newLab(t)
	l.leylasLaptop()
	kamal, kamalCSRF := l.signIn("Kamal", kamalAt)
	l.now = l.now.Add(factor.Step * time.Second)
	page := l.do(call{method: "GET", path: "/people", from: kamalAt, cookie: kamal}).Body.String()
	if strings.Contains(page, "data-unlock-own") || strings.Contains(page, "unlock-own") {
		t.Fatal("an admin with nothing to unlock is offered to unlock")
	}
	records := len(l.all())
	code := l.code("Kamal")
	w := l.do(call{method: "POST", path: "/api/unlock", from: kamalAt, cookie: kamal, body: `{"code":"` + code + `"}`, header: map[string]string{CSRFHeader: kamalCSRF}})
	if w.Code != http.StatusConflict || said(t, w).Say != sayNothingToUnlock || len(l.all()) != records {
		t.Fatal(w.Code, w.Body)
	}
	// The code was not tried, so it still makes the session fresh.
	if w := l.do(call{method: "POST", path: "/api/fresh", from: kamalAt, cookie: kamal, body: `{"code":"` + code + `"}`, header: map[string]string{CSRFHeader: kamalCSRF}}); w.Code != http.StatusOK {
		t.Fatal(w.Code, w.Body)
	}

	token, csrf := l.signIn("Leyla Aliyeva", leylaAt)
	l.netd.took()

	// Leyla's address held by a device with another key is not hers: there
	// is nothing to show or unlock.
	other := newLab(t)
	other.enrol(netwire.PeerInfo{Key: [32]byte{7, 7}, Addr: leylaAt})
	if err := other.db.Update(func(tx *bolt.Tx) error {
		w, err := places.ParseWhere("10.20.1.0/24:22")
		if err != nil {
			return err
		}
		git, err := places.Add(tx, other.ceiling, "Git", w, places.Guess(w), other.now)
		if err != nil {
			return err
		}
		ops, err := people.AddGroup(tx, people.Opening{Name: "Ops", Places: []string{git.ID}, AlwaysOpen: []string{}, Window: 4 * time.Hour}, other.now)
		if err != nil {
			return err
		}
		p, err := people.Add(tx, people.Details{Name: "Leyla", Groups: []string{ops.ID}}, other.now)
		if err != nil {
			return err
		}
		_, _, err = people.Assign(tx, other.devices()[0].ID, p.ID, "Laptop")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	otherToken, otherCSRF := other.signIn("Leyla Aliyeva", leylaAt)
	other.now = other.now.Add(factor.Step * time.Second)
	if page := other.page(otherToken, "/people"); strings.Contains(page, "unlock-own") {
		t.Fatal("a device with another key at the admin's address is offered as theirs")
	}
	if res := other.change(otherToken, otherCSRF, "/api/unlock", `{"code":"`+other.code("Leyla Aliyeva")+`"}`); res.Code != http.StatusConflict {
		t.Fatal(res.Code, res.Body)
	}

	for _, body := range []string{``, `[]`, `{"code":123456}`, `{"code":["123456"]}`, `{"code":"1","code":"2"}`, `{"code":"123456","id":"x"}`, `{"Code":"123456"}`} {
		before, records := l.objects(), len(l.all())
		if res := l.change(token, csrf, "/api/unlock", body); res.Code != http.StatusBadRequest || said(t, res).Say != sayRead {
			t.Fatalf("%s: %d %s", body, res.Code, res.Body)
		}
		l.untouched(body, before, records)
	}
	if got := l.unlocked(); len(got) != 0 {
		t.Fatalf("unlocked %+v", got)
	}
	for _, c := range []struct {
		down   bool
		status netwire.Status
		code   int
		say    string
	}{
		{down: true, code: http.StatusServiceUnavailable, say: sayNetd},
		{status: netwire.Invalid, code: http.StatusBadGateway, say: sayNetdRefused},
	} {
		l.now = l.now.Add(factor.Step * time.Second)
		l.netd.mu.Lock()
		l.netd.down, l.netd.verbs = c.down, map[netwire.Verb]netwire.Status{netwire.Unlock: c.status}
		l.netd.mu.Unlock()
		if res := l.change(token, csrf, "/api/unlock", `{"code":"`+l.code("Leyla Aliyeva")+`"}`); res.Code != c.code || said(t, res).Say != c.say {
			t.Fatalf("%+v: %d %s", c, res.Code, res.Body)
		}
		if all := l.audit(); all[0].Action == "unlock" {
			t.Fatalf("%+v: an unlock borte-netd did not take was recorded", c)
		}
	}

	// Ops keeps Git always open: Leyla's device needs no code, so there is
	// nothing to show or unlock.
	l.netd.mu.Lock()
	l.netd.down, l.netd.verbs = false, nil
	l.netd.mu.Unlock()
	g, in := l.groups()[0], []string{}
	for _, p := range l.everyone() {
		if p.In(g.ID) {
			in = append(in, p.ID)
		}
	}
	if err := l.db.Update(func(tx *bolt.Tx) error {
		_, _, _, err := people.ChangeGroup(tx, g.ID, people.Opening{Name: g.Name, Places: g.Places, AlwaysOpen: g.Places, Window: g.Window, People: in})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if page := l.page(token, "/people"); strings.Contains(page, "unlock-own") {
		t.Fatal("a device that needs no code is offered to unlock")
	}
	l.now = l.now.Add(factor.Step * time.Second)
	if res := l.change(token, csrf, "/api/unlock", `{"code":"`+l.code("Leyla Aliyeva")+`"}`); res.Code != http.StatusConflict || said(t, res).Say != sayNothingToUnlock {
		t.Fatal(res.Code, res.Body)
	}
}
