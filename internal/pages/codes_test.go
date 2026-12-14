package pages

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/factor"
	"github.com/denyfirst/borte/internal/netwire"
	"github.com/denyfirst/borte/internal/unlock"
	"github.com/denyfirst/borte/internal/window"
)

// giveCode sets up a person's code in Leyla's dialog, then types wrong codes
// on one of their devices: the fifth in a row closes their unlocking. It
// returns the person's key.
func (l *lab) giveCode(person, device string, wrong int) factor.Seed {
	l.t.Helper()
	var seed factor.Seed
	leyla := l.record("Leyla Aliyeva").ID
	if err := l.db.Update(func(tx *bolt.Tx) error {
		var err error
		if seed, err = unlock.ShowInPerson(tx, l.keys, person, leyla, l.now); err != nil {
			return err
		}
		if err := unlock.FinishInPerson(tx, l.keys, person, leyla, factor.Code(seed, l.now), l.now); err != nil {
			return err
		}
		bad := badCode(seed, l)
		for range wrong {
			if _, err := unlock.Prove(tx, l.keys, person, device, bad, l.now); err != nil && !errors.Is(err, unlock.ErrWait) {
				return err
			}
		}
		return nil
	}); err != nil {
		l.t.Fatal(err)
	}
	return seed
}

// badCode is a code the key does not give near the lab's time.
func badCode(seed factor.Seed, l *lab) string {
	for _, c := range []string{"000000", "111111", "222222", "333333"} {
		if _, ok := factor.Check(seed, c, l.now, 0); !ok {
			return c
		}
	}
	l.t.Fatal("every code checks")
	return ""
}

// codeOfPerson reads a person's code as the store keeps it.
func (l *lab) codeOfPerson(person string) unlock.Code {
	l.t.Helper()
	var c unlock.Code
	if err := l.db.View(func(tx *bolt.Tx) error { var err error; c, err = unlock.Of(tx, person); return err }); err != nil {
		l.t.Fatal(err)
	}
	return c
}

// proveOn types a code for a person on one of their devices, as the unlock
// page would, and keeps what it counts.
func (l *lab) proveOn(person, device, code string) (unlock.Attempt, error) {
	l.t.Helper()
	var at unlock.Attempt
	var proved error
	if err := l.db.Update(func(tx *bolt.Tx) error {
		at, proved = unlock.Prove(tx, l.keys, person, device, code, l.now)
		if proved != nil && !errors.Is(proved, unlock.ErrWait) && !errors.Is(proved, unlock.ErrNoCode) {
			return proved
		}
		return nil
	}); err != nil {
		l.t.Fatal(err)
	}
	return at, proved
}

// codeCell is a person's Code cell on the People page, with the template
// its dialog shows.
func codeCell(t *testing.T, page, name string) string {
	t.Helper()
	at := strings.Index(page, `<span class="cell-title">`+name+`</span>`)
	if at < 0 {
		t.Fatalf("no row for %s", name)
	}
	row := page[at:]
	start := strings.Index(row, `<div><span class="label">Code</span>`)
	end := strings.Index(row, `<div><span class="label">Access ends</span>`)
	if start < 0 || end < start {
		t.Fatalf("no Code cell for %s", name)
	}
	return row[start:end]
}

// TestThePeoplePageSaysEachPersonsCode: the Code column says whether each
// person's code is set, not set, waiting for its setup, or closed after
// wrong codes, and "Not needed" for someone none of whose places needs one.
// Each opens a dialog that says when the code was set up and last used, a
// wait and what closed it, and offers to lock the devices that are open and
// to reset the code (ADR 0010). Nothing in it is secret.
func TestThePeoplePageSaysEachPersonsCode(t *testing.T) {
	l := newLab(t)
	w := newWorld(l)
	button := func(state, reset, lock string) string {
		setup := "1"
		if reset == "Reset code" {
			setup = ""
		}
		return `<button class="code-edit" type="button" data-code-person="` + w.rauf.ID + `" data-name="Rauf" data-reset="` + reset + `" data-lock="` + lock + `" data-setup="` + setup + `" aria-label="Rauf's code">` + state + `</button><template data-code-of="` + w.rauf.ID + `">`
	}
	icon := func(name string) string {
		return `<svg class="icon small" aria-hidden="true"><use href="/assets/icons.svg#` + name + `"/></svg>`
	}
	cell := func(who string) string { return codeCell(t, l.page(w.token, "/people"), who) }

	// Rauf's group opens Git with a code; Aysel is in no group.
	holds(t, cell("Rauf"), button(`<span class="chip none">Not set</span>`, "", ""), `<div class="code-facts"><p class="check">`+icon("i-key")+`<span>No code yet</span></p></div></template>`)
	if c := cell("Aysel"); c != `<div><span class="label">Code</span><span class="faint" title="None of their groups' places needs a code">Not needed</span></div>
              ` {
		t.Fatalf("%q", c)
	}

	// A setup code waits.
	if err := l.db.Update(func(tx *bolt.Tx) error { _, _, err := unlock.MakeSetup(tx, l.keys, w.rauf.ID, l.now); return err }); err != nil {
		t.Fatal(err)
	}
	until := l.now.Add(unlock.SetupLife)
	holds(t, cell("Rauf"), button(`<span class="chip">`+icon("i-clock")+`Waiting for setup</span>`, "End setup code", ""),
		`<p class="check">`+icon("i-clock")+`<span>A setup code waits for them, good until <time datetime="`+until.UTC().Format(time.RFC3339)+`" data-local="short">`+when(until)+`</time></span></p></div></template>`)
	if r := l.change(w.token, w.csrf, "/api/people/code/reset", `{"id":"`+w.rauf.ID+`"}`); r.Code != http.StatusOK {
		t.Fatal(r.Code, r.Body)
	}

	// Set up in person, on Rauf's laptop.
	if r := l.assign(w, w.laptop.ID, w.rauf.ID, "Laptop"); r.StatusCode != http.StatusOK {
		t.Fatal(r.Status)
	}
	seed := l.giveCode(w.rauf.ID, w.laptop.ID, 0)
	set := l.now
	setUp := `<p class="check ok">` + icon("i-check") + `<span>Set up on <time datetime="` + set.UTC().Format(time.RFC3339) + `" data-local="date">` + set.UTC().Format("2 January 2006") + `</time>, in person</span></p>`
	holds(t, cell("Rauf"), button(`<span class="chip ok">`+icon("i-key")+`Set</span>`, "Reset code", ""),
		setUp+`<p class="check">`+icon("i-lock")+`<span>Not used to unlock yet</span></p></div></template>`)

	// Unlocked on the laptop: the dialog says when, and offers to lock it.
	l.now = l.now.Add(factor.Step * time.Second)
	if at, err := l.proveOn(w.rauf.ID, w.laptop.ID, factor.Code(seed, l.now)); err != nil || !at.OK {
		t.Fatal(at, err)
	}
	if _, err := l.windows.Open(context.Background(), w.laptop.ID, window.Who{Name: "Rauf", From: w.laptop.Addr}, "a code", nil); err != nil {
		t.Fatal(err)
	}
	holds(t, cell("Rauf"), button(`<span class="chip ok">`+icon("i-key")+`Set</span>`, "Reset code", "Lock their device"),
		setUp+`<p class="check">`+icon("i-unlock")+`<span>Last unlocked <time datetime="`+l.now.UTC().Format(time.RFC3339)+`" data-local="at">`+when(l.now)+`</time>, on Laptop</span></p></div></template>`)
	if r := l.assign(w, w.phone.ID, w.rauf.ID, "Phone"); r.StatusCode != http.StatusOK {
		t.Fatal(r.Status)
	}
	holds(t, cell("Rauf"), `data-lock="Lock both devices"`)
	if r := l.assign(w, w.other.ID, w.rauf.ID, "Tablet"); r.StatusCode != http.StatusOK {
		t.Fatal(r.Status)
	}
	holds(t, cell("Rauf"), `data-lock="Lock all 3 devices"`)

	// Five wrong codes in a row, the last from the phone, close unlocking.
	bad := badCode(seed, l)
	for i := range 5 {
		device := w.laptop.ID
		if i == 4 {
			device = w.phone.ID
		}
		if _, err := l.proveOn(w.rauf.ID, device, bad); err != nil {
			t.Fatal(err)
		}
	}
	closed := l.now.Add(15 * time.Minute)
	holds(t, cell("Rauf"), button(`<span class="chip warn">`+icon("i-clock")+`Closed until <time datetime="`+closed.UTC().Format(time.RFC3339)+`" data-local="soon">`+closed.UTC().Format("15:04 UTC")+`</time></span>`, "Reset code", "Lock all 3 devices"),
		setUp, `<div class="banner warn"><svg class="icon" aria-hidden="true"><use href="/assets/icons.svg#i-clock"/></svg><p><strong>Closed until <time datetime="`+closed.UTC().Format(time.RFC3339)+`" data-local="soon">`+closed.UTC().Format("15:04 UTC")+`</time>.</strong> Five wrong codes in a row, the last from Phone.</p><button class="btn secondary small" type="button" data-code-try>Let them try now</button></div></template>`)

	// The page holds no code, key or setup code, and the dialogs are there.
	page := l.page(w.token, "/people")
	for _, secret := range []string{factor.Code(seed, l.now), bad} {
		if strings.Contains(page, `"`+secret+`"`) || strings.Contains(page, ">"+secret+"<") {
			t.Fatalf("the page holds %s", secret)
		}
	}
	holds(t, page, `<div class="scrim" data-dialog="code" hidden>`, `<h2 id="code-title"><span data-name></span>'s code</h2>`,
		`<div class="scrim" data-dialog="code-reset" hidden>`, `data-reset="Reset {name}'s code?" data-end="End {name}'s setup code?"`)
}

// TestCodeSentencesSayWhatTheyCount: wrong codes are said in words up to
// ten, and a device that is gone is not named.
func TestCodeSentencesSayWhatTheyCount(t *testing.T) {
	for _, c := range []struct {
		n      int
		device string
		want   string
	}{
		{5, "Phone", "Five wrong codes in a row, the last from Phone."},
		{1, "", "One wrong code in a row."},
		{10, "Laptop", "Ten wrong codes in a row, the last from Laptop."},
		{11, "", "11 wrong codes in a row."},
	} {
		if got := wrongInRow(c.n, c.device); got != c.want {
			t.Errorf("%d %q: %q", c.n, c.device, got)
		}
	}
}

// TestEndingAWaitNeedsAFreshCodeAndRecordsIt: "Let them try now" asks for a
// fresh code, since a wait is what stands between a held device and
// guessing. With one it ends the wait and the count of wrong codes, and the
// audit log says so; the person's next code works. With no wait it is
// refused, and nothing is recorded.
func TestEndingAWaitNeedsAFreshCodeAndRecordsIt(t *testing.T) {
	l := newLab(t)
	w := newWorld(l)
	if r := l.assign(w, w.laptop.ID, w.rauf.ID, "Laptop"); r.StatusCode != http.StatusOK {
		t.Fatal(r.Status)
	}
	seed := l.giveCode(w.rauf.ID, w.laptop.ID, 5)
	wait := l.codeOfPerson(w.rauf.ID).Wait
	if wait != l.now.Add(15*time.Minute).Unix() {
		t.Fatalf("closed until %d", wait)
	}
	l.netd.took()
	body := `{"id":"` + w.rauf.ID + `"}`
	l.stale(w)
	l.refusedFresh(w, "/api/people/code/wait", body, "Letting someone try codes again needs a code from your authenticator app. Your last one was 11 minutes ago, and Borte asks again after ten.")
	if c := l.codeOfPerson(w.rauf.ID); c.Wait != wait || c.Failures != 5 {
		t.Fatalf("a stale session ended the wait: %+v", c)
	}
	// With a fresh code, the wait ends.
	if res := l.change(w.token, w.csrf, "/api/fresh", `{"code":"`+l.code("Leyla Aliyeva")+`"}`); res.Code != http.StatusOK {
		t.Fatal(res.Code, res.Body)
	}
	records := len(l.all())
	if res := l.change(w.token, w.csrf, "/api/people/code/wait", body); res.Code != http.StatusOK {
		t.Fatal(res.Code, res.Body)
	}
	if all := l.audit(); len(l.all()) != records+1 || all[0].Action != "code-wait" || all[0].Actor != "Leyla Aliyeva" || all[0].Device != leylaAt ||
		all[0].Say != "Leyla Aliyeva let Rauf try codes again, ending a wait until "+time.Unix(wait, 0).UTC().Format("2 Jan 2006 15:04 UTC")+"." {
		t.Fatalf("%+v", all[0])
	}
	if c := l.codeOfPerson(w.rauf.ID); c.Wait != 0 || c.Failures != 0 || c.Set == 0 {
		t.Fatalf("%+v", c)
	}
	l.now = l.now.Add(factor.Step * time.Second)
	if at, err := l.proveOn(w.rauf.ID, w.laptop.ID, factor.Code(seed, l.now)); err != nil || !at.OK {
		t.Fatalf("after the wait: %+v %v", at, err)
	}

	// No wait now: refused, and nothing written.
	before, records := l.objects(), len(l.all())
	if res := l.change(w.token, w.csrf, "/api/people/code/wait", body); res.Code != http.StatusConflict || said(t, res).Say != sayNoWait {
		t.Fatal(res.Code, res.Body)
	}
	l.untouched("no wait", before, records)
	// Nor is a wait that ended on its own.
	bad := badCode(seed, l)
	for range 5 {
		if _, err := l.proveOn(w.rauf.ID, w.laptop.ID, bad); err != nil {
			t.Fatal(err)
		}
	}
	if c := l.codeOfPerson(w.rauf.ID); c.Wait <= l.now.Unix() {
		t.Fatalf("not closed again: %+v", c)
	}
	l.now = l.now.Add(16 * time.Minute)
	w.token, w.csrf = l.signIn("Leyla Aliyeva", leylaAt)
	before, records = l.objects(), len(l.all())
	if res := l.change(w.token, w.csrf, "/api/people/code/wait", body); res.Code != http.StatusConflict || said(t, res).Say != sayNoWait {
		t.Fatal(res.Code, res.Body)
	}
	l.untouched("a wait over", before, records)
}

// TestResettingACodeLocksTheirDevicesAndRecordsIt: a reset narrows, so it
// asks for no fresh code. It removes the code, then locks every device the
// person holds, so a window open does not outlive it; the audit log says
// both. Their code no longer works. A setup code waiting ends the same way.
// With nothing to reset it is refused, and nothing is written. borte-netd
// down or refusing leaves the code reset, and the answer says the devices
// may still be open.
func TestResettingACodeLocksTheirDevicesAndRecordsIt(t *testing.T) {
	l := newLab(t)
	w := newWorld(l)
	for _, give := range []struct{ id, name string }{{w.laptop.ID, "Laptop"}, {w.phone.ID, "Phone"}} {
		if r := l.assign(w, give.id, w.rauf.ID, give.name); r.StatusCode != http.StatusOK {
			t.Fatal(r.Status)
		}
	}
	seed := l.giveCode(w.rauf.ID, w.laptop.ID, 0)
	if _, err := l.windows.Open(context.Background(), w.laptop.ID, window.Who{Name: "Rauf", From: w.laptop.Addr}, "a code", nil); err != nil {
		t.Fatal(err)
	}
	l.netd.took()
	body := `{"id":"` + w.rauf.ID + `"}`
	l.stale(w)
	records := len(l.all())
	if res := l.change(w.token, w.csrf, "/api/people/code/reset", body); res.Code != http.StatusOK {
		t.Fatal(res.Code, res.Body)
	}
	got := l.netd.took()
	if len(got) != 2 || got[0].Verb != netwire.Lock || got[0].Addr != w.laptop.Addr || got[1].Verb != netwire.Lock || got[1].Addr != w.phone.Addr {
		t.Fatalf("asked %+v", got)
	}
	all := l.audit()
	if len(l.all()) != records+3 || all[2].Action != "code-reset" || all[2].Say != "Leyla Aliyeva reset Rauf's code." || all[2].Device != leylaAt ||
		all[1].Say != "Leyla Aliyeva locked Laptop ("+w.laptop.Addr.String()+", Rauf's)." || all[0].Say != "Leyla Aliyeva locked Phone ("+w.phone.Addr.String()+", Rauf's)." {
		t.Fatalf("%+v\n%+v\n%+v", all[2], all[1], all[0])
	}
	if c := l.codeOfPerson(w.rauf.ID); c.Set != 0 {
		t.Fatalf("%+v", c)
	}
	l.now = l.now.Add(factor.Step * time.Second)
	if _, err := l.proveOn(w.rauf.ID, w.laptop.ID, factor.Code(seed, l.now)); !errors.Is(err, unlock.ErrNoCode) {
		t.Fatalf("the old code after a reset: %v", err)
	}

	// Nothing to reset.
	before, records := l.objects(), len(l.all())
	if res := l.change(w.token, w.csrf, "/api/people/code/reset", body); res.Code != http.StatusConflict || said(t, res).Say != sayNothingToReset {
		t.Fatal(res.Code, res.Body)
	}
	l.untouched("nothing to reset", before, records)
	if got := l.netd.took(); len(got) != 0 {
		t.Fatalf("asked %+v", got)
	}

	// A setup code waiting ends.
	if err := l.db.Update(func(tx *bolt.Tx) error { _, _, err := unlock.MakeSetup(tx, l.keys, w.rauf.ID, l.now); return err }); err != nil {
		t.Fatal(err)
	}
	if res := l.change(w.token, w.csrf, "/api/people/code/reset", body); res.Code != http.StatusOK {
		t.Fatal(res.Code, res.Body)
	}
	if all := l.audit(); all[2].Say != "Leyla Aliyeva ended Rauf's setup code." {
		t.Fatalf("%+v", all[2])
	}
	if c := l.codeOfPerson(w.rauf.ID); c.SetupUntil != 0 {
		t.Fatalf("%+v", c)
	}

	// borte-netd down or refusing: the code is reset all the same.
	for _, c := range []struct {
		down   bool
		status netwire.Status
		code   int
		say    string
	}{
		{down: true, code: http.StatusServiceUnavailable, say: sayResetUnreached},
		{status: netwire.Invalid, code: http.StatusBadGateway, say: sayResetRefused},
	} {
		l.giveCode(w.rauf.ID, w.laptop.ID, 0)
		l.netd.mu.Lock()
		l.netd.down, l.netd.verbs = c.down, map[netwire.Verb]netwire.Status{netwire.Lock: c.status}
		l.netd.mu.Unlock()
		if res := l.change(w.token, w.csrf, "/api/people/code/reset", body); res.Code != c.code || said(t, res).Say != c.say {
			t.Fatalf("%+v: %d %s", c, res.Code, res.Body)
		}
		if got := l.codeOfPerson(w.rauf.ID); got.Set != 0 {
			t.Fatalf("%+v: the code stayed", c)
		}
		if all := l.audit(); all[0].Action != "code-reset" {
			t.Fatalf("%+v: a lock borte-netd did not take was recorded: %+v", c, all[0])
		}
		l.netd.mu.Lock()
		l.netd.down, l.netd.verbs = false, nil
		l.netd.mu.Unlock()
	}
}

// TestLockingAPersonLocksEachDeviceTheyHold: "Lock both devices" asks for no
// fresh code, locks each device the person holds and no one else's, and
// records each. Someone with no device, or no one, is refused, and nothing
// is written; borte-netd down or refusing says their devices may still be
// open.
func TestLockingAPersonLocksEachDeviceTheyHold(t *testing.T) {
	l := newLab(t)
	w := newWorld(l)
	for _, give := range []struct{ id, person, name string }{{w.laptop.ID, w.rauf.ID, "Laptop"}, {w.phone.ID, w.rauf.ID, "Phone"}, {w.other.ID, w.aysel.ID, "Laptop"}} {
		if r := l.assign(w, give.id, give.person, give.name); r.StatusCode != http.StatusOK {
			t.Fatal(r.Status)
		}
	}
	l.netd.took()
	l.stale(w)
	records := len(l.all())
	if res := l.change(w.token, w.csrf, "/api/people/lock", `{"id":"`+w.rauf.ID+`"}`); res.Code != http.StatusOK {
		t.Fatal(res.Code, res.Body)
	}
	got := l.netd.took()
	if len(got) != 2 || got[0].Verb != netwire.Lock || got[0].Addr != w.laptop.Addr || got[1].Verb != netwire.Lock || got[1].Addr != w.phone.Addr {
		t.Fatalf("asked %+v", got)
	}
	if all := l.audit(); len(l.all()) != records+2 || all[1].Action != "lock" || all[1].Say != "Leyla Aliyeva locked Laptop ("+w.laptop.Addr.String()+", Rauf's)." ||
		all[0].Say != "Leyla Aliyeva locked Phone ("+w.phone.Addr.String()+", Rauf's)." {
		t.Fatalf("%+v\n%+v", all[1], all[0])
	}

	// Malformed, no one, and no device.
	for _, c := range []struct {
		body string
		code int
		say  string
	}{
		{``, http.StatusBadRequest, sayRead},
		{`{"id":"` + w.rauf.ID + `","person":"x"}`, http.StatusBadRequest, sayRead},
		{`{"id":["` + w.rauf.ID + `"]}`, http.StatusBadRequest, sayRead},
		{`{"id":"` + strings.Repeat("a", 32) + `"}`, http.StatusNotFound, sayPersonGone},
		{`{"id":"` + w.laptop.ID + `"}`, http.StatusNotFound, sayPersonGone},
	} {
		for _, path := range []string{"/api/people/lock", "/api/people/code/reset", "/api/people/code/wait"} {
			before, records := l.objects(), len(l.all())
			if path == "/api/people/code/wait" {
				l.change(w.token, w.csrf, "/api/fresh", `{"code":"`+l.code("Leyla Aliyeva")+`"}`)
				before, records = l.objects(), len(l.all())
			}
			if res := l.change(w.token, w.csrf, path, c.body); res.Code != c.code || said(t, res).Say != c.say {
				t.Fatalf("%s %s: %d %s", path, c.body, res.Code, res.Body)
			}
			l.untouched(path+" "+c.body, before, records)
			l.now = l.now.Add(factor.Step * time.Second)
		}
	}
	l.netd.mu.Lock()
	l.netd.verbs = nil
	l.netd.mu.Unlock()
	if res := l.change(w.token, w.csrf, "/api/people/lock", `{"id":"`+w.aysel.ID+`"}`); res.Code != http.StatusOK {
		t.Fatal(res.Code, res.Body)
	}
	l.keeps(w.token, w.csrf, "/api/people", `{"name":"Kamran"}`)
	var kamran string
	for _, p := range l.everyone() {
		if p.Name == "Kamran" {
			kamran = p.ID
		}
	}
	l.netd.took()
	before, records := l.objects(), len(l.all())
	if res := l.change(w.token, w.csrf, "/api/people/lock", `{"id":"`+kamran+`"}`); res.Code != http.StatusConflict || said(t, res).Say != sayHoldsNone {
		t.Fatal(res.Code, res.Body)
	}
	l.untouched("no device", before, records)

	for _, c := range []struct {
		down   bool
		status netwire.Status
		code   int
		say    string
	}{
		{down: true, code: http.StatusServiceUnavailable, say: sayLockUnreached},
		{status: netwire.Invalid, code: http.StatusBadGateway, say: sayLockRefused},
	} {
		l.netd.took()
		l.netd.mu.Lock()
		l.netd.down, l.netd.verbs = c.down, map[netwire.Verb]netwire.Status{netwire.Lock: c.status}
		l.netd.mu.Unlock()
		records := len(l.all())
		if res := l.change(w.token, w.csrf, "/api/people/lock", `{"id":"`+w.rauf.ID+`"}`); res.Code != c.code || said(t, res).Say != c.say {
			t.Fatalf("%+v: %d %s", c, res.Code, res.Body)
		}
		if len(l.all()) != records {
			t.Fatalf("%+v: a lock borte-netd did not take was recorded", c)
		}
	}
}
