package pages

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/denyfirst/borte/internal/audit"
	"github.com/denyfirst/borte/internal/netwire"
	"github.com/denyfirst/borte/internal/window"
)

// wholeRow is the Devices page's row of one device, with what follows
// its say, such as the ask to lock it.
func wholeRow(t *testing.T, page, id string) string {
	t.Helper()
	at := strings.Index(page, `<div class="list-row" data-row="`+id+`">`)
	if at < 0 {
		t.Fatalf("no row for %s", id)
	}
	row := page[at:]
	if end := strings.Index(row[1:], `<div class="list-row"`); end >= 0 {
		row = row[:end+1]
	}
	return row
}

// locked asks what borte-netd was asked to lock since the last call, one
// address a line.
func (l *lab) locked() string {
	var out []string
	for _, r := range l.netd.took() {
		if r.Verb == netwire.Lock {
			out = append(out, r.Addr.String())
		}
	}
	return strings.Join(out, "\n")
}

// TestTheDevicesPageSaysEachDevicesLockAndLocksOneNow: a person's device
// that reaches a place needing their code says whether it is locked, or
// open until when, as borte-netd says. One open asks before it locks, and
// says which connections end. Locking it needs no fresh code: borte-netd
// locks it, the audit log records it, and the page says Locked again. A
// device that needs no code says nothing of a lock.
func TestTheDevicesPageSaysEachDevicesLockAndLocksOneNow(t *testing.T) {
	l := newLab(t)
	w := newWorld(l)
	// Engineering opens Git with a code and Files always.
	l.keeps(w.token, w.csrf, "/api/groups/change", `{"id":"`+w.eng.ID+`","name":"Engineering","places":`+strs(w.git, w.files)+`,"open":`+strs(w.files)+`,"window":"10","people":`+strs(w.rauf.ID)+`}`)
	for _, d := range []struct{ id, person, name string }{{w.laptop.ID, w.rauf.ID, "Laptop"}, {w.phone.ID, w.rauf.ID, "Phone"}, {w.other.ID, w.aysel.ID, "Laptop"}} {
		if r := l.assign(w, d.id, d.person, d.name); r.StatusCode != http.StatusOK {
			t.Fatal(r.Status)
		}
	}
	lockedMark := `<span class="lockstate"><svg class="icon" aria-hidden="true"><use href="/assets/icons.svg#i-lock"/></svg>Locked</span>`
	page := l.page(w.token, "/devices")
	holds(t, wholeRow(t, page, w.laptop.ID), lockedMark)
	holds(t, wholeRow(t, page, w.phone.ID), lockedMark)
	if row := wholeRow(t, page, w.other.ID); strings.Contains(row, "lockstate") {
		t.Fatalf("Aysel reaches nothing, yet her device says a lock: %s", row)
	}
	if strings.Contains(page, "data-lock-row") || strings.Contains(page, "data-lock-ask") {
		t.Fatal("a locked device asks to lock")
	}

	// Rauf unlocks the laptop: it is open until its window ends.
	until, err := l.windows.Open(context.Background(), w.laptop.ID, window.Who{Name: "Rauf", From: w.laptop.Addr}, "typing their code", nil)
	if err != nil || !until.Equal(l.now.Add(10*time.Hour).Truncate(time.Second)) {
		t.Fatal(until, err)
	}
	l.netd.took()
	page = l.page(w.token, "/devices")
	laptop := wholeRow(t, page, w.laptop.ID)
	// The open state is only said; Lock now is a button of its own, first
	// in the row's actions, where an admin looks for what to do.
	holds(t, laptop, `<span class="lockstate open"><svg class="icon" aria-hidden="true"><use href="/assets/icons.svg#i-unlock"/></svg>Open until <time datetime="`+until.UTC().Format(time.RFC3339)+`" data-local="soon">`+until.UTC().Format("15:04")+` UTC</time></span>`,
		`<div class="row-act"><button class="btn small" type="button" data-lock-ask><svg class="icon" aria-hidden="true"><use href="/assets/icons.svg#i-lock"/></svg>Lock now</button><button class="btn secondary small" type="button" data-revoke="`+w.laptop.ID+`"`,
		`<div class="lock-ask" data-lock-row role="group" aria-label="Lock Rauf's Laptop now?" hidden>`,
		`<p>Lock Rauf&#39;s Laptop now? Its connections to Git end at once, until Rauf unlocks it again with a code.</p>`,
		`<button class="btn secondary small" type="button" data-lock-keep>Keep open</button>`,
		`<button class="btn small" type="button" data-lock-yes="`+w.laptop.ID+`">`)
	holds(t, wholeRow(t, page, w.phone.ID), lockedMark)

	// Locking it never waits for a fresh code.
	w = l.stale(w)
	records := len(l.audit())
	if res := l.change(w.token, w.csrf, "/api/devices/lock", `{"id":"`+w.laptop.ID+`"}`); res.Code != http.StatusOK {
		t.Fatal(res.Code, res.Body)
	}
	if got := l.locked(); got != "10.77.0.40" {
		t.Fatalf("borte-netd was asked to lock %q", got)
	}
	if rec := lastAudit(t, l); len(l.audit()) != records+1 || rec.Action != "lock" || rec.Outcome != audit.Done || rec.Actor != "Leyla Aliyeva" ||
		rec.Device != leylaAt || rec.Say != "Leyla Aliyeva locked Laptop (10.77.0.40, Rauf's)." {
		t.Fatalf("%+v", rec)
	}
	page = l.page(w.token, "/devices")
	holds(t, wholeRow(t, page, w.laptop.ID), lockedMark)
	if strings.Contains(page, "data-lock-row") {
		t.Fatal("a device locked now still asks to lock")
	}

	// Git always open: nothing needs a code, so no lock is said.
	if res := l.change(w.token, w.csrf, "/api/fresh", `{"code":"`+l.code("Leyla Aliyeva")+`"}`); res.Code != http.StatusOK {
		t.Fatal(res.Code, res.Body)
	}
	l.keeps(w.token, w.csrf, "/api/groups/change", `{"id":"`+w.eng.ID+`","name":"Engineering","places":`+strs(w.git)+`,"open":`+strs(w.git)+`,"window":"10","people":`+strs(w.rauf.ID)+`}`)
	if page := l.page(w.token, "/devices"); strings.Contains(page, "lockstate") {
		t.Fatal("a device that needs no code says a lock")
	}
}

// TestLockingADeviceRefusesWhatCannotBeLocked: a request that is not one
// exact device ID is refused unread, a device Borte does not keep is not
// found, and borte-netd down or refusing locks nothing and records
// nothing.
func TestLockingADeviceRefusesWhatCannotBeLocked(t *testing.T) {
	l := newLab(t)
	w := newWorld(l)
	if r := l.assign(w, w.laptop.ID, w.rauf.ID, "Laptop"); r.StatusCode != http.StatusOK {
		t.Fatal(r.Status)
	}
	l.netd.took()
	for _, body := range []string{``, `[]`, `{"id":1}`, `{"id":["` + w.laptop.ID + `"]}`, `{"id":"` + w.laptop.ID + `","id":"` + w.laptop.ID + `"}`,
		`{"id":"` + w.laptop.ID + `","person":"` + w.rauf.ID + `"}`, `{"ID":"` + w.laptop.ID + `"}`, `{"id":"` + w.laptop.ID + `"} {}`} {
		before, records := l.objects(), len(l.all())
		if res := l.change(w.token, w.csrf, "/api/devices/lock", body); res.Code != http.StatusBadRequest || said(t, res).Say != sayRead {
			t.Fatalf("%s: %d %s", body, res.Code, res.Body)
		}
		l.untouched(body, before, records)
	}
	for _, id := range []string{"", w.rauf.ID, w.eng.ID, w.git, strings.Repeat("ab", 16), "../" + w.laptop.ID} {
		records := len(l.all())
		if res := l.change(w.token, w.csrf, "/api/devices/lock", `{"id":"`+id+`"}`); res.Code != http.StatusNotFound || said(t, res).Say != sayDeviceGone {
			t.Fatalf("%q: %d %s", id, res.Code, res.Body)
		}
		if len(l.all()) != records {
			t.Fatalf("%q: recorded", id)
		}
	}
	if got := l.locked(); got != "" {
		t.Fatalf("borte-netd was asked to lock %q", got)
	}
	for _, c := range []struct {
		down   bool
		status netwire.Status
		code   int
		say    string
	}{
		{down: true, code: http.StatusServiceUnavailable, say: sayNetd},
		{status: netwire.Invalid, code: http.StatusBadGateway, say: sayNetdRefused},
		{status: netwire.NotFound, code: http.StatusNotFound, say: sayDeviceGone},
	} {
		l.netd.mu.Lock()
		l.netd.down, l.netd.verbs = c.down, map[netwire.Verb]netwire.Status{netwire.Lock: c.status}
		l.netd.mu.Unlock()
		records := len(l.all())
		if res := l.change(w.token, w.csrf, "/api/devices/lock", `{"id":"`+w.laptop.ID+`"}`); res.Code != c.code || said(t, res).Say != c.say {
			t.Fatalf("%+v: %d %s", c, res.Code, res.Body)
		}
		if len(l.all()) != records {
			t.Fatalf("%+v: recorded", c)
		}
	}
}
