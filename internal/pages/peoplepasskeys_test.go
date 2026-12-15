package pages

import (
	"context"
	"encoding/base64"
	"net/http"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/admins"
	"github.com/denyfirst/borte/internal/audit"
	"github.com/denyfirst/borte/internal/passkey"
	"github.com/denyfirst/borte/internal/passkey/passkeytest"
	"github.com/denyfirst/borte/internal/unlock"
	"github.com/denyfirst/borte/internal/window"
)

// givePasskey keeps a passkey for a person as the unlock page adds one,
// synced, and returns its ID.
func (l *lab) givePasskey(person, keyName string) []byte {
	l.t.Helper()
	return l.keepPasskey(passkey.Person(person), keyName)
}

// keepPasskey keeps a synced passkey for owner, as made for a challenge
// Borte gave, and returns its ID.
func (l *lab) keepPasskey(owner passkey.Owner, keyName string) []byte {
	l.t.Helper()
	return l.keepPasskeyOf(owner, keyName, passkeytest.New(labParty, passkey.ES256, true))
}

// keepPasskeyOf keeps a passkey auth makes for owner, and returns its ID.
func (l *lab) keepPasskeyOf(owner passkey.Owner, keyName string, auth *passkeytest.Authenticator) []byte {
	l.t.Helper()
	var id []byte
	if err := l.db.Update(func(tx *bolt.Tx) error {
		handle, err := passkey.Handle(tx, owner)
		if err != nil {
			return err
		}
		ch := []byte(strings.Repeat("c", passkey.ChallengeSize))
		k, err := passkey.CheckCreation(labParty, ch, auth.Create(ch, handle))
		if err != nil {
			return err
		}
		k.Name = keyName
		k, err = passkey.Add(tx, owner, k, l.now)
		id = k.ID
		return err
	}); err != nil {
		l.t.Fatal(err)
	}
	return id
}

// passkeysKept are a person's passkeys as the store keeps them.
func (l *lab) passkeysKept(person string) []passkey.Passkey {
	l.t.Helper()
	var out []passkey.Passkey
	if err := l.db.View(func(tx *bolt.Tx) (err error) { out, err = passkey.List(tx, passkey.Person(person)); return err }); err != nil {
		l.t.Fatal(err)
	}
	return out
}

// TestThePeoplePageSaysEachPersonsPasskeys: the Code column counts a
// person's passkeys beside their code, and their code dialog lists each,
// with how it is kept and when it was added and last used, says which one
// made their last unlock, and offers to remove each, asked first in its row
// (ADR 0011). Nothing on the page is a passkey's key or its owner's handle.
func TestThePeoplePageSaysEachPersonsPasskeys(t *testing.T) {
	l := newLab(t)
	w := newWorld(l)
	if r := l.assign(w, w.laptop.ID, w.rauf.ID, "Laptop"); r.StatusCode != http.StatusOK {
		t.Fatal(r.Status)
	}
	seed := l.giveCode(w.rauf.ID, w.laptop.ID, 0)
	cell := func() string {
		t.Helper()
		return codeCell(t, l.page(w.token, "/people"), "Rauf")
	}
	holds(t, cell(), `data-setup="" aria-label="Rauf's code">`)
	if c := cell(); strings.Contains(c, "chip-more") || strings.Contains(c, "Passkeys") || strings.Contains(c, "data-passkeys") {
		t.Fatalf("a person with no passkey: %s", c)
	}

	added := l.now
	one := l.givePasskey(w.rauf.ID, "Rauf's phone")
	holds(t, cell(), ` data-passkeys="1" aria-label="Rauf's code and 1 passkey">`,
		`Set<span class="chip-more" title="1 passkey"><svg class="icon" aria-hidden="true"><use href="/assets/icons.svg#i-passkey"/></svg>1</span></span></button>`,
		`<p class="unlock-label"><svg class="icon" aria-hidden="true"><use href="/assets/icons.svg#i-passkey"/></svg>Passkeys</p>`,
		`<span class="cell-title">Rauf&#39;s phone</span><span class="cell-sub">Synced · added <time datetime="`+iso(added)+`" data-local="on">`+added.UTC().Format("2 Jan 2006")+`</time></span></div><button class="btn secondary small" type="button" data-passkey-remove>Remove</button></li>`,
		`<li class="lock-ask" role="group" aria-label="Remove the passkey Rauf&#39;s phone?" data-passkey-ask="`+b64.EncodeToString(one)+`" hidden><p>Remove <strong>Rauf&#39;s phone</strong>? It stops unlocking at once. A window open now stays open until it ends or you lock it.</p>`,
		"Only they add a passkey, on the unlock page, from one of their own devices.")

	// A second one unlocks the laptop.
	l.now = l.now.Add(5 * time.Minute)
	addedTwo := l.now
	two := l.givePasskey(w.rauf.ID, "Work key")
	l.now = l.now.Add(5 * time.Minute)
	if err := l.db.Update(func(tx *bolt.Tx) error {
		_, err := unlock.ProvePasskey(tx, l.keys, w.rauf.ID, w.laptop.ID, l.now, func() error {
			return passkey.Used(tx, passkey.Person(w.rauf.ID), two, 0, l.now)
		})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	holds(t, cell(), ` data-passkeys="2" aria-label="Rauf's code and 2 passkeys">`, `title="2 passkeys"`,
		`data-local="at">`+when(l.now)+`</time>, on Laptop, with the passkey Work key</span></p>`,
		`<span class="cell-title">Work key</span><span class="cell-sub">Synced · added <time datetime="`+iso(addedTwo)+`" data-local="on">`,
		` · used <time datetime="`+iso(l.now)+`" data-local="on">`)
	// The code unlocks next: no passkey made it.
	l.now = l.now.Add(time.Minute)
	if err := l.db.Update(func(tx *bolt.Tx) error {
		_, err := unlock.ProvePasskey(tx, l.keys, w.rauf.ID, w.laptop.ID, l.now, func() error { return nil })
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if c := cell(); strings.Contains(c, "with the passkey") || !strings.Contains(c, "on Laptop</span>") {
		t.Fatalf("an unlock no passkey made: %s", c)
	}

	// Closed after wrong codes, the chip still counts them.
	for range admins.FreeWrong {
		l.proveOn(w.rauf.ID, w.laptop.ID, badCode(seed, l))
	}
	closed := l.now.Add(15 * time.Minute)
	holds(t, cell(), `Closed until <time datetime="`+iso(closed)+`" data-local="soon">`+closed.UTC().Format("15:04 UTC")+`</time><span class="chip-more" title="2 passkeys">`)
	page := l.page(w.token, "/people")
	for _, k := range l.passkeysKept(w.rauf.ID) {
		for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
			if strings.Contains(page, enc.EncodeToString(k.Key)) {
				t.Fatal("the page holds a passkey's key")
			}
		}
	}
	var handle []byte
	if err := l.db.View(func(tx *bolt.Tx) (err error) {
		handle, err = passkey.HandleOf(tx, passkey.Person(w.rauf.ID))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if strings.Contains(page, enc.EncodeToString(handle)) {
			t.Fatal("the page holds Rauf's handle")
		}
	}
}

// TestAnAdminRemovesAPersonsPasskey: an admin removes one of a person's
// passkeys from their code dialog, with no fresh code, since it only
// narrows; it is recorded, the person's other passkeys and their window
// stay, and the passkey unlocks nothing after. One gone already, or not
// that person's, is refused and changes nothing; a malformed request is
// refused unread.
func TestAnAdminRemovesAPersonsPasskey(t *testing.T) {
	l := newLab(t)
	w := newWorld(l)
	if r := l.assign(w, w.laptop.ID, w.rauf.ID, "Laptop"); r.StatusCode != http.StatusOK {
		t.Fatal(r.Status)
	}
	l.giveCode(w.rauf.ID, w.laptop.ID, 0)
	one := l.givePasskey(w.rauf.ID, "Rauf's phone")
	two := l.givePasskey(w.rauf.ID, "Work key")
	if _, err := l.windows.Open(context.Background(), w.laptop.ID, window.Who{Name: "Rauf", From: w.laptop.Addr}, "a passkey", nil); err != nil {
		t.Fatal(err)
	}
	l.netd.took()
	w = l.stale(w)
	body := func(person string, id []byte) string {
		return `{"id":"` + person + `","passkey":"` + b64.EncodeToString(id) + `"}`
	}
	if r := l.change(w.token, w.csrf, "/api/people/passkey/remove", body(w.rauf.ID, one)); r.Code != http.StatusOK {
		t.Fatalf("removing: %d %s", r.Code, r.Body)
	}
	if r := l.audit()[0]; r.Action != "passkey-remove" || r.Outcome != audit.Done || r.Actor != "Leyla Aliyeva" || r.Device != leylaAt ||
		r.Say != "Leyla Aliyeva removed Rauf's passkey Rauf's phone." {
		t.Fatalf("audit: %+v", r)
	}
	if k := l.passkeysKept(w.rauf.ID); len(k) != 1 || k[0].Name != "Work key" {
		t.Fatalf("left %+v", k)
	}
	if got := l.netd.took(); len(got) != 0 {
		t.Fatalf("removing a passkey asked borte-netd %+v", got)
	}
	if err := l.db.View(func(tx *bolt.Tx) error { _, err := passkey.Get(tx, passkey.Person(w.rauf.ID), one); return err }); err != passkey.ErrNotFound {
		t.Fatalf("the removed passkey: %v", err)
	}
	holds(t, codeCell(t, l.page(w.token, "/people"), "Rauf"), `aria-label="Rauf's code and 1 passkey"`)

	refused := map[string]struct {
		body string
		code int
		say  string
	}{
		"gone already":          {body(w.rauf.ID, one), http.StatusNotFound, sayTheirPasskeyGone},
		"another person's":      {body(w.aysel.ID, two), http.StatusNotFound, sayTheirPasskeyGone},
		"no such person":        {body(strings.Repeat("a", 32), two), http.StatusNotFound, sayPersonGone},
		"no passkey":            {`{"id":"` + w.rauf.ID + `"}`, http.StatusBadRequest, sayRead},
		"an empty passkey":      {`{"id":"` + w.rauf.ID + `","passkey":""}`, http.StatusBadRequest, sayRead},
		"padded":                {`{"id":"` + w.rauf.ID + `","passkey":"` + b64.EncodeToString(two) + `=="}`, http.StatusBadRequest, sayRead},
		"standard base64":       {`{"id":"` + w.rauf.ID + `","passkey":"+/+/"}`, http.StatusBadRequest, sayRead},
		"past the body's bound": {body(w.rauf.ID, make([]byte, passkey.IDMax+1)), http.StatusBadRequest, sayRead},
		"a number":              {`{"id":"` + w.rauf.ID + `","passkey":1}`, http.StatusBadRequest, sayRead},
		"another field":         {`{"id":"` + w.rauf.ID + `","passkey":"` + b64.EncodeToString(two) + `","all":"1"}`, http.StatusBadRequest, sayRead},
		"the passkey twice":     {`{"passkey":"x","id":"` + w.rauf.ID + `","passkey":"` + b64.EncodeToString(two) + `"}`, http.StatusBadRequest, sayRead},
		"not an object at all":  {`[]`, http.StatusBadRequest, sayRead},
	}
	for label, c := range refused {
		before, records := l.objects(), len(l.all())
		if r := l.change(w.token, w.csrf, "/api/people/passkey/remove", c.body); r.Code != c.code || said(t, r).Say != c.say {
			t.Errorf("%s: %d %s", label, r.Code, r.Body)
		}
		l.untouched(label, before, records)
	}
	if k := l.passkeysKept(w.rauf.ID); len(k) != 1 {
		t.Fatalf("left %+v", k)
	}
}

// TestResettingACodeRemovesThePasskeysAndSaysSo: the reset dialog says a
// person's passkeys go with their code before it happens, and the audit
// log names what went.
func TestResettingACodeRemovesThePasskeysAndSaysSo(t *testing.T) {
	l := newLab(t)
	w := newWorld(l)
	if r := l.assign(w, w.laptop.ID, w.rauf.ID, "Laptop"); r.StatusCode != http.StatusOK {
		t.Fatal(r.Status)
	}
	holds(t, l.page(w.token, "/people"), ` data-reset-passkeys="Their devices lock at once, and their passkeys are removed. They unlock again only with a new code, which you set up with them, and add passkeys again."`)
	reset := `{"id":"` + w.rauf.ID + `"}`
	for _, c := range []struct {
		keys []string
		say  string
	}{
		{[]string{"Rauf's phone"}, "Leyla Aliyeva reset Rauf's code, which removed their passkey Rauf's phone."},
		{[]string{"Rauf's phone", "Work key"}, "Leyla Aliyeva reset Rauf's code, which removed their 2 passkeys."},
		{nil, "Leyla Aliyeva reset Rauf's code."},
	} {
		l.giveCode(w.rauf.ID, w.laptop.ID, 0)
		for _, k := range c.keys {
			l.givePasskey(w.rauf.ID, k)
		}
		if r := l.change(w.token, w.csrf, "/api/people/code/reset", reset); r.Code != http.StatusOK {
			t.Fatal(r.Code, r.Body)
		}
		var said string
		for _, r := range l.audit() {
			if r.Action == "code-reset" {
				said = r.Say
				break
			}
		}
		if said != c.say || len(l.passkeysKept(w.rauf.ID)) != 0 {
			t.Fatalf("%q; left %d", said, len(l.passkeysKept(w.rauf.ID)))
		}
		l.now = l.now.Add(time.Minute)
	}
}
