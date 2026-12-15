package pages

import (
	"encoding/json"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/audit"
	"github.com/denyfirst/borte/internal/factor"
	"github.com/denyfirst/borte/internal/passkey"
	"github.com/denyfirst/borte/internal/passkey/passkeytest"
)

// ownBegin asks for a challenge to add a passkey of one's own, in the
// session token holds, from the device at from.
func (l *lab) ownBegin(token, csrf string, from netip.Addr) begun {
	l.t.Helper()
	w := l.do(call{method: "POST", path: "/api/passkeys/add/begin", from: from, cookie: token, body: `{}`, header: map[string]string{CSRFHeader: csrf}})
	var b begun
	b.status = w.Code
	if w.Code == http.StatusOK {
		if err := json.Unmarshal(w.Body.Bytes(), &b); err != nil {
			l.t.Fatal(err)
		}
		return b
	}
	b.say = said(l.t, w).Say
	return b
}

// ownCreation is a new passkey from auth, for a challenge given to the
// session token holds, as the gate page sends it.
func (l *lab) ownCreation(token, csrf string, from netip.Addr, auth *passkeytest.Authenticator, keyName string) string {
	l.t.Helper()
	b := l.ownBegin(token, csrf, from)
	if b.status != http.StatusOK {
		l.t.Fatalf("beginning to add: %d %s", b.status, b.say)
	}
	return creationBody(auth.Create(unb64(l.t, b.Challenge), unb64(l.t, b.Handle)), keyName)
}

// ownKept are an admin's passkeys as the store keeps them.
func (l *lab) ownKept(who string) []passkey.Passkey {
	l.t.Helper()
	var out []passkey.Passkey
	if err := l.db.View(func(tx *bolt.Tx) (err error) {
		out, err = passkey.List(tx, passkey.Admin(l.record(who).ID))
		return err
	}); err != nil {
		l.t.Fatal(err)
	}
	return out
}

// lastRecord is the audit log's newest record.
func (l *lab) lastRecord() audit.Record {
	l.t.Helper()
	all := l.audit()
	if len(all) == 0 {
		l.t.Fatal("the audit log is empty")
	}
	return all[0]
}

// TestAnAdminAddsAndRemovesTheirOwnPasskeys: an admin adds a passkey of
// their own from the gate page, for a challenge given to their session,
// which leaves out the ones they have; the audit log keeps who added which,
// and how it is kept. Their row counts it and their dialog lists it; other
// admins see how many they have, not which (ADR 0011). Nothing on a page is
// a passkey's key or its owner's handle.
func TestAnAdminAddsAndRemovesTheirOwnPasskeys(t *testing.T) {
	l := newLab(t)
	w := newWorld(l)
	page := l.page(w.token, "/gate")
	for _, s := range []string{
		`<button class="passkey-own" type="button" data-own-passkeys data-passkey-only hidden><svg class="icon" aria-hidden="true"><use href="/assets/icons.svg#i-passkey"/></svg>Add a passkey</button>`,
		`<div class="scrim" data-dialog="own-passkeys" hidden>`,
		`value="Leyla Aliyeva&#39;s passkey" data-passkey-name>`,
		`<p class="fresh"><svg class="icon" aria-hidden="true"><use href="/assets/icons.svg#i-lock"/></svg><span>Adding or removing one asks for a fresh code first.</span></p>`,
		`<div class="scrim" data-dialog="fresh" hidden>`,
	} {
		if !strings.Contains(page, s) {
			t.Errorf("the gate page lacks %q", s)
		}
	}
	if strings.Contains(page, `class="passkey-list"`) {
		t.Error("the dialog lists passkeys before there are any")
	}

	b := l.ownBegin(w.token, w.csrf, leylaAt)
	if b.status != http.StatusOK || b.User != "Leyla Aliyeva" || len(b.IDs) != 0 || len(unb64(t, b.Challenge)) != passkey.ChallengeSize {
		t.Fatalf("beginning: %+v", b)
	}
	auth := passkeytest.New(labParty, passkey.ES256, false)
	c := auth.Create(unb64(t, b.Challenge), unb64(t, b.Handle))
	if res := l.change(w.token, w.csrf, "/api/passkeys/add", creationBody(c, "Leyla's key")); res.Code != http.StatusOK {
		t.Fatalf("adding: %d %s", res.Code, res.Body)
	}
	kept := l.ownKept("Leyla Aliyeva")
	if len(kept) != 1 || kept[0].Name != "Leyla's key" || !slices.Equal(kept[0].ID, c.ID) || kept[0].Synced || kept[0].Added != l.now.Unix() {
		t.Fatalf("kept: %+v", kept)
	}
	if r := l.lastRecord(); r.Action != "passkey-add" || r.Outcome != audit.Done || r.Actor != "Leyla Aliyeva" || r.Device != leylaAt ||
		r.Say != "Leyla Aliyeva added a passkey of their own, Leyla's key: on one device only." {
		t.Fatalf("recorded: %+v", r)
	}

	// Her row counts it, and her dialog lists it with how it is kept.
	id := b64.EncodeToString(c.ID)
	page = l.page(w.token, "/gate")
	for _, s := range []string{
		`hidden><svg class="icon" aria-hidden="true"><use href="/assets/icons.svg#i-passkey"/></svg>1 passkey</button>`,
		`<span class="cell-title">Leyla&#39;s key</span><span class="cell-sub">This device only · added <time datetime="` + iso(l.now) + `" data-local="on">`,
		`not used yet</span>`,
		`<li class="lock-ask" role="group" aria-label="Remove the passkey Leyla&#39;s key?" data-passkey-ask="` + id + `" hidden>`,
	} {
		if !strings.Contains(page, s) {
			t.Errorf("Leyla's gate page lacks %q", s)
		}
	}
	// Kamal sees how many she has, and not which.
	kamal, _ := l.signIn("Kamal", kamalAt)
	res := l.do(call{method: "GET", path: "/gate", from: kamalAt, cookie: kamal})
	if res.Code != http.StatusOK {
		t.Fatalf("Kamal's gate page: %d", res.Code)
	}
	theirs := res.Body.String()
	if !strings.Contains(theirs, `<span class="passkey-count" title="Leyla Aliyeva has 1 passkey"><svg class="icon" aria-hidden="true"><use href="/assets/icons.svg#i-passkey"/></svg>1 passkey</span>`) {
		t.Errorf("Kamal's gate page does not count Leyla's passkey:\n%s", theirs)
	}
	for _, p := range []string{page, theirs} {
		for _, secret := range []string{b64.EncodeToString(c.PublicKey), b.Handle, b.Challenge} {
			if strings.Contains(p, secret) {
				t.Fatal("a gate page holds a passkey's key, its owner's handle or a challenge")
			}
		}
	}
	if strings.Contains(theirs, "Leyla&#39;s key") || strings.Contains(theirs, id) {
		t.Error("Kamal's gate page names Leyla's passkey")
	}

	// The next challenge leaves out the one she has, for the same handle.
	again := l.ownBegin(w.token, w.csrf, leylaAt)
	if again.status != http.StatusOK || !slices.Equal(again.IDs, []string{id}) || again.Handle != b.Handle {
		t.Fatalf("beginning again: %+v", again)
	}

	// Removing it.
	l.now = l.now.Add(time.Minute)
	if res := l.change(w.token, w.csrf, "/api/passkeys/remove", `{"passkey":"`+id+`"}`); res.Code != http.StatusOK {
		t.Fatalf("removing: %d %s", res.Code, res.Body)
	}
	if kept := l.ownKept("Leyla Aliyeva"); len(kept) != 0 {
		t.Fatalf("kept after removing: %+v", kept)
	}
	if r := l.lastRecord(); r.Action != "passkey-remove" || r.Outcome != audit.Done || r.Actor != "Leyla Aliyeva" || r.Device != leylaAt ||
		r.Say != "Leyla Aliyeva removed their passkey Leyla's key." {
		t.Fatalf("recorded: %+v", r)
	}
	records := len(l.audit())
	if res := l.change(w.token, w.csrf, "/api/passkeys/remove", `{"passkey":"`+id+`"}`); res.Code != http.StatusNotFound || said(t, res).Say != sayOwnPasskeyGone {
		t.Fatalf("removing again: %d %s", res.Code, res.Body)
	}
	if len(l.audit()) != records {
		t.Fatal("removing what was gone was recorded")
	}
}

// TestAnAdminsPasskeyChangesNeedAFreshCode: asking to add a passkey,
// adding it and removing one each need a code typed in the last ten
// minutes; without one nothing is kept, removed or recorded.
func TestAnAdminsPasskeyChangesNeedAFreshCode(t *testing.T) {
	l := newLab(t)
	w := newWorld(l)
	id := b64.EncodeToString(l.keepPasskey(passkey.Admin(l.record("Leyla Aliyeva").ID), "Leyla's key"))
	made := l.ownCreation(w.token, w.csrf, leylaAt, passkeytest.New(labParty, passkey.EdDSA, true), "Another key")
	l.stale(w)
	adding := "Adding a passkey needs a code from your authenticator app. Your last one was 11 minutes ago, and Borte asks again after ten."
	l.refusedFresh(w, "/api/passkeys/add/begin", `{}`, adding)
	l.refusedFresh(w, "/api/passkeys/add", made, adding)
	l.refusedFresh(w, "/api/passkeys/remove", `{"passkey":"`+id+`"}`, strings.Replace(adding, "Adding", "Removing", 1))
	if kept := l.ownKept("Leyla Aliyeva"); len(kept) != 1 {
		t.Fatalf("kept: %+v", kept)
	}
	// With a fresh code, each goes through.
	l.freshAgain(w)
	if res := l.change(w.token, w.csrf, "/api/passkeys/add", l.ownCreation(w.token, w.csrf, leylaAt, passkeytest.New(labParty, passkey.EdDSA, true), "Another key")); res.Code != http.StatusOK {
		t.Fatalf("adding when fresh: %d %s", res.Code, res.Body)
	}
	if res := l.change(w.token, w.csrf, "/api/passkeys/remove", `{"passkey":"`+id+`"}`); res.Code != http.StatusOK {
		t.Fatalf("removing when fresh: %d %s", res.Code, res.Body)
	}
	if kept := l.ownKept("Leyla Aliyeva"); len(kept) != 1 || kept[0].Name != "Another key" || !kept[0].Synced {
		t.Fatalf("kept: %+v", kept)
	}
}

// TestAnAdminChangesOnlyTheirOwnPasskeys: a passkey is added only for a
// challenge given to that admin's session to add one, once, and made for
// the gate; an admin removes only their own, and the People page's route
// removes only a person's. Refused passkeys are recorded with why; past
// ten, Borte keeps no more.
func TestAnAdminChangesOnlyTheirOwnPasskeys(t *testing.T) {
	l := newLab(t)
	w := newWorld(l)
	leyla := l.record("Leyla Aliyeva")
	leylas := b64.EncodeToString(l.keepPasskey(passkey.Admin(leyla.ID), "Leyla's key"))
	kamal, kamalCSRF := l.signIn("Kamal", kamalAt)

	// Kamal cannot remove Leyla's, and neither can the People page's route.
	if res := l.do(call{method: "POST", path: "/api/passkeys/remove", from: kamalAt, cookie: kamal, body: `{"passkey":"` + leylas + `"}`,
		header: map[string]string{CSRFHeader: kamalCSRF}}); res.Code != http.StatusNotFound || said(t, res).Say != sayOwnPasskeyGone {
		t.Fatalf("Kamal removing Leyla's: %d %s", res.Code, res.Body)
	}
	if res := l.change(w.token, w.csrf, "/api/people/passkey/remove", `{"id":"`+w.rauf.ID+`","passkey":"`+leylas+`"}`); res.Code != http.StatusNotFound ||
		said(t, res).Say != sayTheirPasskeyGone {
		t.Fatalf("removing Leyla's as Rauf's: %d %s", res.Code, res.Body)
	}
	if kept := l.ownKept("Leyla Aliyeva"); len(kept) != 1 {
		t.Fatalf("Leyla's after: %+v", kept)
	}

	// Challenges Leyla's session was not given to add one.
	handle := unb64(t, l.ownBegin(w.token, w.csrf, leylaAt).Handle)
	s, err := l.sessions.Find(w.token, leylaAt, l.now)
	if err != nil {
		t.Fatal(err)
	}
	using, err := l.passkeys.Make(ownHolder(signedIn{Session: s, admin: leyla}), passkey.Using)
	if err != nil {
		t.Fatal(err)
	}
	unlocking, err := l.passkeys.Make(holderOf(w.laptop), passkey.Adding)
	if err != nil {
		t.Fatal(err)
	}
	kamals := unb64(t, l.ownBegin(kamal, kamalCSRF, kamalAt).Challenge)
	for label, ch := range map[string][]byte{
		"a challenge to use one":               using,
		"a challenge the unlock page gave":     unlocking,
		"a challenge given to Kamal's session": kamals,
		"a challenge Borte never gave":         challengeBytes(t),
	} {
		c := passkeytest.New(labParty, passkey.ES256, false).Create(ch, handle)
		res := l.change(w.token, w.csrf, "/api/passkeys/add", creationBody(c, "Stolen"))
		if res.Code != http.StatusBadRequest || said(t, res).Say != sayPasskeyNew {
			t.Fatalf("%s: %d %s", label, res.Code, res.Body)
		}
		if r := l.lastRecord(); r.Action != "passkey-add" || r.Outcome != audit.Refused || r.Actor != "Leyla Aliyeva" ||
			r.Say != "Borte refused a new passkey for Leyla Aliyeva: "+whyOwnChallenge+"." {
			t.Fatalf("%s recorded: %+v", label, r)
		}
	}

	// One made for another gate, or answered twice.
	b := l.ownBegin(w.token, w.csrf, leylaAt)
	elsewhere := passkeytest.New(passkey.Party{Name: "evil.example", Origin: "https://evil.example"}, passkey.ES256, false).
		Create(unb64(t, b.Challenge), unb64(t, b.Handle))
	if res := l.change(w.token, w.csrf, "/api/passkeys/add", creationBody(elsewhere, "Elsewhere")); res.Code != http.StatusBadRequest || said(t, res).Say != sayPasskeyNew {
		t.Fatalf("made for another gate: %d %s", res.Code, res.Body)
	}
	if r := l.lastRecord(); r.Outcome != audit.Refused || r.Say != "Borte refused a new passkey for Leyla Aliyeva: "+whyDidNotCheck+"." {
		t.Fatalf("recorded: %+v", r)
	}
	b = l.ownBegin(w.token, w.csrf, leylaAt)
	made := passkeytest.New(labParty, passkey.ES256, false).Create(unb64(t, b.Challenge), unb64(t, b.Handle))
	twice := creationBody(made, "Twice")
	if res := l.change(w.token, w.csrf, "/api/passkeys/add", twice); res.Code != http.StatusOK {
		t.Fatalf("once: %d %s", res.Code, res.Body)
	}
	if res := l.change(w.token, w.csrf, "/api/passkeys/add", twice); res.Code != http.StatusBadRequest || said(t, res).Say != sayPasskeyNew {
		t.Fatalf("twice: %d %s", res.Code, res.Body)
	}
	// The same passkey again, for a new challenge, is kept already.
	made.ClientData = passkeytest.ClientData("webauthn.create", unb64(t, l.ownBegin(w.token, w.csrf, leylaAt).Challenge), labParty.Origin)
	records := len(l.audit())
	if res := l.change(w.token, w.csrf, "/api/passkeys/add", creationBody(made, "Twice again")); res.Code != http.StatusConflict || said(t, res).Say != sayPasskeyTaken {
		t.Fatalf("kept already: %d %s", res.Code, res.Body)
	}
	if kept := l.ownKept("Leyla Aliyeva"); len(kept) != 2 || len(l.audit()) != records {
		t.Fatalf("kept: %+v", kept)
	}

	// A challenge ends with the session that asked for it: signed in again
	// on the same device, the one asked for before is refused.
	before := l.ownCreation(w.token, w.csrf, leylaAt, passkeytest.New(labParty, passkey.ES256, false), "Before")
	if res := l.change(w.token, w.csrf, "/api/sign-out", `{}`); res.Code != http.StatusOK {
		t.Fatalf("signing out: %d %s", res.Code, res.Body)
	}
	l.now = l.now.Add(factor.Step * time.Second)
	w.token, w.csrf = l.signIn("Leyla Aliyeva", leylaAt)
	if res := l.change(w.token, w.csrf, "/api/passkeys/add", before); res.Code != http.StatusBadRequest || said(t, res).Say != sayPasskeyNew {
		t.Fatalf("a challenge from the session before: %d %s", res.Code, res.Body)
	}

	// Ten at most: a challenge asked for at nine does not make an eleventh.
	for len(l.ownKept("Leyla Aliyeva")) < passkey.Max-1 {
		l.keepPasskey(passkey.Admin(leyla.ID), "Spare")
	}
	tenth := l.ownCreation(w.token, w.csrf, leylaAt, passkeytest.New(labParty, passkey.ES256, false), "Tenth")
	eleventh := l.ownCreation(w.token, w.csrf, leylaAt, passkeytest.New(labParty, passkey.ES256, false), "Eleventh")
	if res := l.change(w.token, w.csrf, "/api/passkeys/add", tenth); res.Code != http.StatusOK {
		t.Fatalf("the tenth: %d %s", res.Code, res.Body)
	}
	records = len(l.audit())
	if res := l.change(w.token, w.csrf, "/api/passkeys/add", eleventh); res.Code != http.StatusConflict || said(t, res).Say != sayOwnPasskeysFull {
		t.Fatalf("the eleventh: %d %s", res.Code, res.Body)
	}
	if b := l.ownBegin(w.token, w.csrf, leylaAt); b.status != http.StatusConflict || b.say != sayOwnPasskeysFull {
		t.Fatalf("asking at ten: %+v", b)
	}
	if len(l.audit()) != records || len(l.ownKept("Leyla Aliyeva")) != passkey.Max {
		t.Fatal("past ten, something was kept or recorded")
	}
	if page := l.page(w.token, "/gate"); !strings.Contains(page, "You have ten passkeys, as many as Borte keeps. Remove one to add another.") ||
		strings.Contains(page, "data-passkey-add") {
		t.Error("the dialog still offers to add one at ten")
	}
}

// TestOwnPasskeyRequestsAreReadWhole: a new passkey's name is 1 to 40
// characters on one line, and every part is base64url, whole and in its
// bounds; a request otherwise is refused before its challenge is taken,
// and nothing is kept or recorded.
func TestOwnPasskeyRequestsAreReadWhole(t *testing.T) {
	l := newLab(t)
	w := newWorld(l)
	b := l.ownBegin(w.token, w.csrf, leylaAt)
	c := passkeytest.New(labParty, passkey.ES256, false).Create(unb64(t, b.Challenge), unb64(t, b.Handle))
	var parts map[string]string
	_ = json.Unmarshal([]byte(creationBody(c, "Key")), &parts)
	edit := func(f func(m map[string]string)) string {
		m := map[string]string{}
		for k, v := range parts {
			m[k] = v
		}
		f(m)
		out, _ := json.Marshal(m)
		return string(out)
	}
	records := len(l.audit())
	for label, name := range map[string]string{
		"no name":           "",
		"spaces":            "   ",
		"two lines":         "Key\nTwo",
		"a tab":             "Key\tTwo",
		"forty-one letters": strings.Repeat("k", 41),
	} {
		res := l.change(w.token, w.csrf, "/api/passkeys/add", edit(func(m map[string]string) { m["name"] = name }))
		if r := said(t, res); res.Code != http.StatusBadRequest || r.Say != sayPasskeyName || r.Field != "name" {
			t.Fatalf("%s: %d %s", label, res.Code, res.Body)
		}
	}
	for label, body := range map[string]string{
		"no ID":              edit(func(m map[string]string) { delete(m, "id") }),
		"an empty ID":        edit(func(m map[string]string) { m["id"] = "" }),
		"padded":             edit(func(m map[string]string) { m["id"] += "==" }),
		"a long ID":          edit(func(m map[string]string) { m["id"] = b64.EncodeToString(make([]byte, passkey.IDMax+1)) }),
		"no client data":     edit(func(m map[string]string) { delete(m, "client") }),
		"no challenge":       edit(func(m map[string]string) { m["client"] = b64.EncodeToString([]byte(`{"type":"webauthn.create"}`)) }),
		"alg in words":       edit(func(m map[string]string) { m["alg"] = "ES256" }),
		"an alg Borte lacks": edit(func(m map[string]string) { m["alg"] = "-35" }),
		"no key":             edit(func(m map[string]string) { delete(m, "key") }),
		"a long key":         edit(func(m map[string]string) { m["key"] = b64.EncodeToString(make([]byte, passkey.KeyMax+1)) }),
		"one more part":      edit(func(m map[string]string) { m["code"] = "123456" }),
		"not JSON":           "name=Key",
	} {
		if res := l.change(w.token, w.csrf, "/api/passkeys/add", body); res.Code != http.StatusBadRequest || said(t, res).Say != sayRead {
			t.Fatalf("%s: %d %s", label, res.Code, res.Body)
		}
	}
	for label, body := range map[string]string{
		"no passkey":     `{}`,
		"an empty one":   `{"passkey":""}`,
		"not base64url":  `{"passkey":"a+b/"}`,
		"a number":       `{"passkey":1}`,
		"one more part":  `{"passkey":"` + b64.EncodeToString(c.ID) + `","id":"x"}`,
		"a long passkey": `{"passkey":"` + b64.EncodeToString(make([]byte, passkey.IDMax+1)) + `"}`,
	} {
		if res := l.change(w.token, w.csrf, "/api/passkeys/remove", body); res.Code != http.StatusBadRequest || said(t, res).Say != sayRead {
			t.Fatalf("removing, %s: %d %s", label, res.Code, res.Body)
		}
	}
	if res := l.change(w.token, w.csrf, "/api/passkeys/add/begin", `{"x":1}`); res.Code != http.StatusBadRequest || said(t, res).Say != sayRead {
		t.Fatalf("beginning with a part: %d %s", res.Code, res.Body)
	}
	if len(l.audit()) != records || len(l.ownKept("Leyla Aliyeva")) != 0 {
		t.Fatal("a malformed request was kept or recorded")
	}
	if res := l.change(w.token, w.csrf, "/api/passkeys/add", creationBody(c, "Key")); res.Code != http.StatusOK {
		t.Fatalf("the challenge after them: %d %s", res.Code, res.Body)
	}
}

// TestAnAdminsPasskeyChallengesAreBounded: four wait for a session at
// most, then the page is asked to wait; another admin still gets theirs.
func TestAnAdminsPasskeyChallengesAreBounded(t *testing.T) {
	l := newLab(t)
	w := newWorld(l)
	for i := 1; i <= passkey.PerHolder; i++ {
		if b := l.ownBegin(w.token, w.csrf, leylaAt); b.status != http.StatusOK {
			t.Fatalf("%d: %+v", i, b)
		}
	}
	res := l.change(w.token, w.csrf, "/api/passkeys/add/begin", `{}`)
	if res.Code != http.StatusTooManyRequests || said(t, res).Say != sayPasskeysBusy || res.Header().Get("Retry-After") != "60" {
		t.Fatalf("a fifth: %d %s %v", res.Code, res.Body, res.Header())
	}
	kamal, csrf := l.signIn("Kamal", kamalAt)
	if b := l.ownBegin(kamal, csrf, kamalAt); b.status != http.StatusOK {
		t.Fatalf("Kamal: %+v", b)
	}
}
