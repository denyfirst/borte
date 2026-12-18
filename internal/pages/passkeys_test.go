package pages

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/audit"
	"github.com/denyfirst/borte/internal/factor"
	"github.com/denyfirst/borte/internal/passkey"
	"github.com/denyfirst/borte/internal/passkey/passkeytest"
	"github.com/denyfirst/borte/internal/people"
)

var labParty = passkey.Party{Name: name, Origin: "https://" + name}

// begun is a passkey challenge as the page gets it.
type begun struct {
	Challenge, Handle, User string
	IDs                     []string
	status                  int
	say                     string
}

func (u *unlockLab) begin(from netip.Addr, kind string) begun {
	u.t.Helper()
	w := u.on(call{method: "POST", path: "/api/passkey/" + kind + "/begin", from: from, body: `{}`})
	var b begun
	b.status = w.Code
	if w.Code == http.StatusOK {
		if err := json.Unmarshal(w.Body.Bytes(), &b); err != nil {
			u.t.Fatal(err)
		}
		return b
	}
	b.say = said(u.t, w).Say
	return b
}

func unb64(t *testing.T, s string) []byte {
	t.Helper()
	b, err := b64.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// creationBody is what the page sends for a new passkey.
func creationBody(c passkey.Creation, name string) string {
	b, _ := json.Marshal(map[string]string{"name": name, "id": b64.EncodeToString(c.ID), "client": b64.EncodeToString(c.ClientData),
		"auth": b64.EncodeToString(c.AuthData), "key": b64.EncodeToString(c.PublicKey), "alg": strconv.Itoa(c.Algorithm)})
	return string(b)
}

// assertionBody is what the page sends for a passkey used.
func assertionBody(a passkey.Assertion) string {
	b, _ := json.Marshal(map[string]string{"id": b64.EncodeToString(a.ID), "client": b64.EncodeToString(a.ClientData),
		"auth": b64.EncodeToString(a.AuthData), "signature": b64.EncodeToString(a.Signature), "handle": b64.EncodeToString(a.UserHandle)})
	return string(b)
}

// addPasskey adds a passkey from auth on the device at from, as the page
// does, and returns its ID.
func (u *unlockLab) addPasskey(from netip.Addr, auth *passkeytest.Authenticator, keyName string) ([]byte, *httptest.ResponseRecorder) {
	u.t.Helper()
	b := u.begin(from, "add")
	if b.status != http.StatusOK {
		u.t.Fatalf("beginning to add: %d %s", b.status, b.say)
	}
	c := auth.Create(unb64(u.t, b.Challenge), unb64(u.t, b.Handle))
	return c.ID, u.on(call{method: "POST", path: "/api/passkey/add", from: from, body: creationBody(c, keyName)})
}

// usePasskey unlocks the device at from with the passkey id of auth, as
// the page does.
func (u *unlockLab) usePasskey(from netip.Addr, auth *passkeytest.Authenticator, id []byte) *httptest.ResponseRecorder {
	u.t.Helper()
	b := u.begin(from, "unlock")
	if b.status != http.StatusOK {
		u.t.Fatalf("beginning to unlock: %d %s", b.status, b.say)
	}
	return u.on(call{method: "POST", path: "/api/passkey/unlock", from: from, body: assertionBody(auth.Get(unb64(u.t, b.Challenge), id))})
}

// lockAll ends every window, as time does.
func (u *unlockLab) lockAll() {
	for i := range u.peers {
		u.peers[i].Unlocked = 0
	}
}

func (u *unlockLab) passkeysOf(p people.Person) []passkey.Passkey {
	u.t.Helper()
	var out []passkey.Passkey
	if err := u.db.View(func(tx *bolt.Tx) (err error) { out, err = passkey.List(tx, passkey.Person(p.ID)); return err }); err != nil {
		u.t.Fatal(err)
	}
	return out
}

// TestAPersonAddsAPasskeyAndUnlocksWithIt: Nigar keeps no passkey, so her
// phone's Passkey tile sets one up with her code; within ten minutes of
// the code unlocking the phone, one card offers to save a passkey there,
// under the phone's name, and goes once she has. Once the phone locks, the
// page offers the passkey first, and it unlocks the phone for its window,
// as the code does. The audit log says each, and holds no ID, key, handle
// or challenge.
func TestAPersonAddsAPasskeyAndUnlocksWithIt(t *testing.T) {
	u := newUnlockLab(t)
	page := u.page(phoneAt)
	shows(t, "the locked page with no passkey", page, `<div class="ways" data-ways data-passkey-only hidden>`,
		`<button class="way go setup" type="button" data-passkey-setup aria-expanded="false" aria-controls="unlock-code">`,
		`<span class="way-sub">Set up with your code</span>`, `<span class="way-name">App code</span>`,
		`<div class="way-open" id="unlock-code">`, `<p class="way-say" data-way-say="setup" hidden>`,
		"Type your code once. Then your fingerprint or face saves a passkey on this phone.",
		`<p class="way-say" data-way-say="none" hidden>`, "No passkey on this phone yet? Type your code once, then save one here.",
		`<p class="way-say" data-way-say="unused" hidden>`, "Passkey not used. Try it again, or type the code from your app.")
	showsNot(t, "the locked page with no passkey", page, "data-passkey-use", "passkey or ", " autofocus", "data-keep")
	if w := u.unlock(phoneAt, u.codeOf(u.nigar)); w.Code != http.StatusOK {
		t.Fatal(w.Code, w.Body)
	}
	until := u.now.Add(unlock10)
	page = u.page(phoneAt)
	shows(t, "the open page", page, `<section class="keep-passkey" data-keep data-passkey-only hidden aria-labelledby="keep-title">`,
		"Next time, just your fingerprint or face", "Saved on this phone as “Phone”",
		`<button class="btn wide" type="button" data-passkey-add data-name="Phone">`, "Save a passkey</button>",
		`<button class="keep-later" type="button" data-keep-later>Not now</button>`)
	showsNot(t, "the open page", page, "Your passkeys", "data-passkeys", "data-passkey-name", "Skip the code next time")

	auth := passkeytest.New(labParty, passkey.EdDSA, true)
	b := u.begin(phoneAt, "add")
	if b.status != http.StatusOK || b.User != "Nigar" || len(b.IDs) != 0 || len(unb64(t, b.Handle)) != passkey.HandleSize {
		t.Fatalf("%+v", b)
	}
	c := auth.Create(unb64(t, b.Challenge), unb64(t, b.Handle))
	if w := u.on(call{method: "POST", path: "/api/passkey/add", from: phoneAt, body: creationBody(c, "Nigar's phone")}); w.Code != http.StatusOK {
		t.Fatalf("adding: %d %s", w.Code, w.Body)
	}
	kept := u.passkeysOf(u.nigar)
	if len(kept) != 1 || kept[0].Name != "Nigar's phone" || !kept[0].Synced || kept[0].Added != u.now.Unix() || kept[0].Used != 0 {
		t.Fatalf("%+v", kept)
	}
	if r := u.audit()[0]; r.Action != "passkey-add" || r.Outcome != audit.Done || r.Actor != "Nigar" ||
		r.Say != "Nigar added a passkey, Nigar's phone, on Phone (10.77.0.20, Nigar's): synced by a password manager." {
		t.Fatalf("audit: %+v", r)
	}
	// Saved here since the unlock: the card goes, and the list says so.
	page = u.page(phoneAt)
	shows(t, "the open page", page, "Your passkeys", "<span class=\"cell-title\">Nigar&#39;s phone</span>", "Synced · added",
		"data-passkey-remove", `data-passkey-ask="`+b64.EncodeToString(c.ID)+`"`, "data-passkey-say",
		"You can remove one until <time datetime=\""+iso(u.now.Add(10*time.Minute))+"\"")
	showsNot(t, "the open page", page, "data-keep", "data-passkey-add", "You have ten passkeys")

	// The window ends; the page offers the passkey first.
	u.now = until
	u.lockAll()
	page = u.page(phoneAt)
	shows(t, "the locked page", page, `<div class="ways" data-ways data-passkey-only hidden>`, "data-passkey-use",
		`<span class="way-name">Passkey</span>`, `<span class="way-name">App code</span>`, `aria-controls="unlock-code"`,
		`<div class="way-open" id="unlock-code">`, "<span data-passkey-only hidden>passkey or </span>code",
		`<button class="btn wide signin-go" type="submit"><svg class="icon" aria-hidden="true"><use href="/assets/icons.svg#i-unlock"/></svg><span>Unlock for 10 hours</span></button>`)
	showsNot(t, "the locked page", page, "data-keep", "data-passkey-setup", "Set up with your code", b64.EncodeToString(c.ID), "or type your code",
		"fingerprint, face or PIN", "Unlock with the code", " autofocus")

	b = u.begin(phoneAt, "unlock")
	if b.status != http.StatusOK || len(b.IDs) != 1 || b.IDs[0] != b64.EncodeToString(c.ID) || b.Handle != "" {
		t.Fatalf("%+v", b)
	}
	u.netd.took()
	w := u.on(call{method: "POST", path: "/api/passkey/unlock", from: phoneAt, body: assertionBody(auth.Get(unb64(t, b.Challenge), c.ID))})
	if w.Code != http.StatusOK || said(t, w).Next != "/" {
		t.Fatalf("unlocking: %d %s", w.Code, w.Body)
	}
	if got := u.unlocks(); len(got) != 1 || got[0].Addr != phoneAt || got[0].Key != u.phone.Key || got[0].Until != u.now.Add(unlock10).Unix() {
		t.Fatalf("asked borte-netd %+v", got)
	}
	if r := u.audit()[0]; r.Action != "unlock" || r.Outcome != audit.Done ||
		r.Say != "Nigar unlocked Phone (10.77.0.20, Nigar's) by using their passkey Nigar's phone, until "+clock(u.now.Add(unlock10))+"." {
		t.Fatalf("audit: %+v", r)
	}
	if k := u.passkeysOf(u.nigar)[0]; k.Used != u.now.Unix() || k.Count != 0 {
		t.Fatalf("after its use: %+v", k)
	}
	if c := u.codeState(u.nigar); c.UnlockedOn != u.phone.ID || c.Unlocked != u.now.Unix() {
		t.Fatalf("the code's last unlock: %+v", c)
	}
	// Unlocked by a passkey, the phone holds one: the page lists them and
	// lets one go for the ten minutes, but offers none to add.
	page = u.page(phoneAt)
	shows(t, "the page a passkey opened", page, "Your passkeys", "data-passkey-remove", "data-passkey-say",
		"You can remove one until <time datetime=\""+iso(u.now.Add(10*time.Minute))+"\"")
	showsNot(t, "the page a passkey opened", page, "data-keep", "data-passkey-add", "data-passkey-name")
	// A minute on, the page still knows how it was opened.
	u.now = u.now.Add(time.Minute)
	showsNot(t, "the page a passkey opened, a minute on", u.page(phoneAt), "data-keep")
	u.now = u.now.Add(-time.Minute)
	// The challenge worked once.
	if w := u.on(call{method: "POST", path: "/api/passkey/unlock", from: phoneAt, body: assertionBody(auth.Get(unb64(t, b.Challenge), c.ID))}); w.Code != http.StatusUnauthorized {
		t.Fatalf("the same challenge again: %d %s", w.Code, w.Body)
	}
	for _, r := range u.audit() {
		for _, secret := range []string{b64.EncodeToString(c.ID), b.Challenge, string(c.ID)} {
			if strings.Contains(r.Say, secret) {
				t.Fatalf("the audit log holds %q: %+v", secret, r)
			}
		}
	}

	// Unlocked with the code again, the phone may lack a passkey of its
	// own: the card comes back beside the one she keeps.
	u.now = u.now.Add(time.Minute)
	u.lockAll()
	if w := u.unlock(phoneAt, u.codeOf(u.nigar)); w.Code != http.StatusOK {
		t.Fatal(w.Code, w.Body)
	}
	shows(t, "the page the code opened", u.page(phoneAt), "data-keep", "data-passkey-add data-name=\"Phone\"",
		"<span class=\"cell-title\">Nigar&#39;s phone</span>")
}

const unlock10 = 10 * time.Hour

func iso(t time.Time) string { return t.UTC().Format(time.RFC3339) }

// TestAPersonsPasskeyUnlocksOnlyTheirOwnDevices: Nigar's passkey unlocks
// her laptop too, but not Rauf's phone, where it counts as a wrong try for
// Rauf; a challenge given to one device does not work on another, and one
// given for adding does not unlock.
func TestAPersonsPasskeyUnlocksOnlyTheirOwnDevices(t *testing.T) {
	u := newUnlockLab(t)
	nigar := passkeytest.New(labParty, passkey.ES256, false)
	rauf := passkeytest.New(labParty, passkey.RS256, false)
	u.unlock(phoneAt, u.codeOf(u.nigar))
	u.unlock(hisAt, u.codeOf(u.rauf))
	hers, w := u.addPasskey(phoneAt, nigar, "Phone")
	if w.Code != http.StatusOK {
		t.Fatal(w.Code, w.Body)
	}
	his, w := u.addPasskey(hisAt, rauf, "Rauf's phone")
	if w.Code != http.StatusOK {
		t.Fatal(w.Code, w.Body)
	}
	u.now = u.now.Add(unlock10)
	u.lockAll()

	if w := u.usePasskey(laptopAt, nigar, hers); w.Code != http.StatusOK {
		t.Fatalf("Nigar's passkey on her laptop: %d %s", w.Code, w.Body)
	}
	u.netd.took()
	// Rauf's phone gets a challenge for Rauf's passkeys; Nigar's passkey
	// answers it.
	b := u.begin(hisAt, "unlock")
	if len(b.IDs) != 1 || b.IDs[0] != b64.EncodeToString(his) {
		t.Fatalf("Rauf's phone was offered %v", b.IDs)
	}
	w = u.on(call{method: "POST", path: "/api/passkey/unlock", from: hisAt, body: assertionBody(nigar.Get(unb64(t, b.Challenge), hers))})
	if w.Code != http.StatusUnauthorized ||
		said(t, w).Say != "That passkey does not unlock this phone. Choose another, or type your code. 4 more wrong tries close unlocking for 15 minutes." {
		t.Fatalf("Nigar's passkey on Rauf's phone: %d %s", w.Code, w.Body)
	}
	if r := u.audit()[0]; r.Outcome != audit.Refused || r.Actor != "Rauf" ||
		r.Say != "Borte refused a passkey for Rauf on Phone (10.77.0.22, Rauf's): it is not one of theirs." {
		t.Fatalf("audit: %+v", r)
	}
	if u.codeState(u.rauf).Failures != 1 || u.codeState(u.nigar).Failures != 0 || len(u.unlocks()) != 0 {
		t.Fatal("counted for the wrong person, or unlocked")
	}
	// A challenge given to Nigar's phone, used from Rauf's, with his own
	// passkey.
	mine := u.begin(phoneAt, "unlock")
	w = u.on(call{method: "POST", path: "/api/passkey/unlock", from: hisAt, body: assertionBody(rauf.Get(unb64(t, mine.Challenge), his))})
	if w.Code != http.StatusUnauthorized || u.codeState(u.rauf).Failures != 2 ||
		u.audit()[0].Say != "Borte refused a passkey for Rauf on Phone (10.77.0.22, Rauf's): its challenge was not one Borte gave this device, or it had ended." {
		t.Fatalf("another device's challenge: %d %s %+v", w.Code, w.Body, u.audit()[0])
	}
	// A challenge for adding, and one that ended.
	u.now = u.now.Add(factor.Step * time.Second)
	if w := u.unlock(hisAt, u.codeOf(u.rauf)); w.Code != http.StatusOK {
		t.Fatal(w.Code, w.Body)
	}
	add := u.begin(hisAt, "add")
	if add.status != http.StatusOK {
		t.Fatal(add)
	}
	w = u.on(call{method: "POST", path: "/api/passkey/unlock", from: hisAt, body: assertionBody(rauf.Get(unb64(t, add.Challenge), his))})
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("an adding challenge unlocked: %d %s", w.Code, w.Body)
	}
	late := u.begin(hisAt, "unlock")
	u.now = u.now.Add(passkey.UsingLife)
	w = u.on(call{method: "POST", path: "/api/passkey/unlock", from: hisAt, body: assertionBody(rauf.Get(unb64(t, late.Challenge), his))})
	if w.Code != http.StatusUnauthorized || u.codeState(u.rauf).Failures != 2 {
		t.Fatalf("an ended challenge unlocked: %d %s", w.Code, w.Body)
	}
}

func peerIndex(u *unlockLab, a netip.Addr) int {
	for i, p := range u.peers {
		if p.Addr == a {
			return i
		}
	}
	panic("no peer")
}

// TestARefusedPasskeyCountsAsAWrongCode: five refused passkeys close
// unlocking by the code's rule; while it is closed no challenge is given
// and no passkey is checked, even a right one with a challenge from
// before. A counter that went back is refused and recorded as such.
func TestARefusedPasskeyCountsAsAWrongCode(t *testing.T) {
	u := newUnlockLab(t)
	auth := passkeytest.New(labParty, passkey.ES256, false)
	u.unlock(phoneAt, u.codeOf(u.nigar))
	id, w := u.addPasskey(phoneAt, auth, "Phone")
	if w.Code != http.StatusOK {
		t.Fatal(w.Code, w.Body)
	}
	u.now = u.now.Add(unlock10)
	u.lockAll()
	if w := u.usePasskey(phoneAt, auth, id); w.Code != http.StatusOK {
		t.Fatal(w.Code, w.Body)
	}
	u.lockAll()

	// The same counter again: a copy.
	b := u.begin(phoneAt, "unlock")
	ch := unb64(t, b.Challenge)
	cd := passkeytest.ClientData("webauthn.get", ch, labParty.Origin)
	ad := passkeytest.AuthData(name, auth.Flags(), 1, nil)
	handle := u.handleOf(u.nigar)
	copied := passkey.Assertion{ID: id, ClientData: cd, AuthData: ad, Signature: passkeytest.Sign(auth.Signer(id), ad, cd), UserHandle: handle}
	if w := u.on(call{method: "POST", path: "/api/passkey/unlock", from: phoneAt, body: assertionBody(copied)}); w.Code != http.StatusUnauthorized {
		t.Fatalf("a counter gone back: %d %s", w.Code, w.Body)
	}
	if r := u.audit()[0]; r.Outcome != audit.Refused ||
		r.Say != "Borte refused a passkey for Nigar on Phone (10.77.0.20, Nigar's): its counter went back, which suggests a copy of it." {
		t.Fatalf("audit: %+v", r)
	}

	early := u.begin(phoneAt, "unlock")
	other := passkeytest.New(labParty, passkey.ES256, false)
	stranger := other.Create(challengeBytes(t), handle)
	for i := 2; i <= 5; i++ {
		b := u.begin(phoneAt, "unlock")
		if b.status != http.StatusOK {
			t.Fatalf("try %d: %+v", i, b)
		}
		x := other.Get(unb64(t, b.Challenge), stranger.ID)
		w := u.on(call{method: "POST", path: "/api/passkey/unlock", from: phoneAt, body: assertionBody(x)})
		if i < 5 && w.Code != http.StatusUnauthorized {
			t.Fatalf("try %d: %d %s", i, w.Code, w.Body)
		}
		if i == 3 && !strings.HasSuffix(said(t, w).Say, "your code. 2 more wrong tries close unlocking for 15 minutes.") {
			t.Fatalf("try 3 says %q", said(t, w).Say)
		}
		if i == 4 && said(t, w).Say != "That passkey does not unlock this phone. Choose another, or type your code. One more wrong try closes unlocking for 15 minutes." {
			t.Fatalf("try 4 says %q", said(t, w).Say)
		}
		if i == 5 && (w.Code != http.StatusTooManyRequests || said(t, w).Until != u.now.Add(15*time.Minute).Unix()) {
			t.Fatalf("the fifth: %d %s", w.Code, w.Body)
		}
	}
	if r := u.audit()[0]; !strings.HasSuffix(r.Say, "It was the fifth wrong try in a row, so their unlocking is closed until "+clock(u.now.Add(15*time.Minute))+".") {
		t.Fatalf("audit: %+v", r)
	}
	if b := u.begin(phoneAt, "unlock"); b.status != http.StatusTooManyRequests {
		t.Fatalf("a challenge while closed: %+v", b)
	}
	records := len(u.audit())
	u.netd.took()
	w = u.on(call{method: "POST", path: "/api/passkey/unlock", from: phoneAt, body: assertionBody(auth.Get(unb64(t, early.Challenge), id))})
	if w.Code != http.StatusTooManyRequests || len(u.audit()) != records || len(u.unlocks()) != 0 || u.codeState(u.nigar).Failures != 5 {
		t.Fatalf("the right passkey while closed: %d %s", w.Code, w.Body)
	}
	// The challenge from before was not taken: once unlocking opens, it
	// still works, if it has not ended.
	u.now = u.now.Add(15 * time.Minute)
	if w := u.usePasskey(phoneAt, auth, id); w.Code != http.StatusOK || u.codeState(u.nigar).Failures != 0 {
		t.Fatalf("after the wait: %d %s", w.Code, w.Body)
	}
}

// TestAPasskeyWithNoUserHandleUnlocks: a browser may send no user handle
// when the page lists the passkeys it takes, as a passkey used from
// another device may: an iPhone's from a Windows computer. The person's
// passkey still unlocks their device, said in the audit log as any other
// use. A handle that is sent must still be the owner's: another one is
// refused and counted as a wrong code, and so is another passkey sent with
// no handle.
func TestAPasskeyWithNoUserHandleUnlocks(t *testing.T) {
	u := newUnlockLab(t)
	auth := passkeytest.New(labParty, passkey.ES256, false)
	u.unlock(phoneAt, u.codeOf(u.nigar))
	id, w := u.addPasskey(phoneAt, auth, "Phone")
	if w.Code != http.StatusOK {
		t.Fatal(w.Code, w.Body)
	}
	u.now = u.now.Add(unlock10)
	u.lockAll()
	u.netd.took()

	b := u.begin(phoneAt, "unlock")
	use := auth.Get(unb64(t, b.Challenge), id)
	use.UserHandle = nil
	body := assertionBody(use)
	if !strings.Contains(body, `"handle":""`) {
		t.Fatalf("the page's answer: %s", body)
	}
	if w := u.on(call{method: "POST", path: "/api/passkey/unlock", from: phoneAt, body: body}); w.Code != http.StatusOK {
		t.Fatalf("no user handle: %d %s", w.Code, w.Body)
	}
	if got := u.unlocks(); len(got) != 1 || got[0].Addr != phoneAt || got[0].Key != u.phone.Key {
		t.Fatalf("asked borte-netd %+v", got)
	}
	if r := u.audit()[0]; r.Action != "unlock" || r.Outcome != audit.Done ||
		r.Say != "Nigar unlocked Phone (10.77.0.20, Nigar's) by using their passkey Phone, until "+clock(u.now.Add(unlock10))+"." {
		t.Fatalf("audit: %+v", r)
	}
	if k := u.passkeysOf(u.nigar)[0]; k.Used != u.now.Unix() || k.Count != 1 {
		t.Fatalf("after its use: %+v", k)
	}
	u.lockAll()

	for i, x := range []func(ch []byte) passkey.Assertion{
		// Another owner's handle on her own passkey.
		func(ch []byte) passkey.Assertion {
			a := auth.Get(ch, id)
			a.UserHandle = []byte(strings.Repeat("h", passkey.HandleSize))
			return a
		},
		// A passkey of no one's, with no handle.
		func(ch []byte) passkey.Assertion {
			other := passkeytest.New(labParty, passkey.ES256, false)
			stranger := other.Create(challengeBytes(t), u.handleOf(u.nigar))
			a := other.Get(ch, stranger.ID)
			a.UserHandle = nil
			return a
		},
	} {
		b := u.begin(phoneAt, "unlock")
		w := u.on(call{method: "POST", path: "/api/passkey/unlock", from: phoneAt, body: assertionBody(x(unb64(t, b.Challenge)))})
		if w.Code != http.StatusUnauthorized || u.codeState(u.nigar).Failures != i+1 {
			t.Fatalf("refusal %d: %d %s, %d failures", i+1, w.Code, w.Body, u.codeState(u.nigar).Failures)
		}
		if r := u.audit()[0]; r.Outcome != audit.Refused {
			t.Fatalf("refusal %d: %+v", i+1, r)
		}
	}
	if len(u.unlocks()) != 0 {
		t.Fatal("a refused passkey unlocked")
	}
}

func challengeBytes(t *testing.T) []byte {
	t.Helper()
	return []byte(strings.Repeat("c", passkey.ChallengeSize))
}

func (u *unlockLab) handleOf(p people.Person) []byte {
	u.t.Helper()
	var h []byte
	if err := u.db.View(func(tx *bolt.Tx) (err error) { h, err = passkey.HandleOf(tx, passkey.Person(p.ID)); return err }); err != nil {
		u.t.Fatal(err)
	}
	return h
}

// TestAFullPersonIsToldWhyNoPasskeyIsOffered: Nigar keeps ten passkeys,
// saved in an earlier window. Unlocked with the code again, the card that
// saves one stays away and the page says why: remove one first.
func TestAFullPersonIsToldWhyNoPasskeyIsOffered(t *testing.T) {
	u := newUnlockLab(t)
	if w := u.unlock(phoneAt, u.codeOf(u.nigar)); w.Code != http.StatusOK {
		t.Fatal(w.Code, w.Body)
	}
	for i := 1; i <= passkey.Max; i++ {
		if _, w := u.addPasskey(phoneAt, passkeytest.New(labParty, passkey.ES256, true), fmt.Sprint("Key ", i)); w.Code != http.StatusOK {
			t.Fatalf("passkey %d: %d %s", i, w.Code, w.Body)
		}
	}
	u.now = u.now.Add(time.Minute)
	u.lockAll()
	if w := u.unlock(phoneAt, u.codeOf(u.nigar)); w.Code != http.StatusOK {
		t.Fatal(w.Code, w.Body)
	}
	page := u.page(phoneAt)
	shows(t, "the full page", page, "You have ten passkeys, as many as Borte keeps. Remove one to add another.", "data-passkey-remove")
	showsNot(t, "the full page", page, "data-keep", "data-passkey-add")
}

// TestANewPasskeyTakesTheDevicesName: with nothing to type, a passkey takes
// the device's own name; the person's name and the device's word when that
// is too long; and the word alone when both are. Each is a name Borte keeps.
func TestANewPasskeyTakesTheDevicesName(t *testing.T) {
	long := strings.Repeat("x", passkey.NameMax+1)
	for _, c := range []struct{ person, device, want string }{
		{"Nigar", "Nigar's phone", "Nigar's phone"},
		{"Nigar", "Office laptop", "Office laptop"},
		{"Nigar", "Phone " + long, "Nigar's phone"},
		{"Nigar", "iPad " + long, "Nigar's tablet"},
		{"Nigar", "Laptop " + long, "Nigar's device"},
		{long, "Phone " + long, "Phone"},
		{long, "Desk " + long, "Device"},
		{long, "Tablet " + long, "Tablet"},
		{"Nigar", "Two\nlines", "Nigar's device"},
	} {
		got := suggestName(c.person, people.Device{Name: c.device, Person: "p"})
		if got != c.want || !passkey.ValidName(got) {
			t.Errorf("%q on %q: %q, want %q", c.person, c.device, got, c.want)
		}
	}
}

// TestAPasskeyIsAddedOrRemovedOnlyWithinTenMinutesThere: adding and
// removing need an unlock on that device, with the code or a passkey, in
// the last ten minutes, and the device still open; a challenge for using
// a passkey does not add one; ten is the most; the same passkey is never
// kept twice; and a removed passkey unlocks nothing.
func TestAPasskeyIsAddedOrRemovedOnlyWithinTenMinutesThere(t *testing.T) {
	u := newUnlockLab(t)
	auth := passkeytest.New(labParty, passkey.EdDSA, false)
	for _, from := range []netip.Addr{phoneAt, hisAt} {
		if b := u.begin(from, "add"); b.status != http.StatusConflict || b.say != "To add or remove a passkey, unlock again on this phone first." {
			t.Fatalf("before an unlock: %+v", b)
		}
	}
	u.unlock(phoneAt, u.codeOf(u.nigar))
	if b := u.begin(laptopAt, "add"); b.status != http.StatusConflict || b.say != "To add or remove a passkey, unlock again on this device first." {
		t.Fatalf("on the laptop: %+v", b)
	}
	// A challenge for using a passkey does not add one.
	use := u.begin(phoneAt, "unlock")
	if use.status != http.StatusConflict {
		t.Fatalf("an unlock challenge with no passkey: %+v", use)
	}
	add := u.begin(phoneAt, "add")
	c := auth.Create(unb64(t, add.Challenge), unb64(t, add.Handle))
	for label, body := range map[string]string{"no name": creationBody(c, ""), "a long name": creationBody(c, strings.Repeat("a", 41)),
		"a name on two lines": creationBody(c, "Nigar's\nphone")} {
		if w := u.on(call{method: "POST", path: "/api/passkey/add", from: phoneAt, body: body}); w.Code != http.StatusBadRequest || said(t, w).Field != "name" {
			t.Fatalf("%s: %d %s", label, w.Code, w.Body)
		}
	}
	if w := u.on(call{method: "POST", path: "/api/passkey/add", from: phoneAt, body: creationBody(c, "Phone")}); w.Code != http.StatusOK {
		t.Fatal(w.Code, w.Body)
	}
	// A challenge for unlocking does not add one.
	use = u.begin(phoneAt, "unlock")
	other := passkeytest.New(labParty, passkey.ES256, false).Create(unb64(t, use.Challenge), unb64(t, add.Handle))
	if w := u.on(call{method: "POST", path: "/api/passkey/add", from: phoneAt, body: creationBody(other, "Other")}); w.Code != http.StatusBadRequest || said(t, w).Say != sayPasskeyNew {
		t.Fatalf("an unlock challenge added: %d %s", w.Code, w.Body)
	}
	if r := u.audit()[0]; r.Outcome != audit.Refused ||
		r.Say != "Borte refused a new passkey for Nigar on Phone (10.77.0.20, Nigar's): its challenge was not one Borte gave this device to add one, or it had ended." {
		t.Fatalf("audit: %+v", r)
	}
	// The same passkey again, with a new challenge.
	again := u.begin(phoneAt, "add")
	if len(again.IDs) != 1 || again.Handle != add.Handle {
		t.Fatalf("%+v", again)
	}
	c2 := c
	c2.ClientData = passkeytest.ClientData("webauthn.create", unb64(t, again.Challenge), labParty.Origin)
	if w := u.on(call{method: "POST", path: "/api/passkey/add", from: phoneAt, body: creationBody(c2, "Again")}); w.Code != http.StatusConflict || said(t, w).Say != sayPasskeyTaken {
		t.Fatalf("the same passkey twice: %d %s", w.Code, w.Body)
	}
	// A refused one is recorded, and counts nothing.
	bad := u.begin(phoneAt, "add")
	c3 := auth.Create(unb64(t, bad.Challenge), unb64(t, bad.Handle))
	c3.ClientData = passkeytest.ClientData("webauthn.create", unb64(t, bad.Challenge), "https://wiki."+name)
	if w := u.on(call{method: "POST", path: "/api/passkey/add", from: phoneAt, body: creationBody(c3, "Wiki")}); w.Code != http.StatusBadRequest {
		t.Fatalf("another origin: %d %s", w.Code, w.Body)
	}
	if r := u.audit()[0]; r.Action != "passkey-add" || r.Outcome != audit.Refused ||
		r.Say != "Borte refused a new passkey for Nigar on Phone (10.77.0.20, Nigar's): it did not check." || u.codeState(u.nigar).Failures != 0 {
		t.Fatalf("audit: %+v", r)
	}
	// Up to ten.
	for i := 2; i <= passkey.Max; i++ {
		if _, w := u.addPasskey(phoneAt, passkeytest.New(labParty, passkey.ES256, true), fmt.Sprint("Key ", i)); w.Code != http.StatusOK {
			t.Fatalf("passkey %d: %d %s", i, w.Code, w.Body)
		}
	}
	if b := u.begin(phoneAt, "add"); b.status != http.StatusConflict || b.say != sayPasskeysFull {
		t.Fatalf("an eleventh: %+v", b)
	}
	// Ten kept, the last of them saved here since the unlock: nothing offers
	// another, nor says why not.
	showsNot(t, "the full page", u.page(phoneAt), "You have ten passkeys", "data-keep")

	// Ten minutes on, or once the phone is locked, nothing is added or
	// removed, and the page says how to.
	first := c.ID
	removeBody := `{"id":"` + b64.EncodeToString(first) + `"}`
	u.now = u.now.Add(10 * time.Minute)
	if w := u.on(call{method: "POST", path: "/api/passkey/remove", from: phoneAt, body: removeBody}); w.Code != http.StatusConflict {
		t.Fatalf("removing late: %d %s", w.Code, w.Body)
	}
	page := u.page(phoneAt)
	shows(t, "the page later", page, "To add or remove a passkey, unlock again on this phone.")
	showsNot(t, "the page later", page, "data-passkey-remove", "data-passkey-add")
	u.now = u.now.Add(-time.Minute)
	u.peers[peerIndex(u, phoneAt)].Unlocked = 0
	if w := u.on(call{method: "POST", path: "/api/passkey/remove", from: phoneAt, body: removeBody}); w.Code != http.StatusConflict {
		t.Fatalf("removing on a locked phone: %d %s", w.Code, w.Body)
	}
	// Unlocked again with a passkey, within the ten minutes: it goes.
	if w := u.usePasskey(phoneAt, auth, first); w.Code != http.StatusOK {
		t.Fatal(w.Code, w.Body)
	}
	if w := u.on(call{method: "POST", path: "/api/passkey/remove", from: laptopAt, body: removeBody}); w.Code != http.StatusConflict {
		t.Fatalf("removing from the laptop: %d %s", w.Code, w.Body)
	}
	if w := u.on(call{method: "POST", path: "/api/passkey/remove", from: phoneAt, body: removeBody}); w.Code != http.StatusOK {
		t.Fatalf("removing: %d %s", w.Code, w.Body)
	}
	if r := u.audit()[0]; r.Action != "passkey-remove" || r.Say != "Nigar removed their passkey Phone, on Phone (10.77.0.20, Nigar's)." {
		t.Fatalf("audit: %+v", r)
	}
	if w := u.on(call{method: "POST", path: "/api/passkey/remove", from: phoneAt, body: removeBody}); w.Code != http.StatusNotFound {
		t.Fatalf("removing twice: %d %s", w.Code, w.Body)
	}
	// A removed passkey unlocks nothing, and the window stays open.
	if len(u.passkeysOf(u.nigar)) != passkey.Max-1 || u.peers[peerIndex(u, phoneAt)].Unlocked == 0 {
		t.Fatal("removing took more, or locked the phone")
	}
	u.lockAll()
	b := u.begin(phoneAt, "unlock")
	if w := u.on(call{method: "POST", path: "/api/passkey/unlock", from: phoneAt, body: assertionBody(auth.Get(unb64(t, b.Challenge), first))}); w.Code != http.StatusUnauthorized {
		t.Fatalf("a removed passkey: %d %s", w.Code, w.Body)
	}
	// Rauf cannot remove Nigar's.
	u.unlock(hisAt, u.codeOf(u.rauf))
	second := `{"id":"` + b64.EncodeToString(u.passkeysOf(u.nigar)[0].ID) + `"}`
	if w := u.on(call{method: "POST", path: "/api/passkey/remove", from: hisAt, body: second}); w.Code != http.StatusNotFound {
		t.Fatalf("Rauf removing Nigar's: %d %s", w.Code, w.Body)
	}
}

// TestPasskeyRequestsAreReadWhole: a request missing a part, with one more,
// a part not in base64url or past its bound, a user handle of another
// size, or an algorithm in another form is refused unread: nothing is
// counted, recorded or taken, and the challenge still works. An empty user
// handle is the browser saying it has none, which is read
// (TestAPasskeyWithNoUserHandleUnlocks); a missing one is not.
func TestPasskeyRequestsAreReadWhole(t *testing.T) {
	u := newUnlockLab(t)
	auth := passkeytest.New(labParty, passkey.ES256, false)
	u.unlock(phoneAt, u.codeOf(u.nigar))
	id, _ := u.addPasskey(phoneAt, auth, "Phone")
	u.lockAll()
	b := u.begin(phoneAt, "unlock")
	good := auth.Get(unb64(t, b.Challenge), id)
	var whole map[string]string
	_ = json.Unmarshal([]byte(assertionBody(good)), &whole)
	edit := func(f func(m map[string]string)) string {
		m := map[string]string{}
		for k, v := range whole {
			m[k] = v
		}
		f(m)
		out, _ := json.Marshal(m)
		return string(out)
	}
	records := len(u.audit())
	for label, body := range map[string]string{
		"no handle":       edit(func(m map[string]string) { delete(m, "handle") }),
		"a short handle":  edit(func(m map[string]string) { m["handle"] = b64.EncodeToString(good.UserHandle[:16]) }),
		"a padded handle": edit(func(m map[string]string) { m["handle"] = "==" }),
		"one more part":   edit(func(m map[string]string) { m["code"] = "123456" }),
		"padded":          edit(func(m map[string]string) { m["id"] += "==" }),
		"standard base64": edit(func(m map[string]string) {
			m["signature"] = strings.ReplaceAll(strings.ReplaceAll(m["signature"], "-", "+"), "_", "/") + "+/"
		}),
		"a long signature":      edit(func(m map[string]string) { m["signature"] = b64.EncodeToString(make([]byte, passkey.SignatureMax+1)) }),
		"short auth data":       edit(func(m map[string]string) { m["auth"] = b64.EncodeToString(good.AuthData[:36]) }),
		"no challenge":          edit(func(m map[string]string) { m["client"] = b64.EncodeToString([]byte(`{"type":"webauthn.get"}`)) }),
		"long client data":      edit(func(m map[string]string) { m["client"] = b64.EncodeToString(make([]byte, passkey.ClientMax+1)) }),
		"not JSON":              "id=1",
		"a number":              strings.Replace(assertionBody(good), `"handle":"`, `"x":1,"handle":"`, 1),
		"the handle twice":      strings.Replace(assertionBody(good), `{`, `{"handle":"`+whole["handle"]+`",`, 1),
		"past the body's bound": `{"id":"` + strings.Repeat("A", maxPasskeyJSON) + `"}`,
	} {
		if w := u.on(call{method: "POST", path: "/api/passkey/unlock", from: phoneAt, body: body}); w.Code != http.StatusBadRequest || said(t, w).Say != sayRead {
			t.Fatalf("%s: %d %s", label, w.Code, w.Body)
		}
	}
	u.netd.took()
	if len(u.audit()) != records || u.codeState(u.nigar).Failures != 0 {
		t.Fatal("a malformed request counted or was recorded")
	}
	if w := u.on(call{method: "POST", path: "/api/passkey/unlock", from: phoneAt, body: assertionBody(good)}); w.Code != http.StatusOK {
		t.Fatalf("the challenge after them: %d %s", w.Code, w.Body)
	}

	// Adding: the algorithm in its one form, and a key past its bound.
	u.now = u.now.Add(factor.Step * time.Second)
	if w := u.unlock(laptopAt, u.codeOf(u.nigar)); w.Code != http.StatusOK {
		t.Fatal(w.Code, w.Body)
	}
	add := u.begin(laptopAt, "add")
	if add.status != http.StatusOK {
		t.Fatal(add)
	}
	c := passkeytest.New(labParty, passkey.ES256, false).Create(unb64(t, add.Challenge), unb64(t, add.Handle))
	var parts map[string]string
	_ = json.Unmarshal([]byte(creationBody(c, "Laptop")), &parts)
	for label, change := range map[string]func(m map[string]string){
		"alg with a plus":    func(m map[string]string) { m["alg"] = "+7" },
		"alg with a zero":    func(m map[string]string) { m["alg"] = "-07" },
		"alg in words":       func(m map[string]string) { m["alg"] = "ES256" },
		"an alg Borte lacks": func(m map[string]string) { m["alg"] = "-35" },
		"no key":             func(m map[string]string) { delete(m, "key") },
		"a long key":         func(m map[string]string) { m["key"] = b64.EncodeToString(make([]byte, passkey.KeyMax+1)) },
	} {
		m := map[string]string{}
		for k, v := range parts {
			m[k] = v
		}
		change(m)
		body, _ := json.Marshal(m)
		records := len(u.audit())
		if w := u.on(call{method: "POST", path: "/api/passkey/add", from: laptopAt, body: string(body)}); w.Code != http.StatusBadRequest || said(t, w).Say != sayRead || len(u.audit()) != records {
			t.Fatalf("%s: %d %s", label, w.Code, w.Body)
		}
	}
	if w := u.on(call{method: "POST", path: "/api/passkey/add", from: laptopAt, body: creationBody(c, "Laptop")}); w.Code != http.StatusOK {
		t.Fatalf("the challenge after them: %d %s", w.Code, w.Body)
	}
}

// TestPasskeyChallengesAreBounded: eight wait for a device at most, then the
// page is asked to wait; another device still gets its own. A device that
// is no one's gets none.
func TestPasskeyChallengesAreBounded(t *testing.T) {
	u := newUnlockLab(t)
	auth := passkeytest.New(labParty, passkey.ES256, false)
	u.unlock(phoneAt, u.codeOf(u.nigar))
	u.addPasskey(phoneAt, auth, "Phone")
	u.lockAll()
	for i := 1; i <= passkey.PerHolder; i++ {
		if b := u.begin(phoneAt, "unlock"); b.status != http.StatusOK {
			t.Fatalf("%d: %+v", i, b)
		}
	}
	w := u.on(call{method: "POST", path: "/api/passkey/unlock/begin", from: phoneAt, body: `{}`})
	if w.Code != http.StatusTooManyRequests || said(t, w).Say != sayPasskeysBusy || w.Header().Get("Retry-After") != "60" {
		t.Fatalf("a fifth: %d %s %v", w.Code, w.Body, w.Header())
	}
	if b := u.begin(laptopAt, "unlock"); b.status != http.StatusOK {
		t.Fatalf("the laptop: %+v", b)
	}
	for label, at := range map[string]netip.Addr{"no one's": freeAt, "no device": netip.MustParseAddr("10.77.0.99")} {
		for _, kind := range []string{"unlock", "add"} {
			if b := u.begin(at, kind); b.status != http.StatusForbidden {
				t.Fatalf("%s, %s: %+v", label, kind, b)
			}
		}
	}
	// Sona has no code, so no passkey.
	if b := u.begin(sonaAt, "unlock"); b.status != http.StatusConflict || b.say != sayNoCode {
		t.Fatalf("Sona: %+v", b)
	}
}
