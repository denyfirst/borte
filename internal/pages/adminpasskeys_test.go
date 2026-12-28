package pages

import (
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/admins"
	"github.com/denyfirst/borte/internal/audit"
	"github.com/denyfirst/borte/internal/factor"
	"github.com/denyfirst/borte/internal/notice"
	"github.com/denyfirst/borte/internal/passkey"
	"github.com/denyfirst/borte/internal/passkey/passkeytest"
	"github.com/denyfirst/borte/internal/session"
)

// adminKey is an admin's passkey as a test holds it: the authenticator
// that keeps it, and its ID.
type adminKey struct {
	auth *passkeytest.Authenticator
	id   []byte
}

// keepAdminKey keeps a passkey on one device for who, named keyName.
func (l *lab) keepAdminKey(who, keyName string) adminKey {
	l.t.Helper()
	auth := passkeytest.New(labParty, passkey.ES256, false)
	return adminKey{auth: auth, id: l.keepPasskeyOf(passkey.Admin(l.record(who).ID), keyName, auth)}
}

// challenged sends c, which asks for a challenge, and reads the answer.
func (l *lab) challenged(c call) begun {
	l.t.Helper()
	w := l.do(c)
	b := begun{status: w.Code}
	if w.Code == http.StatusOK {
		if err := json.Unmarshal(w.Body.Bytes(), &b); err != nil {
			l.t.Fatal(err)
		}
		return b
	}
	b.say = said(l.t, w).Say
	return b
}

// signInBegin asks for a challenge to sign in with a passkey, on the
// device at from.
func (l *lab) signInBegin(from netip.Addr) begun {
	l.t.Helper()
	return l.challenged(call{method: "POST", path: "/api/sign-in/passkey/begin", from: from, body: `{}`})
}

// useBegin asks for a challenge to use a passkey in the session token holds.
func (l *lab) useBegin(token, csrf string, from netip.Addr) begun {
	l.t.Helper()
	return l.challenged(call{method: "POST", path: "/api/passkeys/use/begin", from: from, cookie: token, body: `{}`, header: map[string]string{CSRFHeader: csrf}})
}

// signed is k used for the challenge b gave, as the page sends it.
func (l *lab) signed(b begun, k adminKey) string {
	l.t.Helper()
	if b.status != http.StatusOK {
		l.t.Fatalf("no challenge: %d %s", b.status, b.say)
	}
	return assertionBody(k.auth.Get(unb64(l.t, b.Challenge), k.id))
}

// signInWith signs in with body on the device at from.
func (l *lab) signInWith(from netip.Addr, body string) *httptest.ResponseRecorder {
	l.t.Helper()
	return l.do(call{method: "POST", path: "/api/sign-in/passkey", from: from, body: body})
}

// usedNow is the passkey k of who as the store keeps it.
func (l *lab) usedNow(who string, k adminKey) passkey.Passkey {
	l.t.Helper()
	var got passkey.Passkey
	if err := l.db.View(func(tx *bolt.Tx) (err error) {
		got, err = passkey.Get(tx, passkey.Admin(l.record(who).ID), k.id)
		return err
	}); err != nil {
		l.t.Fatal(err)
	}
	return got
}

// cookieOf is the session's token an answer sets, or "".
func cookieOf(w *httptest.ResponseRecorder) string {
	for _, c := range w.Result().Cookies() {
		if c.Name == SessionCookie {
			return c.Value
		}
	}
	return ""
}

// TestAnAdminSignsInWithTheirPasskey: on their admin device an admin is
// offered their own passkeys, and one of them signs them in as their code
// does: a session with a fresh factor, its strict cookie, and their device
// unlocked, each said in the audit log with the passkey's name. A
// challenge is used once.
func TestAnAdminSignsInWithTheirPasskey(t *testing.T) {
	l := newLab(t)
	l.leylasLaptop()
	k := l.keepAdminKey("Leyla Aliyeva", "Leyla's key")
	l.keepAdminKey("Kamal", "Kamal's key")
	l.netd.took()

	b := l.signInBegin(leylaAt)
	if b.status != http.StatusOK || len(b.IDs) != 1 || b.IDs[0] != b64.EncodeToString(k.id) || b.Handle != "" || b.User != "" {
		t.Fatalf("Leyla was offered %+v", b)
	}
	body := l.signed(b, k)
	w := l.signInWith(leylaAt, body)
	if w.Code != http.StatusOK || said(t, w).Next != "/" {
		t.Fatalf("signing in: %d %s", w.Code, w.Body)
	}
	if c := w.Header().Get("Set-Cookie"); !strings.Contains(c, "; Path=/; Max-Age=28800; HttpOnly; Secure; SameSite=Strict") {
		t.Fatalf("the cookie: %q", c)
	}
	token := cookieOf(w)
	if s, err := l.sessions.Find(token, leylaAt, l.now); err != nil || !s.IsFresh(l.now) {
		t.Fatalf("the session: %v, fresh %v", err, s.IsFresh(l.now))
	}
	if a := l.record("Leyla Aliyeva"); a.SignedIn != l.now.Unix() || a.Failures != 0 {
		t.Fatalf("Leyla's record: %+v", a)
	}
	if kept := l.usedNow("Leyla Aliyeva", k); kept.Count != 1 || kept.Used != l.now.Unix() {
		t.Fatalf("the passkey's use was not noted: %+v", kept)
	}
	if got := l.unlocked(); len(got) != 1 || got[0].Addr != leylaAt || got[0].Until != l.now.Add(4*time.Hour).Unix() {
		t.Fatalf("unlocked %+v", got)
	}
	all := l.audit()
	if all[0].Action != "unlock" ||
		all[0].Say != "Leyla Aliyeva unlocked Laptop (10.77.0.10, Leyla's) by signing in with their passkey Leyla's key, until "+l.now.Add(4*time.Hour).UTC().Format("2 Jan 2006 15:04 UTC")+"." ||
		all[1].Action != "sign-in" || all[1].Outcome != audit.Done || all[1].Actor != "Leyla Aliyeva" || all[1].Device != leylaAt ||
		all[1].Say != "Leyla Aliyeva signed in with their passkey Leyla's key." {
		t.Fatalf("%+v\n%+v", all[0], all[1])
	}
	// The session works.
	if page := l.do(call{method: "GET", path: "/gate", from: leylaAt, cookie: token}); page.Code != http.StatusOK {
		t.Fatalf("the gate's page: %d", page.Code)
	}

	// The same answer again finds no challenge, and counts as a wrong code.
	w = l.signInWith(leylaAt, body)
	if w.Code != http.StatusUnauthorized ||
		said(t, w).Say != "Borte did not take that passkey. Choose another, or type your code. 4 more wrong tries close sign-in for 15 minutes." {
		t.Fatalf("the same answer again: %d %s", w.Code, w.Body)
	}
	if r := l.audit()[0]; r.Action != "sign-in" || r.Outcome != audit.Refused ||
		r.Say != "Borte refused a passkey for Leyla Aliyeva: its challenge was not one Borte gave this admin device to sign in, or it had ended." {
		t.Fatalf("%+v", r)
	}
	if l.record("Leyla Aliyeva").Failures != 1 || l.usedNow("Leyla Aliyeva", k).Count != 1 {
		t.Fatal("the same answer again was not counted, or used the passkey")
	}
}

// TestAnAdminsPasskeyWithNoUserHandleSignsIn: as on the unlock page
// (TestAPasskeyWithNoUserHandleUnlocks), a browser that sends no user
// handle still signs the admin in with their passkey, and confirms with
// it; another admin's passkey sent with no handle is refused and counted.
func TestAnAdminsPasskeyWithNoUserHandleSignsIn(t *testing.T) {
	l := newLab(t)
	l.leylasLaptop()
	k := l.keepAdminKey("Leyla Aliyeva", "Leyla's key")
	kamal := l.keepAdminKey("Kamal", "Kamal's key")
	l.netd.took()

	noHandle := func(b begun, k adminKey) string {
		t.Helper()
		if b.status != http.StatusOK {
			t.Fatalf("no challenge: %d %s", b.status, b.say)
		}
		a := k.auth.Get(unb64(t, b.Challenge), k.id)
		a.UserHandle = nil
		return assertionBody(a)
	}
	w := l.signInWith(leylaAt, noHandle(l.signInBegin(leylaAt), kamal))
	if w.Code != http.StatusUnauthorized || l.record("Leyla Aliyeva").Failures != 1 || l.record("Kamal").Failures != 0 {
		t.Fatalf("Kamal's passkey with no handle: %d %s", w.Code, w.Body)
	}
	w = l.signInWith(leylaAt, noHandle(l.signInBegin(leylaAt), k))
	if w.Code != http.StatusOK || said(t, w).Next != "/" {
		t.Fatalf("signing in with no handle: %d %s", w.Code, w.Body)
	}
	if a := l.record("Leyla Aliyeva"); a.SignedIn != l.now.Unix() || a.Failures != 0 {
		t.Fatalf("Leyla's record: %+v", a)
	}
	if kept := l.usedNow("Leyla Aliyeva", k); kept.Count != 1 || kept.Used != l.now.Unix() {
		t.Fatalf("the passkey's use was not noted: %+v", kept)
	}
	if r := l.audit()[1]; r.Action != "sign-in" || r.Say != "Leyla Aliyeva signed in with their passkey Leyla's key." {
		t.Fatalf("%+v", r)
	}

	token, csrf := l.signIn("Leyla Aliyeva", leylaAt)
	l.now = l.now.Add(11 * time.Minute)
	res := l.change(token, csrf, "/api/fresh/passkey", noHandle(l.useBegin(token, csrf, leylaAt), k))
	if res.Code != http.StatusOK || said(t, res).FreshUntil != l.now.Add(session.FreshFor).Unix() {
		t.Fatalf("confirming with no handle: %d %s", res.Code, res.Body)
	}
	if r := l.audit()[0]; r.Action != "fresh-code" || r.Outcome != audit.Done || r.Say != "Leyla Aliyeva confirmed with their passkey Leyla's key." {
		t.Fatalf("%+v", r)
	}
}

// TestAnAdminUsesOnlyTheirOwnPasskeys: an admin device is offered its own
// admin's passkeys, and takes no other: not another admin's, not a
// person's, and not one answering a challenge given to another device or
// to a session. Each refusal counts for the admin of the device it came
// from, and no one else. A person's passkey never signs an admin in, and an
// admin's never unlocks a person: TestAnAdminsPasskeyUnlocksNoOne.
func TestAnAdminUsesOnlyTheirOwnPasskeys(t *testing.T) {
	l := newLab(t)
	w := newWorld(l)
	leyla := l.keepAdminKey("Leyla Aliyeva", "Leyla's key")
	kamal := l.keepAdminKey("Kamal", "Kamal's key")
	raufAuth := passkeytest.New(labParty, passkey.ES256, false)
	rauf := adminKey{auth: raufAuth, id: l.keepPasskeyOf(passkey.Person(w.rauf.ID), "Rauf's phone", raufAuth)}

	refused := func(label, body, why string, wrong int) {
		t.Helper()
		res := l.signInWith(leylaAt, body)
		if res.Code != http.StatusUnauthorized || cookieOf(res) != "" {
			t.Fatalf("%s: %d %s", label, res.Code, res.Body)
		}
		if r := l.audit()[0]; r.Outcome != audit.Refused || r.Actor != "Leyla Aliyeva" || r.Say != "Borte refused a passkey for Leyla Aliyeva: "+why+"." {
			t.Fatalf("%s: %+v", label, r)
		}
		if l.record("Leyla Aliyeva").Failures != wrong || l.record("Kamal").Failures != 0 {
			t.Fatalf("%s: counted %d for Leyla, %d for Kamal", label, l.record("Leyla Aliyeva").Failures, l.record("Kamal").Failures)
		}
	}
	refused("Kamal's passkey", l.signed(l.signInBegin(leylaAt), kamal), whyNotTheirs, 1)
	refused("Rauf's passkey", l.signed(l.signInBegin(leylaAt), rauf), whyNotTheirs, 2)
	if b := l.signInBegin(kamalAt); len(b.IDs) != 1 || b.IDs[0] != b64.EncodeToString(kamal.id) {
		t.Fatalf("Kamal's device was offered %+v", b)
	}
	refused("a challenge given to Kamal's device", l.signed(l.signInBegin(kamalAt), leyla), whySignInChallenge, 3)
	refused("a challenge given to her session", l.signed(l.useBegin(w.token, w.csrf, leylaAt), leyla), whySignInChallenge, 4)
	if l.usedNow("Leyla Aliyeva", leyla).Count != 0 || l.usedNow("Kamal", kamal).Count != 0 {
		t.Fatal("a refused passkey was used")
	}

	// A device that is no admin's gets no challenge, and nothing is counted.
	if b := l.signInBegin(otherAt); b.status != http.StatusForbidden || b.say != sayNotAdmin {
		t.Fatalf("a device that is no admin's: %+v", b)
	}
	res := l.signInWith(otherAt, l.signed(l.signInBegin(leylaAt), leyla))
	if res.Code != http.StatusForbidden || l.record("Leyla Aliyeva").Failures != 4 {
		t.Fatalf("from a device that is no admin's: %d %s", res.Code, res.Body)
	}
	// Leyla's device out of the admin-device set signs no one in.
	key := l.inSet[leylaAt]
	delete(l.inSet, leylaAt)
	if b := l.signInBegin(leylaAt); b.status != http.StatusForbidden {
		t.Fatalf("out of the set: %+v", b)
	}
	l.inSet[leylaAt] = key

	// An admin with no passkey is told to type their code.
	l2 := newLab(t)
	if b := l2.signInBegin(leylaAt); b.status != http.StatusConflict || b.say != sayNoAdminPasskey {
		t.Fatalf("no passkey: %+v", b)
	}
}

// TestAnAdminsPasskeyUnlocksNoOne: on the unlock page an admin's passkey,
// on a device of a person, is not one of theirs; on the sign-in page a
// person's passkey is not the admin's.
func TestAnAdminsPasskeyUnlocksNoOne(t *testing.T) {
	u := newUnlockLab(t)
	leyla := u.keepAdminKey("Leyla Aliyeva", "Leyla's key")
	u.unlock(hisAt, u.codeOf(u.rauf))
	raufAuth := passkeytest.New(labParty, passkey.ES256, false)
	his, w := u.addPasskey(hisAt, raufAuth, "Rauf's phone")
	if w.Code != http.StatusOK {
		t.Fatal(w.Code, w.Body)
	}
	u.now = u.now.Add(unlock10)
	u.lockAll()
	u.netd.took()

	b := u.begin(hisAt, "unlock")
	w = u.on(call{method: "POST", path: "/api/passkey/unlock", from: hisAt, body: assertionBody(leyla.auth.Get(unb64(t, b.Challenge), leyla.id))})
	if w.Code != http.StatusUnauthorized || len(u.unlocks()) != 0 || u.codeState(u.rauf).Failures != 1 ||
		u.audit()[0].Say != "Borte refused a passkey for Rauf on Phone (10.77.0.22, Rauf's): it is not one of theirs." {
		t.Fatalf("Leyla's passkey on Rauf's phone: %d %s %+v", w.Code, w.Body, u.audit()[0])
	}

	res := u.signInWith(leylaAt, u.signed(u.signInBegin(leylaAt), adminKey{auth: raufAuth, id: his}))
	if res.Code != http.StatusUnauthorized || cookieOf(res) != "" || u.record("Leyla Aliyeva").Failures != 1 ||
		u.audit()[0].Say != "Borte refused a passkey for Leyla Aliyeva: "+whyNotTheirs+"." {
		t.Fatalf("Rauf's passkey signing Leyla in: %d %s %+v", res.Code, res.Body, u.audit()[0])
	}
}

// TestAdminPasskeyChallengesAreHeldByTheirDeviceOrSession: a challenge to
// sign in is the admin device's, one to use a passkey in a session is that
// session's, and neither is one to add a passkey; each ends after two
// minutes, and a session's ends with it.
func TestAdminPasskeyChallengesAreHeldByTheirDeviceOrSession(t *testing.T) {
	l := newLab(t)
	k := l.keepAdminKey("Leyla Aliyeva", "Leyla's key")
	l.keepAdminKey("Kamal", "Kamal's key")
	token, csrf := l.signIn("Leyla Aliyeva", leylaAt)
	kamal, kamalCSRF := l.signIn("Kamal", kamalAt)
	fresh := func(body string) *httptest.ResponseRecorder {
		return l.change(token, csrf, "/api/fresh/passkey", body)
	}
	wrong := 0
	refusedFresh := func(label, body, why string) {
		t.Helper()
		wrong++
		res := fresh(body)
		if res.Code != http.StatusUnauthorized || l.record("Leyla Aliyeva").Failures != wrong {
			t.Fatalf("%s: %d %s", label, res.Code, res.Body)
		}
		if r := l.audit()[0]; r.Action != "fresh-code" || r.Outcome != audit.Refused || r.Say != "Borte refused a passkey for Leyla Aliyeva: "+why+"." {
			t.Fatalf("%s: %+v", label, r)
		}
	}
	refusedFresh("a sign-in challenge", l.signed(l.signInBegin(leylaAt), k), whySessionChallenge)
	refusedFresh("a challenge to add one", l.signed(l.ownBegin(token, csrf, leylaAt), k), whySessionChallenge)
	refusedFresh("Kamal's session's challenge", l.signed(l.useBegin(kamal, kamalCSRF, kamalAt), k), whySessionChallenge)
	late := l.useBegin(token, csrf, leylaAt)
	l.now = l.now.Add(passkey.UsingLife)
	refusedFresh("an ended challenge", l.signed(late, k), whySessionChallenge)

	// A challenge of a session that ended is not the next session's.
	before := l.useBegin(token, csrf, leylaAt)
	if res := l.change(token, csrf, "/api/sign-out", `{}`); res.Code != http.StatusOK {
		t.Fatal(res.Code, res.Body)
	}
	l.now = l.now.Add(factor.Step * time.Second)
	token, csrf = l.signIn("Leyla Aliyeva", leylaAt)
	wrong = 0
	refusedFresh("the last session's challenge", l.signed(before, k), whySessionChallenge)

	// A right one makes the session fresh again.
	if res := fresh(l.signed(l.useBegin(token, csrf, leylaAt), k)); res.Code != http.StatusOK {
		t.Fatal(res.Code, res.Body)
	}
	if l.record("Leyla Aliyeva").Failures != 0 {
		t.Fatal("a right passkey did not start the count anew")
	}
}

// TestAPasskeyMakesASessionFresh: "Use a passkey" where a fresh code is
// asked counts as a fresh code, for ten minutes, and leaves the sign-in
// time alone. An admin with no passkey is told to type their code, and a
// request that is not one whole passkey is refused unread and uncounted.
func TestAPasskeyMakesASessionFresh(t *testing.T) {
	l := newLab(t)
	k := l.keepAdminKey("Leyla Aliyeva", "Leyla's key")
	token, csrf := l.signIn("Leyla Aliyeva", leylaAt)
	signedIn := l.record("Leyla Aliyeva").SignedIn
	l.now = l.now.Add(11 * time.Minute)
	if s, _ := l.sessions.Find(token, leylaAt, l.now); s.IsFresh(l.now) {
		t.Fatal("still fresh")
	}
	b := l.useBegin(token, csrf, leylaAt)
	if b.status != http.StatusOK || len(b.IDs) != 1 || b.IDs[0] != b64.EncodeToString(k.id) {
		t.Fatalf("offered %+v", b)
	}
	good := l.signed(b, k)

	// Not one whole passkey: refused unread, and the challenge stays.
	other := assertionBody(k.auth.Get([]byte(strings.Repeat("x", passkey.ChallengeSize)), k.id))
	var fields map[string]string
	if err := json.Unmarshal([]byte(good), &fields); err != nil {
		t.Fatal(err)
	}
	without := func(f string) string {
		m := map[string]string{}
		for k, v := range fields {
			if k != f {
				m[k] = v
			}
		}
		out, _ := json.Marshal(m)
		return string(out)
	}
	bad := []string{``, `{}`, `[]`, `{"code":"123456"}`, good[:len(good)-1], strings.Replace(good, `{`, `{"code":"123456",`, 1),
		without("signature"), without("client"), without("id"), strings.Replace(good, fields["client"], b64.EncodeToString([]byte(`{"type":"webauthn.get"}`)), 1),
		strings.Replace(good, fields["id"], "!!", 1), strings.Repeat(" ", maxPasskeyJSON+1)}
	for _, body := range bad {
		before, records := l.objects(), len(l.all())
		if res := l.change(token, csrf, "/api/fresh/passkey", body); res.Code != http.StatusBadRequest || said(t, res).Say != sayRead {
			t.Fatalf("%.60s: %d %s", body, res.Code, res.Body)
		}
		l.untouched(body, before, records)
	}
	// A passkey answering another challenge is refused, and counts.
	if res := l.change(token, csrf, "/api/fresh/passkey", other); res.Code != http.StatusUnauthorized || l.record("Leyla Aliyeva").Failures != 1 {
		t.Fatalf("another challenge: %d %s", res.Code, res.Body)
	}

	res := l.change(token, csrf, "/api/fresh/passkey", good)
	if res.Code != http.StatusOK || said(t, res).FreshUntil != l.now.Add(session.FreshFor).Unix() {
		t.Fatalf("a passkey: %d %s", res.Code, res.Body)
	}
	if s, _ := l.sessions.Find(token, leylaAt, l.now); !s.IsFresh(l.now) {
		t.Fatal("the session is not fresh")
	}
	if a := l.record("Leyla Aliyeva"); a.SignedIn != signedIn || a.Failures != 0 {
		t.Fatalf("after a passkey: %+v", a)
	}
	if r := l.audit()[0]; r.Action != "fresh-code" || r.Outcome != audit.Done || r.Say != "Leyla Aliyeva confirmed with their passkey Leyla's key." {
		t.Fatalf("%+v", r)
	}
	// Without a session, no challenge is given and no passkey taken.
	if w := l.do(call{method: "POST", path: "/api/passkeys/use/begin", from: leylaAt, body: `{}`, header: map[string]string{CSRFHeader: csrf}}); w.Code != http.StatusUnauthorized {
		t.Fatalf("no session: %d", w.Code)
	}

	// Kamal keeps no passkey: he is told to type his code.
	kamal, kamalCSRF := l.signIn("Kamal", kamalAt)
	if b := l.useBegin(kamal, kamalCSRF, kamalAt); b.status != http.StatusConflict || b.say != sayNoAdminPasskey {
		t.Fatalf("Kamal: %+v", b)
	}
}

// TestRefusedAdminPasskeysCloseSignIn: a refused passkey counts as a
// wrong code, and the answer says how many tries are left; the fifth in a
// row closes sign-in, and while it is closed no challenge is given and no
// passkey is checked, a right one with a challenge from before neither,
// and no code is taken.
func TestRefusedAdminPasskeysCloseSignIn(t *testing.T) {
	l := newLab(t)
	k := l.keepAdminKey("Leyla Aliyeva", "Leyla's key")
	token, csrf := l.signIn("Leyla Aliyeva", leylaAt)
	kept := l.signed(l.useBegin(token, csrf, leylaAt), k)
	never := func() string {
		ch := make([]byte, passkey.ChallengeSize)
		_, _ = rand.Read(ch)
		return assertionBody(k.auth.Get(ch, k.id))
	}
	for i := 1; i <= admins.FreeWrong; i++ {
		res := l.signInWith(leylaAt, never())
		left := admins.FreeWrong - i
		switch {
		case left > 1:
			if res.Code != http.StatusUnauthorized ||
				said(t, res).Say != "Borte did not take that passkey. Choose another, or type your code. "+strconv.Itoa(left)+" more wrong tries close sign-in for 15 minutes." {
				t.Fatalf("%d: %d %s", i, res.Code, res.Body)
			}
		case left == 1:
			if res.Code != http.StatusUnauthorized ||
				said(t, res).Say != "Borte did not take that passkey. Choose another, or type your code. One more wrong try closes sign-in for 15 minutes." {
				t.Fatalf("%d: %d %s", i, res.Code, res.Body)
			}
		default:
			until := l.now.Add(admins.WaitAfter(admins.FreeWrong))
			if res.Code != http.StatusTooManyRequests || said(t, res).Until != until.Unix() || res.Header().Get("Retry-After") != "900" {
				t.Fatalf("the fifth: %d %s", res.Code, res.Body)
			}
			if r := l.audit()[0]; r.Outcome != audit.Refused ||
				r.Say != "Borte refused a passkey for Leyla Aliyeva: "+whySignInChallenge+". It was the fifth wrong try in a row, so their sign-in is closed until "+clock(until)+"." {
				t.Fatalf("%+v", r)
			}
			toldAs(t, l.audit()[0], notice.AdminClosed)
			toldAs(t, l.audit()[1], 0)
		}
	}
	records := len(l.all())
	if b := l.signInBegin(leylaAt); b.status != http.StatusTooManyRequests {
		t.Fatalf("a challenge while closed: %+v", b)
	}
	if b := l.useBegin(token, csrf, leylaAt); b.status != http.StatusTooManyRequests {
		t.Fatalf("a session's challenge while closed: %+v", b)
	}
	for _, path := range []string{"/api/fresh/passkey", "/api/unlock/passkey", "/api/everyone-out/passkey"} {
		if res := l.change(token, csrf, path, kept); res.Code != http.StatusTooManyRequests && !(path == "/api/unlock/passkey" && res.Code == http.StatusConflict) {
			t.Fatalf("%s while closed: %d %s", path, res.Code, res.Body)
		}
	}
	if res := l.do(call{method: "POST", path: "/api/sign-in", from: leylaAt, body: `{"code":"` + l.code("Leyla Aliyeva") + `"}`}); res.Code != http.StatusTooManyRequests {
		t.Fatalf("a code while closed: %d", res.Code)
	}
	if len(l.all()) != records || l.usedNow("Leyla Aliyeva", k).Count != 0 || l.record("Leyla Aliyeva").Failures != admins.FreeWrong {
		t.Fatal("something was checked or counted while closed")
	}
	// The challenge kept from before was not taken: once sign-in opens, it
	// is still Leyla's until it ends.
	l.now = l.now.Add(time.Minute)
	if res := l.change(token, csrf, "/api/fresh/passkey", kept); res.Code != http.StatusTooManyRequests {
		t.Fatal(res.Code, res.Body)
	}
}

// TestAPasskeyUnlocksAgainAndSendsEveryoneOut: "Unlock again" and
// "Everyone out" take a passkey used in their own dialog as they take a
// code. Unlocking again opens the admin's own device and makes the session
// fresh; a device with nothing to unlock is refused before the passkey is
// checked, so its challenge is not used up. Everyone out asks for a
// passkey every time, a fresh session or not.
func TestAPasskeyUnlocksAgainAndSendsEveryoneOut(t *testing.T) {
	l := newLab(t)
	l.leylasLaptop()
	k := l.keepAdminKey("Leyla Aliyeva", "Leyla's key")
	kk := l.keepAdminKey("Kamal", "Kamal's key")
	token, csrf := l.signIn("Leyla Aliyeva", leylaAt)
	l.now = l.now.Add(11 * time.Minute)
	l.netd.took()

	res := l.change(token, csrf, "/api/unlock/passkey", l.signed(l.useBegin(token, csrf, leylaAt), k))
	if res.Code != http.StatusOK || said(t, res).FreshUntil != l.now.Add(session.FreshFor).Unix() {
		t.Fatal(res.Code, res.Body)
	}
	if got := l.unlocked(); len(got) != 1 || got[0].Addr != leylaAt || got[0].Until != l.now.Add(4*time.Hour).Unix() {
		t.Fatalf("unlocked %+v", got)
	}
	all := l.audit()
	if all[0].Action != "unlock" ||
		all[0].Say != "Leyla Aliyeva unlocked Laptop (10.77.0.10, Leyla's) by using their passkey Leyla's key on the admin pages, until "+l.now.Add(4*time.Hour).UTC().Format("2 Jan 2006 15:04 UTC")+"." ||
		all[1].Action != "fresh-code" || all[1].Say != "Leyla Aliyeva confirmed with their passkey Leyla's key." {
		t.Fatalf("%+v\n%+v", all[0], all[1])
	}

	// Kamal's device has nothing to unlock: refused before his passkey is
	// checked, so its challenge still makes his session fresh.
	kamal, kamalCSRF := l.signIn("Kamal", kamalAt)
	body := l.signed(l.useBegin(kamal, kamalCSRF, kamalAt), kk)
	records := len(l.all())
	if res := l.change2(kamal, kamalCSRF, kamalAt, "/api/unlock/passkey", body); res.Code != http.StatusConflict || said(t, res).Say != sayNothingToUnlock || len(l.all()) != records {
		t.Fatal(res.Code, res.Body)
	}
	if res := l.change2(kamal, kamalCSRF, kamalAt, "/api/fresh/passkey", body); res.Code != http.StatusOK {
		t.Fatal(res.Code, res.Body)
	}

	// Everyone out, in a fresh session, still asks for a passkey or a code.
	if res := l.change(token, csrf, "/api/everyone-out/passkey", `{}`); res.Code != http.StatusBadRequest || len(l.admins()) != 2 {
		t.Fatal(res.Code, res.Body)
	}
	res = l.change(token, csrf, "/api/everyone-out/passkey", l.signed(l.useBegin(token, csrf, leylaAt), k))
	if r := said(t, res); res.Code != http.StatusOK || r.Next != "/sign-in" {
		t.Fatalf("%d %+v", res.Code, r)
	}
	if c := res.Header().Get("Set-Cookie"); !strings.Contains(c, "__Host-borte=; Path=/; Max-Age=0") {
		t.Fatalf("the cookie stays: %q", c)
	}
	if l.sessions.Count() != 0 || len(l.admins()) != 0 {
		t.Fatal("a session or an admin stays")
	}
	got := l.audit()
	if got[0].Action != "everyone-out" || got[0].Outcome != audit.Done ||
		got[1].Action != "fresh-code" || got[1].Say != "Leyla Aliyeva used their passkey Leyla's key to send everyone out." {
		t.Fatalf("%+v\n%+v", got[0], got[1])
	}
	// Her passkeys went with her.
	if err := l.db.View(func(tx *bolt.Tx) error {
		n, err := passkey.Count(tx, true)
		if err == nil && len(n) != 0 {
			t.Fatalf("admins' passkeys stay: %v", n)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

// change2 sends a change as the page on the device at from does.
func (l *lab) change2(token, csrf string, from netip.Addr, path, body string) *httptest.ResponseRecorder {
	l.t.Helper()
	return l.do(call{method: "POST", path: path, from: from, cookie: token, body: body, header: map[string]string{CSRFHeader: csrf}})
}

// TestThePagesOfferAnAdminsPasskeyFirst: an admin who keeps a passkey is
// offered it first on the sign-in page and in every dialog that asks for a
// code, with the code below it, as the approved designs draw them; an
// admin who keeps none sees the code alone, as before.
func TestThePagesOfferAnAdminsPasskeyFirst(t *testing.T) {
	l := newLab(t)
	l.leylasLaptop()
	signIn := l.do(call{method: "GET", path: "/sign-in", from: leylaAt}).Body.String()
	holds(t, signIn, `<input inputmode="numeric" autocomplete="one-time-code" aria-label="Digit 1" autofocus>`,
		`<button class="btn wide signin-go" type="submit">Sign in</button>`)
	if strings.Contains(signIn, "passkey") {
		t.Fatal("the sign-in page offers a passkey Leyla does not keep")
	}
	token, csrf := l.signIn("Leyla Aliyeva", leylaAt)
	gate := l.page(token, "/gate")
	holds(t, gate, `<h2 id="fresh-title">Confirm with a fresh code</h2>`, `title="Unlock again with a code"`,
		`<button class="btn danger" type="submit"><svg class="icon" aria-hidden="true"><use href="/assets/icons.svg#i-signout"/></svg>Send everyone out</button>`)
	if strings.Contains(gate, "data-passkey-use") {
		t.Fatal("a dialog offers a passkey Leyla does not keep")
	}

	l.keepAdminKey("Leyla Aliyeva", "Leyla's key")
	signIn = l.do(call{method: "GET", path: "/sign-in", from: kamalAt}).Body.String()
	if strings.Contains(signIn, "passkey") {
		t.Fatal("Kamal's device offers Leyla's passkey")
	}
	if res := l.change(token, csrf, "/api/sign-out", `{}`); res.Code != http.StatusOK {
		t.Fatal(res.Code, res.Body)
	}
	signIn = l.do(call{method: "GET", path: "/sign-in", from: leylaAt}).Body.String()
	holds(t, signIn, `<div class="ways" data-ways data-passkey-only hidden>`,
		`<button class="way go" type="button" data-passkey-use>`, `aria-controls="signin-code"`,
		`<div class="way-open" id="signin-code">`,
		`<input inputmode="numeric" autocomplete="one-time-code" aria-label="Digit 1">`,
		`<button class="btn wide signin-go" type="submit">Sign in</button>
          </div>`,
		`<button class="btn wide signin-go" type="submit" data-way="recovery" hidden>Sign in</button>`)
	for _, gone := range []string{"or type your code", "fingerprint, face or PIN", "Sign in with the code", "data-code-second"} {
		if strings.Contains(signIn, gone) {
			t.Fatalf("the sign-in page still says %q", gone)
		}
	}

	l.now = l.now.Add(factor.Step * time.Second)
	token, _ = l.signIn("Leyla Aliyeva", leylaAt)
	for _, path := range []string{"/gate", "/people", "/devices"} {
		page := l.page(token, path)
		holds(t, page, `<h2 id="fresh-title">Confirm it is you</h2>`,
			`aria-controls="fresh-code"`, `<div class="way-open" id="fresh-code">`,
			`<button class="btn wide" type="submit"><svg class="icon" aria-hidden="true"><use href="/assets/icons.svg#i-check"/></svg>Confirm</button>`,
			`title="Unlock again"`, `Your passkey or a code opens your places on this device for up to 4 hours from now`,
			`aria-controls="unlock-own-code"`, `<div class="way-open" id="unlock-own-code">`,
			`<button class="btn wide" type="submit"><svg class="icon" aria-hidden="true"><use href="/assets/icons.svg#i-unlock"/></svg>Unlock</button>`)
		if strings.Contains(page, "data-code-second") || strings.Contains(page, "or type your code") {
			t.Fatalf("%s still offers the code as a second button", path)
		}
	}
	holds(t, l.page(token, "/gate"),
		`<button class="way go danger" type="button" data-passkey-use>`, `aria-controls="out-code"`,
		`<button class="btn danger wide" type="submit"><svg class="icon" aria-hidden="true"><use href="/assets/icons.svg#i-signout"/></svg>Send everyone out</button>`)
}
