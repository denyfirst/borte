package session

import (
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

var (
	t0    = time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	here  = netip.MustParseAddr("10.77.0.10")
	there = netip.MustParseAddr("10.77.0.11")
	key   = [32]byte{1, 2, 3}
)

func start(t *testing.T, st *Store, admin string, at time.Time) (string, Session) {
	t.Helper()
	token, s, err := st.Start(admin, here, key, at, true)
	if err != nil {
		t.Fatal(err)
	}
	return token, s
}

func TestASessionIsFoundByItsTokenFromItsDeviceAlone(t *testing.T) {
	var st Store
	token, s := start(t, &st, "a1", t0)
	if len(token) != TokenLength || s.Admin != "a1" || s.Device != here || s.Key != key || !s.IsFresh(t0) {
		t.Fatalf("token %d letters, session %+v", len(token), s)
	}
	got, err := st.Find(token, here, t0.Add(time.Minute))
	if err != nil || got.Admin != "a1" || !got.Seen.Equal(t0.Add(time.Minute)) {
		t.Fatalf("Find = %+v, %v", got, err)
	}
	// Another address ends the session: the device's own next request
	// finds nothing either.
	if _, err := st.Find(token, there, t0.Add(2*time.Minute)); err != ErrMoved {
		t.Fatalf("from another address: %v, want ErrMoved", err)
	}
	if _, err := st.Find(token, here, t0.Add(3*time.Minute)); err != ErrNone {
		t.Fatalf("after the move: %v, want ErrNone", err)
	}
}

func TestATokenIsTheCookiesAloneAndKeptOnlyAsAHash(t *testing.T) {
	var st Store
	token, _ := start(t, &st, "a1", t0)
	for h, s := range st.open {
		if strings.Contains(string(h[:]), token) || s.CSRF() == token {
			t.Fatal("the store holds the token itself")
		}
	}
	// A token one letter off, of another length, padded, or not base64url
	// names nothing.
	flip := []byte(token)
	flip[10] ^= 1
	for _, bad := range []string{"", string(flip), token[:42], token + "A", token + "=", strings.Replace(token, token[:1], "+", 1), strings.Repeat("A", 43)} {
		if _, err := st.Find(bad, here, t0); err != ErrNone {
			t.Errorf("Find(%q) = %v, want ErrNone", bad, err)
		}
		if st.Refresh(bad, t0) || st.End(bad) {
			t.Errorf("%q refreshed or ended something", bad)
		}
	}
	// The last letter of 43 carries two bits that must be zero; a token
	// with them set decodes to the same bytes but is not the one given.
	last := strings.IndexByte(b64Alphabet, token[42])
	if last%4 == 0 {
		other := token[:42] + string(b64Alphabet[last+1])
		if _, err := st.Find(other, here, t0); err != ErrNone {
			t.Errorf("a second spelling of the token was taken: %v", err)
		}
	}
}

const b64Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

func TestASessionEndsIdleAndInAll(t *testing.T) {
	var st Store
	token, _ := start(t, &st, "a1", t0)
	if _, err := st.Find(token, here, t0.Add(Idle-time.Second)); err != nil {
		t.Fatalf("a second before idle: %v", err)
	}
	if _, err := st.Find(token, here, t0.Add(2*Idle-2*time.Second)); err != nil {
		t.Fatalf("a request keeps it open: %v", err)
	}
	if _, err := st.Find(token, here, t0.Add(3*Idle)); err != ErrNone {
		t.Fatalf("idle for a whole Idle: %v, want ErrNone", err)
	}

	// Busy all day, it still ends after Total.
	token, _ = start(t, &st, "a1", t0)
	at := t0
	for at.Before(t0.Add(Total - Idle/2)) {
		at = at.Add(Idle / 2)
		if _, err := st.Find(token, here, at); err != nil {
			t.Fatalf("at %v: %v", at.Sub(t0), err)
		}
	}
	if _, err := st.Find(token, here, t0.Add(Total)); err != ErrNone {
		t.Fatalf("at Total: %v, want ErrNone", err)
	}
}

// A page checking for changes peeks: it finds the session without keeping
// it open, so the session still ends 15 minutes after the last real
// request, however often the page checks. A peek holds Find's other rules.
func TestAPeekLeavesTheSessionIdle(t *testing.T) {
	var st Store
	token, _ := start(t, &st, "a1", t0)
	for at := t0.Add(15 * time.Second); at.Before(t0.Add(Idle)); at = at.Add(15 * time.Second) {
		got, err := st.Peek(token, here, at)
		if err != nil || !got.Seen.Equal(t0) || !got.Ends().Equal(t0.Add(Idle)) {
			t.Fatalf("a peek at %v: %+v, %v", at.Sub(t0), got, err)
		}
	}
	if _, err := st.Peek(token, here, t0.Add(Idle)); err != ErrNone {
		t.Fatalf("a peek once idle: %v, want ErrNone", err)
	}
	if _, err := st.Find(token, here, t0.Add(Idle)); err != ErrNone {
		t.Fatalf("idle, peeked at all along: %v, want ErrNone", err)
	}

	// A real request keeps it open; peeks after it leave it as it stood.
	token, _ = start(t, &st, "a1", t0)
	if _, err := st.Find(token, here, t0.Add(10*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if got, err := st.Peek(token, here, t0.Add(20*time.Minute)); err != nil || !got.Seen.Equal(t0.Add(10*time.Minute)) {
		t.Fatalf("a peek after a request: %+v, %v", got, err)
	}
	if _, err := st.Peek(token, here, t0.Add(25*time.Minute)); err != ErrNone {
		t.Fatalf("15 minutes after the request: %v, want ErrNone", err)
	}

	// From another address, a peek ends the session as Find does.
	token, _ = start(t, &st, "a1", t0)
	if got, err := st.Peek(token, there, t0.Add(time.Minute)); err != ErrMoved || got.Admin != "a1" {
		t.Fatalf("a peek from elsewhere: %+v, %v", got, err)
	}
	if _, err := st.Peek(token, here, t0.Add(2*time.Minute)); err != ErrNone {
		t.Fatalf("after a peek from elsewhere: %v, want ErrNone", err)
	}
	// So does age: a session busy all day ends after Total, peeks or not.
	token, _ = start(t, &st, "a1", t0)
	for at := t0.Add(Idle / 2); at.Before(t0.Add(Total)); at = at.Add(Idle / 2) {
		if _, err := st.Find(token, here, at); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := st.Peek(token, here, t0.Add(Total)); err != ErrNone {
		t.Fatalf("a peek at Total: %v, want ErrNone", err)
	}
	// A token that is not one finds nothing.
	for _, bad := range []string{"", "x", token + "A", strings.Repeat("A", 43)} {
		if _, err := st.Peek(bad, here, t0); err != ErrNone {
			t.Fatalf("Peek(%q): %v", bad, err)
		}
	}
}

func TestAFreshCodeCountsForTenMinutes(t *testing.T) {
	var st Store
	token, s := start(t, &st, "a1", t0)
	if !s.IsFresh(t0.Add(FreshFor-time.Second)) || s.IsFresh(t0.Add(FreshFor)) {
		t.Fatal("the sign-in's code counts for the wrong time")
	}
	if !st.Refresh(token, t0.Add(12*time.Minute)) {
		t.Fatal("Refresh found nothing")
	}
	got, err := st.Find(token, here, t0.Add(13*time.Minute))
	if err != nil || !got.IsFresh(t0.Add(13*time.Minute)) || got.IsFresh(t0.Add(22*time.Minute)) {
		t.Fatalf("after Refresh: %+v, %v", got, err)
	}
}

// A recovery code signs in but renews nothing (ADR 0007): the session is
// not fresh until a code from the sign-in key is typed.
func TestASignInByRecoveryCodeIsNotFresh(t *testing.T) {
	var st Store
	token, s, err := st.Start("a1", here, key, t0, false)
	if err != nil || s.IsFresh(t0) || !s.Fresh.IsZero() {
		t.Fatalf("%+v %v", s, err)
	}
	if got, err := st.Find(token, here, t0.Add(time.Minute)); err != nil || got.IsFresh(t0.Add(time.Minute)) {
		t.Fatalf("%+v %v", got, err)
	}
	st.Refresh(token, t0.Add(2*time.Minute))
	if got, err := st.Find(token, here, t0.Add(3*time.Minute)); err != nil || !got.IsFresh(t0.Add(3*time.Minute)) {
		t.Fatalf("after a code: %+v %v", got, err)
	}
}

func TestTheCSRFTokenIsTheSessionsOwn(t *testing.T) {
	var st Store
	_, a := start(t, &st, "a1", t0)
	_, b := start(t, &st, "a1", t0)
	if a.CSRF() == b.CSRF() || len(a.CSRF()) != TokenLength {
		t.Fatal("two sessions share a CSRF token, or it is short")
	}
	if !a.CheckCSRF(a.CSRF()) {
		t.Fatal("the session's own token was refused")
	}
	for _, bad := range []string{"", b.CSRF(), a.CSRF()[:42], a.CSRF() + "A", strings.ToUpper(a.CSRF())} {
		if bad != a.CSRF() && a.CheckCSRF(bad) {
			t.Errorf("CheckCSRF(%q) passed", bad)
		}
	}
}

func TestEndingASessionEndsOnlyThatOne(t *testing.T) {
	var st Store
	one, _ := start(t, &st, "a1", t0)
	two, _ := start(t, &st, "a1", t0)
	three, _ := start(t, &st, "a2", t0)
	if !st.End(one) || st.End(one) {
		t.Fatal("End did not end it once")
	}
	if _, err := st.Find(two, here, t0); err != nil {
		t.Fatal("ending one ended another")
	}
	if n := st.EndAdmin("a1"); n != 1 {
		t.Fatalf("EndAdmin ended %d", n)
	}
	if _, err := st.Find(three, here, t0); err != nil {
		t.Fatal("EndAdmin ended another admin's session")
	}
	if n := st.Keep(func(s Session) bool { return s.Key != key }); n != 1 || st.Count() != 0 {
		t.Fatalf("Keep ended %d, %d left", n, st.Count())
	}
}

func TestAnAdminHasAtMostFourSessionsAndLosesTheOldest(t *testing.T) {
	var st Store
	var tokens []string
	for i := range PerAdmin + 2 {
		token, _ := start(t, &st, "a1", t0.Add(time.Duration(i)*time.Second))
		tokens = append(tokens, token)
	}
	other, _ := start(t, &st, "a2", t0)
	if st.Count() != PerAdmin+1 {
		t.Fatalf("%d open, want %d", st.Count(), PerAdmin+1)
	}
	for i, token := range tokens {
		_, err := st.Find(token, here, t0.Add(time.Minute))
		if (i < 2) != (err == ErrNone) {
			t.Errorf("session %d: %v", i, err)
		}
	}
	if _, err := st.Find(other, here, t0.Add(time.Minute)); err != nil {
		t.Fatal("another admin lost a session")
	}
}

func TestStartRefusesAHalfSession(t *testing.T) {
	var st Store
	for _, c := range []struct {
		admin string
		addr  netip.Addr
		key   [32]byte
		at    time.Time
	}{
		{"", here, key, t0},
		{"a1", netip.Addr{}, key, t0},
		{"a1", here, [32]byte{}, t0},
		{"a1", here, key, time.Time{}},
	} {
		if _, _, err := st.Start(c.admin, c.addr, c.key, c.at, true); err != ErrInput {
			t.Errorf("Start(%+v) = %v", c, err)
		}
	}
	if st.Count() != 0 {
		t.Fatal("a refused session was kept")
	}
}

func TestSessionsAreSafeAcrossGoroutines(t *testing.T) {
	var st Store
	var wg sync.WaitGroup
	for i := range 16 {
		wg.Go(func() {
			token, _, err := st.Start("a"+string(rune('a'+i%4)), here, key, t0, true)
			if err != nil {
				t.Error(err)
				return
			}
			_, _ = st.Find(token, here, t0)
			st.Refresh(token, t0)
			st.EndAdmin("ab")
			st.End(token)
		})
	}
	wg.Wait()
	if st.Count() != 0 {
		t.Fatalf("%d left open", st.Count())
	}
}
