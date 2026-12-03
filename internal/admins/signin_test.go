package admins

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/factor"
	"github.com/denyfirst/borte/internal/seal"
	"github.com/denyfirst/borte/internal/store"
	"github.com/denyfirst/borte/internal/store/storetest"
)

func prove(s *store.Store, k *seal.Keys, id string, use Use, p Proof, at time.Time) (a Attempt, err error) {
	var refused error
	err = s.Update(func(tx *bolt.Tx) error {
		var e error
		a, e = Prove(tx, k, id, use, p, at)
		if errors.Is(e, ErrWait) || errors.Is(e, ErrInput) {
			// A refusal writes nothing, so the transaction may end cleanly.
			refused = e
			return nil
		}
		return e
	})
	if err == nil {
		err = refused
	}
	return a, err
}

// notCode is a code the key gives at no step Check tries at at.
func notCode(seed factor.Seed, at time.Time) string {
	step := factor.Step * time.Second
	for i := 0; ; i++ {
		c := fmt.Sprintf("%06d", i)
		if c != factor.Code(seed, at.Add(-step)) && c != factor.Code(seed, at) && c != factor.Code(seed, at.Add(step)) {
			return c
		}
	}
}

func stored(t *testing.T, s *store.Store, id string) []byte {
	t.Helper()
	var v []byte
	_ = s.View(func(tx *bolt.Tx) error { v = bytes.Clone(tx.Bucket(store.Admins).Get([]byte(id))); return nil })
	return v
}

func TestAnAdminSignsInWithTheirCodeOnce(t *testing.T) {
	s, k := open(t)
	n := admin(t, 1, "Leyla Aliyeva")
	a, _, err := add(s, k, n)
	if err != nil {
		t.Fatal(err)
	}
	// The code that proved the scan cannot sign in.
	if got, err := prove(s, k, a.ID, SignIn, Proof{Code: n.Code}, now); err != nil || got.OK {
		t.Fatalf("the proving code: %+v, %v", got, err)
	}
	later := now.Add(factor.Step * time.Second)
	code := factor.Code(n.Seed, later)
	got, err := prove(s, k, a.ID, SignIn, Proof{Code: code}, later)
	if err != nil || !got.OK || got.ByRecovery || got.Wrong != 0 || got.RecoveryLeft != factor.RecoveryCodes {
		t.Fatalf("the right code: %+v, %v", got, err)
	}
	if r := raw(t, s, a.ID); r.SignedIn != later.Unix() || r.Failures != 0 || r.Last != later.Unix()/factor.Step {
		t.Fatalf("record after sign-in: signed in %d, failures %d, last %d", r.SignedIn, r.Failures, r.Last)
	}
	// The same code again, even within its window, is a wrong code.
	if got, err := prove(s, k, a.ID, SignIn, Proof{Code: code}, later.Add(10*time.Second)); err != nil || got.OK || got.Wrong != 1 {
		t.Fatalf("the same code again: %+v, %v", got, err)
	}
	// Another admin's code is wrong too.
	m := admin(t, 2, "Kamal")
	if _, _, err := add(s, k, m); err != nil {
		t.Fatal(err)
	}
	at := later.Add(2 * factor.Step * time.Second)
	if got, err := prove(s, k, a.ID, SignIn, Proof{Code: factor.Code(m.Seed, at)}, at); err != nil || got.OK {
		t.Fatalf("another admin's code: %+v, %v", got, err)
	}
}

func TestAFreshCodeIsASignInKeyCodeThatLeavesTheSignInTimeAlone(t *testing.T) {
	s, k := open(t)
	n := admin(t, 1, "Leyla")
	a, codes, err := add(s, k, n)
	if err != nil {
		t.Fatal(err)
	}
	later := now.Add(factor.Step * time.Second)
	got, err := prove(s, k, a.ID, Confirm, Proof{Code: factor.Code(n.Seed, later)}, later)
	if err != nil || !got.OK {
		t.Fatalf("a fresh code: %+v, %v", got, err)
	}
	if r := raw(t, s, a.ID); r.SignedIn != 0 {
		t.Fatal("a fresh code counted as a sign-in")
	}
	// A recovery code is no fresh factor: it is refused unread.
	before := stored(t, s, a.ID)
	if _, err := prove(s, k, a.ID, Confirm, Proof{Recovery: codes[0]}, later); !errors.Is(err, ErrInput) {
		t.Fatalf("a recovery code to confirm: %v", err)
	}
	if !bytes.Equal(before, stored(t, s, a.ID)) {
		t.Fatal("a refused recovery code changed the record")
	}
}

func TestARecoveryCodeWorksOnceInAnyForm(t *testing.T) {
	s, k := open(t)
	a, codes, err := add(s, k, admin(t, 1, "Leyla"))
	if err != nil {
		t.Fatal(err)
	}
	m, others, err := add(s, k, admin(t, 2, "Kamal"))
	if err != nil {
		t.Fatal(err)
	}
	typed := strings.ToLower(strings.ReplaceAll(codes[3], "-", " "))
	got, err := prove(s, k, a.ID, SignIn, Proof{Recovery: typed}, now)
	if err != nil || !got.OK || !got.ByRecovery || got.RecoveryLeft != factor.RecoveryCodes-1 {
		t.Fatalf("a recovery code: %+v, %v", got, err)
	}
	if r := raw(t, s, a.ID); len(r.Recovery) != factor.RecoveryCodes-1 || r.SignedIn != now.Unix() {
		t.Fatal("the used code was not taken away")
	}
	for _, c := range []string{codes[3], others[0]} {
		if got, err := prove(s, k, a.ID, SignIn, Proof{Recovery: c}, now); err != nil || got.OK {
			t.Errorf("%s: %+v, %v", c[:4], got, err)
		}
	}
	// Kamal's codes are still all his.
	if r := raw(t, s, m.ID); len(r.Recovery) != factor.RecoveryCodes {
		t.Fatal("another admin lost a code")
	}
}

func TestWrongCodesCloseSignInForLongerEachTime(t *testing.T) {
	s, k := open(t)
	n := admin(t, 1, "Leyla")
	a, _, err := add(s, k, n)
	if err != nil {
		t.Fatal(err)
	}
	at := now
	wrong := func(want time.Duration) {
		t.Helper()
		got, err := prove(s, k, a.ID, SignIn, Proof{Code: notCode(n.Seed, at)}, at)
		if err != nil || got.OK || got.Closed != (want > 0) || (want > 0 && !got.Wait.Equal(at.Add(want))) {
			t.Fatalf("wrong code %d: %+v, %v; want a wait of %v", got.Wrong, got, err, want)
		}
	}
	for range FreeWrong - 1 {
		wrong(0)
	}
	wrong(FirstWait)
	// While closed, even the right code is not tried, and nothing is
	// written.
	before := stored(t, s, a.ID)
	at = at.Add(FirstWait - time.Second)
	if got, err := prove(s, k, a.ID, SignIn, Proof{Code: factor.Code(n.Seed, at)}, at); !errors.Is(err, ErrWait) || got.OK || got.Wait.IsZero() {
		t.Fatalf("while closed: %+v, %v", got, err)
	}
	if !bytes.Equal(before, stored(t, s, a.ID)) {
		t.Fatal("a try while closed changed the record")
	}
	// Each wrong code after the wait doubles it, to a day at most.
	for _, want := range []time.Duration{30 * time.Minute, time.Hour, 2 * time.Hour, 4 * time.Hour, 8 * time.Hour, 16 * time.Hour, LongestWait, LongestWait} {
		at = time.Unix(raw(t, s, a.ID).Wait, 0)
		wrong(want)
	}
	// The right code once the wait is over opens it again and starts anew.
	at = time.Unix(raw(t, s, a.ID).Wait, 0)
	got, err := prove(s, k, a.ID, SignIn, Proof{Code: factor.Code(n.Seed, at)}, at)
	if err != nil || !got.OK || got.Wrong != 0 {
		t.Fatalf("the right code after the wait: %+v, %v", got, err)
	}
	if r := raw(t, s, a.ID); r.Failures != 0 || r.Wait != 0 {
		t.Fatalf("after a right code: failures %d, wait %d", r.Failures, r.Wait)
	}
	at = at.Add(factor.Step * time.Second)
	for range FreeWrong - 1 {
		wrong(0)
	}
}

func TestTheWaitGrowsFromFifteenMinutesToADay(t *testing.T) {
	for n, want := range map[int]time.Duration{
		0: 0, 1: 0, FreeWrong - 1: 0, FreeWrong: 15 * time.Minute, FreeWrong + 1: 30 * time.Minute,
		FreeWrong + 6: 16 * time.Hour, FreeWrong + 7: LongestWait, 100: LongestWait, maxFailures: LongestWait,
	} {
		if got := waitAfter(n); got != want {
			t.Errorf("waitAfter(%d) = %v, want %v", n, got, want)
		}
	}
}

func TestTheWaitOutlivesARestart(t *testing.T) {
	dir := storetest.Dir(t)
	k, _ := seal.New(bytes.Repeat([]byte{3}, seal.KeySize))
	s, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	n := admin(t, 1, "Leyla")
	a, _, err := add(s, k, n)
	if err != nil {
		t.Fatal(err)
	}
	for range FreeWrong {
		if _, err := prove(s, k, a.ID, SignIn, Proof{Code: notCode(n.Seed, now)}, now); err != nil {
			t.Fatal(err)
		}
	}
	_ = s.Close()
	if s, err = store.Open(dir); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	at := now.Add(time.Minute)
	if _, err := prove(s, k, a.ID, SignIn, Proof{Code: factor.Code(n.Seed, at)}, at); !errors.Is(err, ErrWait) {
		t.Fatalf("after reopening: %v, want ErrWait", err)
	}
}

func TestManyCodesAtOnceAreEachCounted(t *testing.T) {
	s, k := open(t)
	n := admin(t, 1, "Leyla")
	a, _, err := add(s, k, n)
	if err != nil {
		t.Fatal(err)
	}
	wrongCode := notCode(n.Seed, now)
	var wg sync.WaitGroup
	var mu sync.Mutex
	tried, waited := 0, 0
	for range 40 {
		wg.Go(func() {
			got, err := prove(s, k, a.ID, SignIn, Proof{Code: wrongCode}, now)
			mu.Lock()
			defer mu.Unlock()
			switch {
			case errors.Is(err, ErrWait):
				waited++
			case err == nil && !got.OK:
				tried++
			default:
				t.Errorf("%+v, %v", got, err)
			}
		})
	}
	wg.Wait()
	if tried != FreeWrong || waited != 40-FreeWrong {
		t.Fatalf("%d tried and %d refused, want %d tried", tried, waited, FreeWrong)
	}
}

func TestMalformedCodesAreRefusedUncounted(t *testing.T) {
	s, k := open(t)
	a, codes, err := add(s, k, admin(t, 1, "Leyla"))
	if err != nil {
		t.Fatal(err)
	}
	before := stored(t, s, a.ID)
	for _, c := range []struct {
		use Use
		p   Proof
	}{
		{SignIn, Proof{}},
		{SignIn, Proof{Code: "12345"}},
		{SignIn, Proof{Code: "1234567"}},
		{SignIn, Proof{Code: "12a456"}},
		{SignIn, Proof{Code: " 23456"}},
		{SignIn, Proof{Code: "１２３４５６"}},
		{SignIn, Proof{Code: "123456", Recovery: codes[0]}},
		{SignIn, Proof{Recovery: "ABCD-EFGH-JKL"}},
		{SignIn, Proof{Recovery: "ABCD-EFGH-JKL0"}},
		{SignIn, Proof{Recovery: strings.Repeat("A", 25)}},
		{Confirm, Proof{Recovery: codes[0]}},
		{0, Proof{Code: "123456"}},
		{3, Proof{Code: "123456"}},
	} {
		if got, err := prove(s, k, a.ID, c.use, c.p, now); !errors.Is(err, ErrInput) || got.OK {
			t.Errorf("%d %q/%q: %+v, %v", c.use, c.p.Code, c.p.Recovery, got, err)
		}
	}
	if !bytes.Equal(before, stored(t, s, a.ID)) {
		t.Fatal("malformed input changed the record")
	}
}

func TestProveRefusesAnUnknownAdminAndAKeyOfAnothers(t *testing.T) {
	s, k := open(t)
	n := admin(t, 1, "Leyla")
	a, _, err := add(s, k, n)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := prove(s, k, strings.Repeat("0", 32), SignIn, Proof{Code: "123456"}, now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("an unknown admin: %v", err)
	}
	// Leyla's record copied under another ID: her sealed key opens only
	// for her own ID.
	other := strings.Repeat("ab", 16)
	if err := s.Update(func(tx *bolt.Tx) error {
		return tx.Bucket(store.Admins).Put([]byte(other), stored(t, s, a.ID))
	}); err != nil {
		t.Fatal(err)
	}
	later := now.Add(factor.Step * time.Second)
	if _, err := prove(s, k, other, SignIn, Proof{Code: factor.Code(n.Seed, later)}, later); !errors.Is(err, ErrRecord) {
		t.Fatalf("a copied record: %v", err)
	}
	// So does a sealing key of another gate.
	k2, _ := seal.New(bytes.Repeat([]byte{4}, seal.KeySize))
	if _, err := prove(s, k2, a.ID, SignIn, Proof{Code: factor.Code(n.Seed, later)}, later); !errors.Is(err, ErrRecord) {
		t.Fatalf("another sealing key: %v", err)
	}
	if _, err := prove(s, nil, a.ID, SignIn, Proof{Code: "123456"}, later); !errors.Is(err, ErrInput) {
		t.Fatalf("no sealing key: %v", err)
	}
}

func TestAnAdminIsFoundByTheirDeviceAndID(t *testing.T) {
	s, k := open(t)
	n := admin(t, 1, "Leyla")
	a, _, err := add(s, k, n)
	if err != nil {
		t.Fatal(err)
	}
	_ = s.View(func(tx *bolt.Tx) error {
		if got, err := ByDevice(tx, n.Device); err != nil || got.ID != a.ID {
			t.Errorf("ByDevice = %+v, %v", got, err)
		}
		if _, err := ByDevice(tx, n.Device.Next()); !errors.Is(err, ErrNotFound) {
			t.Errorf("ByDevice of another address: %v", err)
		}
		if got, err := ByID(tx, a.ID); err != nil || got.Name != "Leyla" {
			t.Errorf("ByID = %+v, %v", got, err)
		}
		if _, err := ByID(tx, strings.Repeat("f", 32)); !errors.Is(err, ErrNotFound) {
			t.Errorf("ByID of an unknown ID: %v", err)
		}
		return nil
	})
}

func TestARecordWithABadCountIsDamaged(t *testing.T) {
	s, k := open(t)
	a, _, err := add(s, k, admin(t, 1, "Leyla"))
	if err != nil {
		t.Fatal(err)
	}
	good := string(stored(t, s, a.ID))
	for _, extra := range []string{`"failures":-1`, `"failures":65537`, `"wait":-5`, `"signed_in":-1`} {
		bad := strings.TrimSuffix(good, "}") + "," + extra + "}"
		if err := s.Update(func(tx *bolt.Tx) error { return tx.Bucket(store.Admins).Put([]byte(a.ID), []byte(bad)) }); err != nil {
			t.Fatal(err)
		}
		if _, err := prove(s, k, a.ID, SignIn, Proof{Code: "123456"}, now); !errors.Is(err, ErrRecord) {
			t.Errorf("%s: %v", extra, err)
		}
	}
}

// A recovery code is taken only by its whole keyed hash: a stored hash one
// bit off is no match.
func TestARecoveryCodeMatchesOnlyItsWholeHash(t *testing.T) {
	s, k := open(t)
	a, codes, err := add(s, k, admin(t, 1, "Leyla"))
	if err != nil {
		t.Fatal(err)
	}
	r := raw(t, s, a.ID)
	letters, _ := factor.ParseRecovery(codes[0])
	d, _ := k.Digest(a.ID, letters)
	for i, h := range r.Recovery {
		if bytes.Equal(h, d[:]) {
			r.Recovery[i][31] ^= 1
		}
	}
	v, _ := json.Marshal(r)
	if err := s.Update(func(tx *bolt.Tx) error { return tx.Bucket(store.Admins).Put([]byte(a.ID), v) }); err != nil {
		t.Fatal(err)
	}
	if got, err := prove(s, k, a.ID, SignIn, Proof{Recovery: codes[0]}, now); err != nil || got.OK {
		t.Fatalf("a code whose hash is one bit off: %+v, %v", got, err)
	}
}
