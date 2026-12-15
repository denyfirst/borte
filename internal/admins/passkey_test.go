package admins

import (
	"bytes"
	"errors"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/factor"
	"github.com/denyfirst/borte/internal/passkey"
	"github.com/denyfirst/borte/internal/store"
)

// provePasskey runs ProvePasskey with check's result, and says whether
// check ran.
func provePasskey(s *store.Store, id string, use Use, at time.Time, result error) (Attempt, bool, error) {
	ran := false
	var a Attempt
	var refused error
	err := s.Update(func(tx *bolt.Tx) error {
		var e error
		a, e = ProvePasskey(tx, id, use, at, func() error { ran = true; return result })
		if errors.Is(e, ErrWait) || errors.Is(e, ErrInput) {
			refused = e
			return nil
		}
		return e
	})
	if err == nil {
		err = refused
	}
	return a, ran, err
}

// A right passkey counts as a right code: it opens sign-in again, starts
// the count anew, and notes a sign-in only when it signs in.
func TestARightPasskeySignsInOrConfirmsAsTheCodeDoes(t *testing.T) {
	s, k := open(t)
	n := admin(t, 1, "Leyla")
	a, _, err := add(s, k, n)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := prove(s, k, a.ID, SignIn, Proof{Code: notCode(n.Seed, now)}, now); err != nil {
		t.Fatal(err)
	}
	later := now.Add(time.Minute)
	got, ran, err := provePasskey(s, a.ID, Confirm, later, nil)
	if err != nil || !got.OK || !ran || got.Wrong != 0 {
		t.Fatalf("confirming: %+v, %v, %v", got, ran, err)
	}
	if r := raw(t, s, a.ID); r.Failures != 0 || r.SignedIn != 0 {
		t.Fatalf("after confirming: %+v", r)
	}
	last := raw(t, s, a.ID).Last
	got, ran, err = provePasskey(s, a.ID, SignIn, later, nil)
	if err != nil || !got.OK || !ran || got.RecoveryLeft != factor.RecoveryCodes {
		t.Fatalf("signing in: %+v, %v, %v", got, ran, err)
	}
	if r := raw(t, s, a.ID); r.SignedIn != later.Unix() || r.Last != last {
		t.Fatalf("after signing in: %+v", r)
	}
}

// A refused passkey, or one whose counter went back, counts as a wrong
// code, and the fifth in a row closes sign-in; while it is closed no
// passkey is checked and nothing is written.
func TestARefusedAdminPasskeyCountsAsAWrongCode(t *testing.T) {
	s, k := open(t)
	n := admin(t, 1, "Leyla")
	a, _, err := add(s, k, n)
	if err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= FreeWrong; i++ {
		result := passkey.ErrRefused
		if i%2 == 0 {
			result = passkey.ErrCounter
		}
		got, ran, err := provePasskey(s, a.ID, SignIn, now, result)
		if err != nil || got.OK || !ran || got.Wrong != i {
			t.Fatalf("%d: %+v, %v, %v", i, got, ran, err)
		}
		if i == FreeWrong && (!got.Closed || !got.Wait.Equal(now.Add(WaitAfter(i)))) {
			t.Fatalf("the fifth did not close sign-in: %+v", got)
		}
	}
	before := stored(t, s, a.ID)
	got, ran, err := provePasskey(s, a.ID, Confirm, now.Add(time.Minute), nil)
	if !errors.Is(err, ErrWait) || ran || got.OK || got.Wrong != FreeWrong {
		t.Fatalf("while closed: %+v, %v, %v", got, ran, err)
	}
	if !bytes.Equal(before, stored(t, s, a.ID)) {
		t.Fatal("a passkey while closed changed the record")
	}
	// A code is refused as well, and a right passkey after the wait opens it.
	if _, err := prove(s, k, a.ID, SignIn, Proof{Code: factor.Code(n.Seed, now.Add(time.Minute))}, now.Add(time.Minute)); !errors.Is(err, ErrWait) {
		t.Fatalf("a code while closed: %v", err)
	}
	after := now.Add(WaitAfter(FreeWrong))
	if got, _, err := provePasskey(s, a.ID, SignIn, after, nil); err != nil || !got.OK {
		t.Fatalf("after the wait: %+v, %v", got, err)
	}
	if r := raw(t, s, a.ID); r.Failures != 0 || r.Wait != 0 {
		t.Fatalf("after a right passkey: %+v", r)
	}
}

// A check that fails for another reason counts nothing, and neither does
// an unknown admin, a use that is not one, or a time before 1970.
func TestAPasskeyCheckThatFailsCountsNothing(t *testing.T) {
	s, k := open(t)
	a, _, err := add(s, k, admin(t, 1, "Leyla"))
	if err != nil {
		t.Fatal(err)
	}
	before := stored(t, s, a.ID)
	broken := errors.New("the store failed")
	if _, ran, err := provePasskey(s, a.ID, SignIn, now, broken); !errors.Is(err, broken) || !ran {
		t.Fatalf("a failed check: %v, %v", ran, err)
	}
	if _, ran, err := provePasskey(s, "no-such-admin", SignIn, now, nil); !errors.Is(err, ErrNotFound) || ran {
		t.Fatalf("an unknown admin: %v, %v", ran, err)
	}
	for _, use := range []Use{0, 3} {
		if _, ran, err := provePasskey(s, a.ID, use, now, nil); !errors.Is(err, ErrInput) || ran {
			t.Fatalf("use %d: %v, %v", use, ran, err)
		}
	}
	if _, ran, err := provePasskey(s, a.ID, SignIn, time.Unix(0, 0), nil); !errors.Is(err, ErrInput) || ran {
		t.Fatalf("at 1970: %v, %v", ran, err)
	}
	if !bytes.Equal(before, stored(t, s, a.ID)) {
		t.Fatal("a refusal changed the record")
	}
}
