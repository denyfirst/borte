package unlock

import (
	"errors"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/admins"
	"github.com/denyfirst/borte/internal/factor"
	"github.com/denyfirst/borte/internal/passkey"
)

func (l *lab) provePasskey(person, device string, at time.Time, result error) (Attempt, bool, error) {
	ran := false
	var a Attempt
	err := l.try(func(tx *bolt.Tx) (err error) {
		a, err = ProvePasskey(tx, l.keys, person, device, at, func() error { ran = true; return result })
		return err
	})
	return a, ran, err
}

// A right passkey unlocks, as a right code does: the unlock is kept on its
// device, and the count of wrong codes starts anew.
func TestARightPasskeyUnlocksAsTheCodeDoes(t *testing.T) {
	l := newLab(t)
	seed := l.inPerson(l.rauf, t0)
	if _, err := l.prove(l.rauf, l.phone, wrong(seed, t0.Add(time.Minute)), t0.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	at := t0.Add(2 * time.Minute)
	a, ran, err := l.provePasskey(l.rauf, l.laptop, at, nil)
	if err != nil || !a.OK || !ran {
		t.Fatalf("%+v, %v, %v", a, ran, err)
	}
	c := l.of(l.rauf)
	if c.Unlocked != at.Unix() || c.UnlockedOn != l.laptop || c.Failures != 0 || c.WrongOn != "" {
		t.Errorf("%+v", c)
	}
}

// A refused passkey, or one whose counter went back, counts as a wrong
// code, by the admins' rule; while unlocking is closed, no passkey is
// checked at all.
func TestARefusedPasskeyCountsAsAWrongCode(t *testing.T) {
	l := newLab(t)
	l.inPerson(l.rauf, t0)
	at := t0.Add(time.Minute)
	for i := 1; i <= admins.FreeWrong; i++ {
		result := passkey.ErrRefused
		if i%2 == 0 {
			result = passkey.ErrCounter
		}
		a, ran, err := l.provePasskey(l.rauf, l.phone, at, result)
		if err != nil || a.OK || !ran || a.Wrong != i {
			t.Fatalf("%d: %+v, %v, %v", i, a, ran, err)
		}
		if i == admins.FreeWrong && (!a.Closed || !a.Wait.Equal(at.Add(admins.WaitAfter(i)))) {
			t.Fatalf("wrong passkey %d did not close unlocking: %+v", i, a)
		}
	}
	a, ran, err := l.provePasskey(l.rauf, l.phone, at.Add(time.Minute), nil)
	if !errors.Is(err, ErrWait) || ran || a.OK {
		t.Fatalf("while closed: %+v, %v, %v", a, ran, err)
	}
	if c := l.of(l.rauf); c.Failures != admins.FreeWrong || c.WrongOn != l.phone {
		t.Errorf("%+v", c)
	}
}

// No passkey is checked for a person with no code, or on a device that is
// not theirs, and a failure that is no refusal counts nothing.
func TestAPasskeyIsCheckedOnlyWhereACodeWouldBe(t *testing.T) {
	l := newLab(t)
	if _, ran, err := l.provePasskey(l.rauf, l.phone, t0, nil); !errors.Is(err, ErrNoCode) || ran {
		t.Errorf("no code: %v, %v", ran, err)
	}
	l.inPerson(l.rauf, t0)
	if _, ran, err := l.provePasskey(l.rauf, l.other, t0, nil); !errors.Is(err, ErrDevice) || ran {
		t.Errorf("Nigar's phone: %v, %v", ran, err)
	}
	if _, ran, err := l.provePasskey(l.rauf, "no such device", t0, nil); !errors.Is(err, ErrDevice) || ran {
		t.Errorf("no device: %v, %v", ran, err)
	}
	broken := errors.New("the disk")
	if _, _, err := l.provePasskey(l.rauf, l.phone, t0, broken); !errors.Is(err, broken) {
		t.Errorf("a failure: %v", err)
	}
	if c := l.of(l.rauf); c.Failures != 0 || c.Unlocked != 0 {
		t.Errorf("a failure counted or unlocked: %+v", c)
	}
	if _, _, err := l.provePasskey(l.rauf, l.phone, time.Unix(0, 0), nil); !errors.Is(err, ErrInput) {
		t.Errorf("no time: %v", err)
	}
}

// A person may add or remove a passkey on a device for ten minutes after
// unlocking it with the code or a passkey, and only on that device. A code
// set up from afar unlocks the device it was typed on, so it counts too.
func TestAPasskeyIsAddedWithinTenMinutesOfAnUnlockThere(t *testing.T) {
	l := newLab(t)
	seed := l.inPerson(l.rauf, t0)
	if until := MayAddUntil(l.of(l.rauf), l.phone, t0); !until.IsZero() {
		t.Errorf("before any unlock: %v", until)
	}
	at := t0.Add(time.Minute)
	if a, err := l.prove(l.rauf, l.phone, factor.Code(seed, at), at); err != nil || !a.OK {
		t.Fatal(a, err)
	}
	c := l.of(l.rauf)
	for _, x := range []struct {
		device string
		now    time.Time
		want   time.Time
	}{
		{l.phone, at, at.Add(AddWithin)},
		{l.phone, at.Add(AddWithin - time.Second), at.Add(AddWithin)},
		{l.phone, at.Add(AddWithin), time.Time{}},
		{l.phone, at.Add(-time.Second), time.Time{}},
		{l.laptop, at, time.Time{}},
	} {
		if got := MayAddUntil(c, x.device, x.now); !got.Equal(x.want) {
			t.Errorf("%s at %v: %v, want %v", x.device, x.now.Sub(at), got, x.want)
		}
	}
	if got := MayAddUntil(Code{Unlocked: at.Unix(), UnlockedOn: l.phone}, l.phone, at); !got.IsZero() {
		t.Errorf("with no code: %v", got)
	}

	// From afar: the first code, typed on Nigar's phone, counts there.
	s := l.setup(l.nigar, t0)
	var key factor.Seed
	l.do(func(tx *bolt.Tx) error {
		seed, _, err := UseSetup(tx, l.keys, l.nigar, l.other, string(s), t0)
		key = seed
		return err
	})
	l.do(func(tx *bolt.Tx) error {
		_, err := FinishAfar(tx, l.keys, l.nigar, l.other, factor.Code(key, t0), t0)
		return err
	})
	if got := MayAddUntil(l.of(l.nigar), l.other, t0); !got.Equal(t0.Add(AddWithin)) {
		t.Errorf("after a setup from afar: %v", got)
	}
}
