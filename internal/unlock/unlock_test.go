package unlock

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/admins"
	"github.com/denyfirst/borte/internal/factor"
	"github.com/denyfirst/borte/internal/people"
	"github.com/denyfirst/borte/internal/seal"
	"github.com/denyfirst/borte/internal/store"
	"github.com/denyfirst/borte/internal/store/storetest"
)

var t0 = time.Unix(1_800_000_000, 0)

var (
	leyla = strings.Repeat("a", 32) // an admin
	kamal = strings.Repeat("b", 32) // another
)

// lab is a store with two people: Rauf, who holds a phone and a laptop, and
// Nigar, who holds a phone.
type lab struct {
	t                    *testing.T
	s                    *store.Store
	keys                 *seal.Keys
	rauf, nigar          string
	phone, laptop, other string
}

func newLab(t *testing.T) *lab {
	t.Helper()
	s, err := store.Open(storetest.Dir(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	keys, err := seal.New(bytes.Repeat([]byte{3}, seal.KeySize))
	if err != nil {
		t.Fatal(err)
	}
	l := &lab{t: t, s: s, keys: keys}
	l.do(func(tx *bolt.Tx) error {
		rauf, err := people.Add(tx, people.Details{Name: "Rauf"}, t0)
		if err != nil {
			return err
		}
		nigar, err := people.Add(tx, people.Details{Name: "Nigar"}, t0)
		if err != nil {
			return err
		}
		l.rauf, l.nigar = rauf.ID, nigar.ID
		for i, d := range []struct {
			into   *string
			person string
			name   string
		}{{&l.phone, l.rauf, "Phone"}, {&l.laptop, l.rauf, "Laptop"}, {&l.other, l.nigar, "Phone"}} {
			got, err := people.Enrol(tx, people.Device{Key: [32]byte{byte(i + 1)}, Addr: netip.AddrFrom4([4]byte{10, 77, 0, byte(i + 10)}),
				Person: d.person, Name: d.name}, t0)
			if err != nil {
				return err
			}
			*d.into = got.ID
		}
		return nil
	})
	return l
}

func (l *lab) do(fn func(*bolt.Tx) error) {
	l.t.Helper()
	if err := l.s.Update(fn); err != nil {
		l.t.Fatal(err)
	}
}

// try runs fn and returns its error; a refusal rolls nothing back here, so
// each function must write nothing when it refuses.
func (l *lab) try(fn func(*bolt.Tx) error) error {
	var out error
	_ = l.s.Update(func(tx *bolt.Tx) error { out = fn(tx); return nil })
	return out
}

func (l *lab) raw(person string) string {
	var v string
	_ = l.s.View(func(tx *bolt.Tx) error { v = string(tx.Bucket(store.Codes).Get([]byte(person))); return nil })
	return v
}

func (l *lab) of(person string) Code {
	l.t.Helper()
	var c Code
	if err := l.s.View(func(tx *bolt.Tx) (err error) { c, err = Of(tx, person); return err }); err != nil {
		l.t.Fatal(err)
	}
	return c
}

func (l *lab) prove(person, device, code string, at time.Time) (Attempt, error) {
	var a Attempt
	err := l.try(func(tx *bolt.Tx) (err error) { a, err = Prove(tx, l.keys, person, device, code, at); return err })
	return a, err
}

// inPerson sets up a person's code in an admin's dialog and returns its key.
func (l *lab) inPerson(person string, at time.Time) factor.Seed {
	l.t.Helper()
	var seed factor.Seed
	l.do(func(tx *bolt.Tx) (err error) { seed, err = ShowInPerson(tx, l.keys, person, leyla, at); return err })
	l.do(func(tx *bolt.Tx) error { return FinishInPerson(tx, l.keys, person, leyla, factor.Code(seed, at), at) })
	return seed
}

func (l *lab) setup(person string, at time.Time) factor.Setup {
	l.t.Helper()
	var s factor.Setup
	l.do(func(tx *bolt.Tx) (err error) { s, _, err = MakeSetup(tx, l.keys, person, at); return err })
	return s
}

// wrong is a code the key gives in no step a check would take at that time.
func wrong(seed factor.Seed, at time.Time) string {
	near := map[string]bool{}
	for _, d := range []time.Duration{-factor.Step * time.Second, 0, factor.Step * time.Second} {
		near[factor.Code(seed, at.Add(d))] = true
	}
	for i := 0; ; i++ {
		if c := fmt.Sprintf("%06d", i); !near[c] {
			return c
		}
	}
}

// In the same room: the dialog's key becomes the person's code only once a
// code from it checks, from that admin's dialog, in time.
func TestAPersonSetsUpTheirCodeInPerson(t *testing.T) {
	l := newLab(t)
	var seed factor.Seed
	l.do(func(tx *bolt.Tx) (err error) { seed, err = ShowInPerson(tx, l.keys, l.rauf, leyla, t0); return err })
	if c := l.of(l.rauf); c.Set != 0 || c.ShownOn != "" || c.ShownUntil != 0 {
		t.Fatalf("a key shown is a code already, or waits on a device: %+v", c)
	}
	shown := l.raw(l.rauf)
	if !strings.Contains(shown, `"shown_admin":"`+leyla+`"`) || strings.Contains(shown, `"key"`) {
		t.Fatal(shown)
	}
	// A wrong code changes nothing and is not counted: the admin is there.
	if err := l.try(func(tx *bolt.Tx) error { return FinishInPerson(tx, l.keys, l.rauf, leyla, wrong(seed, t0), t0) }); !errors.Is(err, ErrCode) {
		t.Fatal(err)
	}
	// Another admin's dialog did not show it.
	if err := l.try(func(tx *bolt.Tx) error {
		return FinishInPerson(tx, l.keys, l.rauf, kamal, factor.Code(seed, t0), t0)
	}); !errors.Is(err, ErrNoSetup) {
		t.Fatal(err)
	}
	if l.raw(l.rauf) != shown {
		t.Fatal("a refusal wrote")
	}
	at := t0.Add(time.Minute)
	l.do(func(tx *bolt.Tx) error { return FinishInPerson(tx, l.keys, l.rauf, leyla, factor.Code(seed, at), at) })
	if c := l.of(l.rauf); c.Set != at.Unix() || c.Afar || c.Failures != 0 || c.SetupUntil != 0 {
		t.Fatalf("%+v", c)
	}
	if r := l.raw(l.rauf); !strings.Contains(r, `"key"`) || strings.Contains(r, `"shown`) {
		t.Fatal(r)
	}
	// The proving code is taken: it does not unlock afterwards.
	if a, err := l.prove(l.rauf, l.phone, factor.Code(seed, at), at); err != nil || a.OK {
		t.Fatalf("the proving code unlocked: %+v %v", a, err)
	}
	next := at.Add(factor.Step * time.Second)
	if a, err := l.prove(l.rauf, l.phone, factor.Code(seed, next), next); err != nil || !a.OK {
		t.Fatalf("%+v %v", a, err)
	}
	// A person with a code gets no other key before a reset.
	if err := l.try(func(tx *bolt.Tx) error { _, err := ShowInPerson(tx, l.keys, l.rauf, leyla, next); return err }); !errors.Is(err, ErrCodeSet) {
		t.Fatal(err)
	}
	if err := l.try(func(tx *bolt.Tx) error { _, _, err := MakeSetup(tx, l.keys, l.rauf, next); return err }); !errors.Is(err, ErrCodeSet) {
		t.Fatal(err)
	}
}

// A key shown in person waits two minutes, and a key shown again ends it.
func TestAKeyShownInPersonEnds(t *testing.T) {
	l := newLab(t)
	var first, second factor.Seed
	l.do(func(tx *bolt.Tx) (err error) { first, err = ShowInPerson(tx, l.keys, l.rauf, leyla, t0); return err })
	late := t0.Add(InPerson)
	if err := l.try(func(tx *bolt.Tx) error {
		return FinishInPerson(tx, l.keys, l.rauf, leyla, factor.Code(first, late), late)
	}); !errors.Is(err, ErrNoSetup) {
		t.Fatalf("after two minutes: %v", err)
	}
	l.do(func(tx *bolt.Tx) (err error) { second, err = ShowInPerson(tx, l.keys, l.rauf, leyla, late); return err })
	if err := l.try(func(tx *bolt.Tx) error {
		return FinishInPerson(tx, l.keys, l.rauf, leyla, factor.Code(first, late), late)
	}); first != second && !errors.Is(err, ErrCode) {
		t.Fatalf("the first key's code: %v", err)
	}
	l.do(func(tx *bolt.Tx) error {
		return FinishInPerson(tx, l.keys, l.rauf, leyla, factor.Code(second, late), late)
	})
}

// From afar: a setup code, typed on one of the person's devices, shows a
// key once; a code from it, typed on the same device, makes it theirs.
func TestAPersonSetsUpTheirCodeFromAfar(t *testing.T) {
	l := newLab(t)
	var s factor.Setup
	var until time.Time
	l.do(func(tx *bolt.Tx) (err error) { s, until, err = MakeSetup(tx, l.keys, l.rauf, t0); return err })
	if !until.Equal(t0.Add(SetupLife)) || l.of(l.rauf).SetupUntil != until.Unix() || l.of(l.rauf).Set != 0 {
		t.Fatalf("%v %+v", until, l.of(l.rauf))
	}
	letters, _ := factor.ParseSetup(string(s))
	if r := l.raw(l.rauf); strings.Contains(r, letters) || strings.Contains(r, string(s)) || strings.Contains(r, string(s)[:5]) {
		t.Fatalf("the setup code is in the store: %s", r)
	}
	// Typed as people type, on Rauf's phone.
	at := t0.Add(3 * time.Hour)
	var seed factor.Seed
	var a Attempt
	l.do(func(tx *bolt.Tx) (err error) {
		seed, a, err = UseSetup(tx, l.keys, l.rauf, l.phone, strings.ToLower(strings.ReplaceAll(string(s), " ", "-")), at)
		return err
	})
	if c := l.of(l.rauf); !a.OK || seed == (factor.Seed{}) || c.SetupUntil != 0 || c.ShownOn != l.phone || c.ShownUntil != at.Add(Afar).Unix() {
		t.Fatalf("%+v %+v", a, l.of(l.rauf))
	}
	if r := l.raw(l.rauf); !strings.Contains(r, `"shown_device":"`+l.phone+`"`) || strings.Contains(r, `"setup"`) {
		t.Fatal(r)
	}
	// Once only.
	if _, _, err := l.useSetup(l.rauf, l.phone, string(s), at); !errors.Is(err, ErrNoSetup) {
		t.Fatalf("a setup code worked twice: %v", err)
	}
	// Only on the device it was shown on.
	if _, err := l.finishAfar(l.rauf, l.laptop, factor.Code(seed, at), at); !errors.Is(err, ErrNoSetup) {
		t.Fatalf("on another device of theirs: %v", err)
	}
	if _, err := l.finishAfar(l.rauf, l.other, factor.Code(seed, at), at); !errors.Is(err, ErrDevice) {
		t.Fatalf("on Nigar's device: %v", err)
	}
	// A wrong code counts.
	if a, err := l.finishAfar(l.rauf, l.phone, wrong(seed, at), at); err != nil || a.OK || a.Wrong != 1 {
		t.Fatalf("%+v %v", a, err)
	}
	if c := l.of(l.rauf); c.Failures != 1 || c.WrongOn != l.phone || c.Set != 0 {
		t.Fatalf("%+v", c)
	}
	at = at.Add(5 * time.Minute)
	if a, err := l.finishAfar(l.rauf, l.phone, factor.Code(seed, at), at); err != nil || !a.OK {
		t.Fatalf("%+v %v", a, err)
	}
	if c := l.of(l.rauf); c.Set != at.Unix() || !c.Afar || c.Failures != 0 || c.WrongOn != "" || c.ShownOn != "" || c.ShownUntil != 0 {
		t.Fatalf("%+v", c)
	}
	if r := l.raw(l.rauf); !strings.Contains(r, `"key"`) || strings.Contains(r, `"shown`) {
		t.Fatal(r)
	}
	// The code unlocks every device of theirs.
	next := at.Add(factor.Step * time.Second)
	if a, err := l.prove(l.rauf, l.laptop, factor.Code(seed, next), next); err != nil || !a.OK {
		t.Fatalf("%+v %v", a, err)
	}
	if c := l.of(l.rauf); c.Unlocked != next.Unix() || c.UnlockedOn != l.laptop {
		t.Fatalf("%+v", c)
	}
}

func (l *lab) useSetup(person, device, typed string, at time.Time) (factor.Seed, Attempt, error) {
	var seed factor.Seed
	var a Attempt
	err := l.try(func(tx *bolt.Tx) (err error) {
		seed, a, err = UseSetup(tx, l.keys, person, device, typed, at)
		return err
	})
	return seed, a, err
}

func (l *lab) finishAfar(person, device, code string, at time.Time) (Attempt, error) {
	var a Attempt
	err := l.try(func(tx *bolt.Tx) (err error) { a, err = FinishAfar(tx, l.keys, person, device, code, at); return err })
	return a, err
}

// A setup code is for its person, for a day, and until a new one; the key
// it shows waits ten minutes.
func TestASetupCodeWorksOnceForItsPersonAndDay(t *testing.T) {
	l := newLab(t)
	s := l.setup(l.rauf, t0)
	// A day later it is gone, and trying it is not counted.
	if _, _, err := l.useSetup(l.rauf, l.phone, string(s), t0.Add(SetupLife)); !errors.Is(err, ErrNoSetup) {
		t.Fatalf("a day later: %v", err)
	}
	// Nigar's setup code is not Rauf's: it counts as a wrong one.
	nigars := l.setup(l.nigar, t0)
	if _, a, err := l.useSetup(l.rauf, l.phone, string(nigars), t0); err != nil || a.OK || a.Wrong != 1 {
		t.Fatalf("Nigar's code for Rauf: %+v %v", a, err)
	}
	// Rauf's code typed on Nigar's phone, or on no device, is refused
	// before anything is read or counted.
	before := l.raw(l.rauf)
	for _, device := range []string{l.other, strings.Repeat("f", 32), "", "../" + l.phone[3:]} {
		if _, _, err := l.useSetup(l.rauf, device, string(s), t0); !errors.Is(err, ErrDevice) {
			t.Errorf("from %q: %v", device, err)
		}
	}
	if l.raw(l.rauf) != before {
		t.Fatal("a refusal wrote")
	}
	// A new setup code ends the first.
	s2 := l.setup(l.rauf, t0)
	if _, a, err := l.useSetup(l.rauf, l.phone, string(s), t0); err != nil || a.OK {
		t.Fatalf("the first setup code after a second: %+v %v", a, err)
	}
	seed, a, err := l.useSetup(l.rauf, l.phone, string(s2), t0)
	if err != nil || !a.OK {
		t.Fatalf("%+v %v", a, err)
	}
	// The key it showed waits ten minutes.
	late := t0.Add(Afar)
	if _, err := l.finishAfar(l.rauf, l.phone, factor.Code(seed, late), late); !errors.Is(err, ErrNoSetup) {
		t.Fatalf("ten minutes later: %v", err)
	}
	// A setup code made meanwhile ends a key shown.
	s3 := l.setup(l.rauf, t0)
	if _, err := l.finishAfar(l.rauf, l.phone, factor.Code(seed, t0), t0); !errors.Is(err, ErrNoSetup) {
		t.Fatalf("a key shown after a new setup code: %v", err)
	}
	seed, _, err = l.useSetup(l.rauf, l.phone, string(s3), t0)
	if err != nil {
		t.Fatal(err)
	}
	if a, err := l.finishAfar(l.rauf, l.phone, factor.Code(seed, t0), t0); err != nil || !a.OK {
		t.Fatalf("%+v %v", a, err)
	}
	// With a code set, a setup code is refused, not counted.
	if _, _, err := l.useSetup(l.rauf, l.phone, string(s3), t0); !errors.Is(err, ErrCodeSet) {
		t.Fatal(err)
	}
}

// A code unlocks once; a replayed, earlier or other person's code counts as
// wrong; a person with no code has nothing to try.
func TestProveTakesEachCodeOnce(t *testing.T) {
	l := newLab(t)
	if _, err := l.prove(l.rauf, l.phone, "123456", t0); !errors.Is(err, ErrNoCode) {
		t.Fatalf("no code yet: %v", err)
	}
	if l.raw(l.rauf) != "" {
		t.Fatal("a person with no code got a record")
	}
	raufs := l.inPerson(l.rauf, t0)
	nigars := l.inPerson(l.nigar, t0)
	at := t0.Add(time.Hour)
	if a, err := l.prove(l.rauf, l.phone, factor.Code(raufs, at), at); err != nil || !a.OK || a.Wrong != 0 {
		t.Fatalf("%+v %v", a, err)
	}
	for _, c := range []struct {
		name string
		code string
		at   time.Time
	}{
		{"the same code again", factor.Code(raufs, at), at},
		{"the step before", factor.Code(raufs, at.Add(-factor.Step*time.Second)), at},
		{"Nigar's code", factor.Code(nigars, at.Add(factor.Step*time.Second)), at.Add(factor.Step * time.Second)},
	} {
		if c.code == factor.Code(raufs, c.at) {
			continue
		}
		if a, err := l.prove(l.rauf, l.phone, c.code, c.at); err != nil || a.OK {
			t.Errorf("%s: %+v %v", c.name, a, err)
		}
	}
	if c := l.of(l.rauf); c.Failures < 2 || c.Unlocked != at.Unix() || c.UnlockedOn != l.phone {
		t.Fatalf("%+v", c)
	}
	// Nigar's own code still works for her: Rauf's tries cost her nothing.
	next := at.Add(2 * factor.Step * time.Second)
	if a, err := l.prove(l.nigar, l.other, factor.Code(nigars, next), next); err != nil || !a.OK {
		t.Fatalf("%+v %v", a, err)
	}
	// Rauf's code on Nigar's phone unlocks nothing.
	if _, err := l.prove(l.rauf, l.other, factor.Code(raufs, next), next); !errors.Is(err, ErrDevice) {
		t.Fatal(err)
	}
}

// Wrong codes are counted across all of a person's devices. The fifth in a
// row closes unlocking for 15 minutes, each one after doubles the wait, and
// while it is closed nothing is tried or written. A right code, or the
// admin, opens it again.
func TestWrongCodesCloseUnlockingAndDouble(t *testing.T) {
	l := newLab(t)
	seed := l.inPerson(l.rauf, t0)
	at := t0.Add(time.Hour)
	for i := 1; i < admins.FreeWrong; i++ {
		device := l.phone
		if i%2 == 0 {
			device = l.laptop
		}
		if a, err := l.prove(l.rauf, device, wrong(seed, at), at); err != nil || a.Closed || a.Wrong != i || !a.Wait.IsZero() {
			t.Fatalf("wrong code %d: %+v %v", i, a, err)
		}
	}
	a, err := l.prove(l.rauf, l.laptop, wrong(seed, at), at)
	if err != nil || !a.Closed || a.Wrong != admins.FreeWrong || !a.Wait.Equal(at.Add(admins.FirstWait)) {
		t.Fatalf("the fifth: %+v %v", a, err)
	}
	if c := l.of(l.rauf); c.Wait != at.Add(admins.FirstWait).Unix() || c.WrongOn != l.laptop {
		t.Fatalf("%+v", c)
	}
	// Closed: even the right code is not tried, and nothing is written.
	closed := l.raw(l.rauf)
	during := at.Add(admins.FirstWait - time.Second)
	if a, err := l.prove(l.rauf, l.phone, factor.Code(seed, during), during); !errors.Is(err, ErrWait) || a.OK ||
		a.Wrong != admins.FreeWrong || !a.Wait.Equal(at.Add(admins.FirstWait)) {
		t.Fatalf("while closed: %+v %v", a, err)
	}
	if _, err := l.finishAfar(l.rauf, l.phone, "123456", during); !errors.Is(err, ErrWait) {
		t.Fatal(err)
	}
	if _, _, err := l.useSetup(l.rauf, l.phone, "K7QFM 2XR9P", during); !errors.Is(err, ErrWait) {
		t.Fatal(err)
	}
	if _, err := l.prove(l.rauf, l.phone, "not a code", during); !errors.Is(err, ErrWait) {
		t.Fatal(err)
	}
	if l.raw(l.rauf) != closed {
		t.Fatal("a try while closed wrote")
	}
	// The next wrong code doubles the wait.
	after := at.Add(admins.FirstWait)
	if a, err := l.prove(l.rauf, l.phone, wrong(seed, after), after); err != nil || !a.Closed || !a.Wait.Equal(after.Add(2*admins.FirstWait)) {
		t.Fatalf("the sixth: %+v %v", a, err)
	}
	// The admin ends the wait; the count starts anew.
	var before Code
	l.do(func(tx *bolt.Tx) (err error) { before, err = EndWait(tx, l.rauf); return err })
	if before.Failures != admins.FreeWrong+1 {
		t.Fatalf("%+v", before)
	}
	if c := l.of(l.rauf); c.Failures != 0 || c.Wait != 0 || c.WrongOn != "" {
		t.Fatalf("%+v", c)
	}
	if a, err := l.prove(l.rauf, l.phone, factor.Code(seed, after), after); err != nil || !a.OK {
		t.Fatalf("%+v %v", a, err)
	}
	// A right code starts it anew too.
	later := after.Add(time.Hour)
	l.prove(l.rauf, l.phone, wrong(seed, later), later)
	l.prove(l.rauf, l.phone, factor.Code(seed, later), later)
	if c := l.of(l.rauf); c.Failures != 0 {
		t.Fatalf("%+v", c)
	}
	// The count stops growing, and the wait stays the longest.
	l.do(func(tx *bolt.Tx) error {
		r, err := load(tx, l.rauf)
		r.Failures, r.WrongOn = admins.MaxFailures, l.phone
		return errors.Join(err, keep(tx, l.rauf, r))
	})
	last := later.Add(time.Minute)
	if a, err := l.prove(l.rauf, l.phone, wrong(seed, last), last); err != nil || a.Wrong != admins.MaxFailures || !a.Wait.Equal(last.Add(admins.LongestWait)) {
		t.Fatalf("%+v %v", a, err)
	}
}

// What is not a code is refused unread and uncounted, as is a call with no
// keys, no time, or a person or device that is not there.
func TestMalformedInputIsNeitherReadNorCounted(t *testing.T) {
	l := newLab(t)
	l.inPerson(l.rauf, t0)
	l.setup(l.nigar, t0)
	at := t0.Add(time.Hour)
	raufs, nigars := l.raw(l.rauf), l.raw(l.nigar)
	for _, code := range []string{"", "12345", "1234567", "12345a", " 123456", "123456 ", "123456\n", "１２３４５６", "-12345", "+12345", "12 456", "0x1234"} {
		if _, err := l.prove(l.rauf, l.phone, code, at); !errors.Is(err, ErrInput) {
			t.Errorf("Prove(%q): %v", code, err)
		}
		if _, err := l.finishAfar(l.nigar, l.other, code, at); !errors.Is(err, ErrInput) {
			t.Errorf("FinishAfar(%q): %v", code, err)
		}
		if err := l.try(func(tx *bolt.Tx) error { return FinishInPerson(tx, l.keys, l.nigar, leyla, code, at) }); !errors.Is(err, ErrInput) {
			t.Errorf("FinishInPerson(%q): %v", code, err)
		}
	}
	for _, typed := range []string{"", "K7QFM 2XR9", "K7QFM 2XR9PA", "K7QFM 2XR90", "K7QFM_2XR9P", "K7QFM\x002XR9P", "123456", strings.Repeat("K", 1<<16)} {
		if _, _, err := l.useSetup(l.nigar, l.other, typed, at); !errors.Is(err, ErrInput) {
			t.Errorf("UseSetup(%q): %v", typed, err)
		}
	}
	if l.raw(l.rauf) != raufs || l.raw(l.nigar) != nigars {
		t.Fatal("malformed input wrote")
	}
	for name, fn := range map[string]func(tx *bolt.Tx) error{
		"no keys": func(tx *bolt.Tx) error { _, err := Prove(tx, nil, l.rauf, l.phone, "123456", at); return err },
		"no time": func(tx *bolt.Tx) error {
			_, err := Prove(tx, l.keys, l.rauf, l.phone, "123456", time.Unix(0, 0))
			return err
		},
		"setup, no keys": func(tx *bolt.Tx) error {
			_, _, err := MakeSetup(tx, nil, l.nigar, at)
			return err
		},
		"show, no admin": func(tx *bolt.Tx) error { _, err := ShowInPerson(tx, l.keys, l.nigar, "", at); return err },
		"show, an admin ID Borte never writes": func(tx *bolt.Tx) error {
			_, err := ShowInPerson(tx, l.keys, l.nigar, strings.ToUpper(leyla), at)
			return err
		},
		"finish, no admin": func(tx *bolt.Tx) error { return FinishInPerson(tx, l.keys, l.nigar, "x", "123456", at) },
	} {
		if err := l.try(fn); !errors.Is(err, ErrInput) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, person := range []string{"", strings.Repeat("f", 32), "../" + l.rauf[3:], l.phone} {
		if _, err := l.prove(person, l.phone, "123456", at); !errors.Is(err, ErrNoPerson) {
			t.Errorf("Prove for %q: %v", person, err)
		}
		if err := l.try(func(tx *bolt.Tx) error { _, err := Of(tx, person); return err }); !errors.Is(err, ErrNoPerson) {
			t.Errorf("Of(%q): %v", person, err)
		}
	}
	if l.raw(l.rauf) != raufs || l.raw(l.nigar) != nigars {
		t.Fatal("a refusal wrote")
	}
}

// A reset removes the key and what waits for one, locks nothing open by
// itself, and leaves the wait; removing a person removes their code.
func TestResetRemovesTheCodeAndWhatWaits(t *testing.T) {
	l := newLab(t)
	if err := l.try(func(tx *bolt.Tx) error { _, err := Reset(tx, l.rauf); return err }); !errors.Is(err, ErrNoCode) {
		t.Fatalf("nothing to reset: %v", err)
	}
	seed := l.inPerson(l.rauf, t0)
	var before Code
	l.do(func(tx *bolt.Tx) (err error) { before, err = Reset(tx, l.rauf); return err })
	if before.Set != t0.Unix() {
		t.Fatalf("%+v", before)
	}
	if r := l.raw(l.rauf); r != "" {
		t.Fatalf("a reset left %s", r)
	}
	at := t0.Add(time.Hour)
	if _, err := l.prove(l.rauf, l.phone, factor.Code(seed, at), at); !errors.Is(err, ErrNoCode) {
		t.Fatalf("the old key after a reset: %v", err)
	}
	// A setup code waiting ends too, but wrong codes and their wait stay.
	s := l.setup(l.rauf, at)
	for range admins.FreeWrong {
		l.useSetup(l.rauf, l.phone, "AAAAA AAAAA", at)
	}
	closed := l.of(l.rauf)
	l.do(func(tx *bolt.Tx) error { _, err := Reset(tx, l.rauf); return err })
	if c := l.of(l.rauf); c.SetupUntil != 0 || c.Failures != closed.Failures || c.Wait != closed.Wait || c.Wait == 0 {
		t.Fatalf("%+v", c)
	}
	after := time.Unix(closed.Wait, 0)
	if _, _, err := l.useSetup(l.rauf, l.phone, string(s), after); !errors.Is(err, ErrNoSetup) {
		t.Fatalf("a setup code after a reset: %v", err)
	}
	// Removing Rauf removes his record, and only his.
	l.inPerson(l.nigar, at)
	l.do(func(tx *bolt.Tx) error { _, err := people.Remove(tx, l.rauf); return err })
	if l.raw(l.rauf) != "" || l.raw(l.nigar) == "" {
		t.Fatal("removing Rauf did not remove his code alone")
	}
	var all map[string]Code
	l.do(func(tx *bolt.Tx) (err error) { all, err = All(tx); return err })
	if _, ok := all[l.rauf]; len(all) != 1 || ok || all[l.nigar].Set != at.Unix() {
		t.Fatalf("%+v", all)
	}
}

// A key sealed for one person, or as a key shown, opens for no one else
// and for no other use, and an admin's sign-in key is no person's code.
func TestASealedKeyOpensForItsPersonAndUseAlone(t *testing.T) {
	l := newLab(t)
	l.inPerson(l.rauf, t0)
	var shown factor.Seed
	l.do(func(tx *bolt.Tx) (err error) { shown, err = ShowInPerson(tx, l.keys, l.nigar, leyla, t0); return err })
	var rauf, nigar record
	_ = l.s.View(func(tx *bolt.Tx) error {
		rauf, _ = decode([]byte(l.rauf), tx.Bucket(store.Codes).Get([]byte(l.rauf)))
		nigar, _ = decode([]byte(l.nigar), tx.Bucket(store.Codes).Get([]byte(l.nigar)))
		return nil
	})
	adminKey, err := l.keys.Seal("sign-in key", l.nigar, shown[:])
	if err != nil {
		t.Fatal(err)
	}
	at := t0.Add(time.Hour)
	for name, key := range map[string][]byte{"Rauf's key": rauf.Key, "her own key shown": nigar.Shown, "a sign-in key": adminKey} {
		l.do(func(tx *bolt.Tx) error {
			return keep(tx, l.nigar, record{Key: key, Last: 1, Set: t0.Unix()})
		})
		if _, err := l.prove(l.nigar, l.other, factor.Code(shown, at), at); !errors.Is(err, ErrRecord) {
			t.Errorf("%s as Nigar's: %v", name, err)
		}
	}
}

// A record is read only whole and as written; a damaged one is refused,
// and so is a record of no person.
func TestADamagedRecordIsRefused(t *testing.T) {
	l := newLab(t)
	sealed := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, factor.SeedSize+seal.Overhead))
	hash := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{8}, 32))
	dev := l.phone
	good := map[string]string{
		"a key":        `{"key":"` + sealed + `","last":1,"set":1800000000}`,
		"a key, used":  `{"key":"` + sealed + `","last":1,"set":1800000000,"afar":true,"unlocked":1800000100,"unlocked_on":"` + dev + `","failures":2,"wrong_on":"` + dev + `"}`,
		"a setup code": `{"setup":"` + hash + `","setup_until":1800086400}`,
		"a key shown":  `{"shown":"` + sealed + `","shown_until":1800000600,"shown_device":"` + dev + `"}`,
		"in person":    `{"shown":"` + sealed + `","shown_until":1800000120,"shown_admin":"` + leyla + `"}`,
		"a wait":       `{"failures":5,"wait":1800000900,"wrong_on":"` + dev + `"}`,
	}
	bad := []string{
		`{}`, `null`, `[]`, ``, `{"key":"` + sealed + `","last":1,"set":1800000000}{}`,
		`{"key":"` + sealed + `","last":1,"set":1800000000,"admin":true}`,
		// A key of the wrong length, or without its time, or with a step
		// before the first.
		`{"key":"` + hash + `","last":1,"set":1800000000}`,
		`{"key":"","last":1,"set":1800000000}`,
		`{"key":"` + sealed + `","last":1}`,
		`{"key":"` + sealed + `","last":-1,"set":1800000000}`,
		`{"key":"` + sealed + `","last":1,"set":-1}`,
		// What only a key has, without one.
		`{"last":1,"failures":1,"wrong_on":"` + dev + `"}`,
		`{"afar":true,"failures":1,"wrong_on":"` + dev + `"}`,
		`{"set":1800000000,"failures":1,"wrong_on":"` + dev + `"}`,
		`{"unlocked":1800000100,"unlocked_on":"` + dev + `","failures":1,"wrong_on":"` + dev + `"}`,
		// An unlock without its device, or on no device Borte names.
		`{"key":"` + sealed + `","last":1,"set":1800000000,"unlocked":1800000100}`,
		`{"key":"` + sealed + `","last":1,"set":1800000000,"unlocked_on":"` + dev + `"}`,
		`{"key":"` + sealed + `","last":1,"set":1800000000,"unlocked":1800000100,"unlocked_on":"phone"}`,
		// Wrong codes out of shape.
		`{"failures":-1,"wrong_on":"` + dev + `"}`,
		`{"failures":65537,"wrong_on":"` + dev + `"}`,
		`{"failures":1}`,
		`{"failures":1,"wrong_on":"` + strings.ToUpper(dev) + `"}`,
		`{"key":"` + sealed + `","last":1,"set":1800000000,"wrong_on":"` + dev + `"}`,
		`{"key":"` + sealed + `","last":1,"set":1800000000,"wait":1800000900}`,
		`{"failures":5,"wait":-1,"wrong_on":"` + dev + `"}`,
		// A setup code out of shape, or beside a key.
		`{"setup":"` + sealed + `","setup_until":1800086400}`,
		`{"setup":"` + hash + `"}`,
		`{"setup_until":1800086400,"failures":1,"wrong_on":"` + dev + `"}`,
		`{"key":"` + sealed + `","last":1,"set":1800000000,"setup":"` + hash + `","setup_until":1800086400}`,
		// A key shown out of shape, shown nowhere or in two places, or
		// beside a key.
		`{"shown":"` + hash + `","shown_until":1800000600,"shown_device":"` + dev + `"}`,
		`{"shown":"` + sealed + `","shown_device":"` + dev + `"}`,
		`{"shown":"` + sealed + `","shown_until":1800000600}`,
		`{"shown":"` + sealed + `","shown_until":1800000600,"shown_device":"` + dev + `","shown_admin":"` + leyla + `"}`,
		`{"shown":"` + sealed + `","shown_until":1800000600,"shown_device":"x"}`,
		`{"shown_device":"` + dev + `","failures":1,"wrong_on":"` + dev + `"}`,
		`{"shown_admin":"` + leyla + `","failures":1,"wrong_on":"` + dev + `"}`,
		`{"key":"` + sealed + `","last":1,"set":1800000000,"shown":"` + sealed + `","shown_until":1800000600,"shown_device":"` + dev + `"}`,
		strings.Repeat(" ", maxRecord) + `{"failures":1,"wrong_on":"` + dev + `"}`,
	}
	read := func(v string) (error, error) {
		l.do(func(tx *bolt.Tx) error { return tx.Bucket(store.Codes).Put([]byte(l.rauf), []byte(v)) })
		var one, all error
		_ = l.s.View(func(tx *bolt.Tx) error {
			_, one = Of(tx, l.rauf)
			_, all = All(tx)
			return nil
		})
		return one, all
	}
	for name, v := range good {
		if one, all := read(v); one != nil || all != nil {
			t.Errorf("%s: %v %v", name, one, all)
		}
		// What keep writes of it reads back the same.
		var r record
		_ = json.Unmarshal([]byte(v), &r)
		w, _ := json.Marshal(r)
		if string(w) != v {
			t.Errorf("%s writes as %s", name, w)
		}
	}
	for _, v := range bad {
		if one, all := read(v); !errors.Is(one, ErrRecord) || !errors.Is(all, ErrRecord) {
			t.Errorf("%s: %v %v", v, one, all)
		}
	}
	// A good record under a key that names no person, or none Borte
	// writes, fails the list.
	for _, key := range []string{strings.Repeat("f", 32), "short"} {
		l.do(func(tx *bolt.Tx) error {
			return errors.Join(tx.Bucket(store.Codes).Put([]byte(l.rauf), []byte(good["a key"])),
				tx.Bucket(store.Codes).Put([]byte(key), []byte(good["a key"])))
		})
		if err := l.s.View(func(tx *bolt.Tx) error { _, err := All(tx); return err }); !errors.Is(err, ErrRecord) {
			t.Errorf("a record under %q: %v", key, err)
		}
		l.do(func(tx *bolt.Tx) error { return tx.Bucket(store.Codes).Delete([]byte(key)) })
	}
}

// Whatever decode takes, keep writes back as it read it, and decode takes
// that again: no record half-read.
func FuzzDecodeTakesOnlyWhatKeepWrites(f *testing.F) {
	sealed := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, factor.SeedSize+seal.Overhead))
	dev := strings.Repeat("c", 32)
	for _, s := range []string{
		`{"key":"` + sealed + `","last":1,"set":1800000000}`,
		`{"failures":5,"wait":1800000900,"wrong_on":"` + dev + `"}`,
		`{"shown":"` + sealed + `","shown_until":1800000600,"shown_device":"` + dev + `"}`,
		`{}`, `{"failures":1}`, ``,
	} {
		f.Add([]byte(s))
	}
	id := []byte(strings.Repeat("a", 32))
	f.Fuzz(func(t *testing.T, v []byte) {
		r, err := decode(id, v)
		if err != nil {
			return
		}
		if r.empty() {
			t.Fatalf("an empty record read: %q", v)
		}
		w, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		again, err := decode(id, w)
		if err != nil {
			t.Fatalf("%q read, but not as written: %q", v, w)
		}
		if w2, _ := json.Marshal(again); !bytes.Equal(w, w2) {
			t.Fatalf("%q changed on the way: %q", w, w2)
		}
	})
}
