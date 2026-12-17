package passkey_test

import (
	"bytes"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/denyfirst/borte/internal/passkey"
)

type clock struct {
	mu sync.Mutex
	at time.Time
}

func (c *clock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.at }

func (c *clock) pass(d time.Duration) { c.mu.Lock(); c.at = c.at.Add(d); c.mu.Unlock() }

func newChallenges() (*passkey.Challenges, *clock) {
	c := &clock{at: time.Unix(1_800_000_000, 0)}
	return passkey.NewChallenges(c.now), c
}

// A challenge is taken once, by its holder, for its kind, before it ends.
func TestAChallengeIsTakenOnceByItsHolder(t *testing.T) {
	cs, _ := newChallenges()
	ch, err := cs.Make("10.77.0.14", passkey.Using)
	if err != nil || len(ch) != passkey.ChallengeSize {
		t.Fatalf("%x, %v", ch, err)
	}
	other, _ := cs.Make("10.77.0.14", passkey.Using)
	if bytes.Equal(ch, other) {
		t.Fatal("two challenges alike")
	}
	if !cs.Take("10.77.0.14", passkey.Using, ch) {
		t.Fatal("not taken")
	}
	if cs.Take("10.77.0.14", passkey.Using, ch) {
		t.Error("taken twice")
	}
	if !cs.Take("10.77.0.14", passkey.Using, other) || cs.Waiting() != 0 {
		t.Error("the other one")
	}
}

// Another holder, another kind, or bytes Borte never gave are refused; and
// a challenge found for the wrong holder or kind is gone, so the right one
// cannot take it after.
func TestAChallengeIsRefusedToAnyoneElseAndThenGone(t *testing.T) {
	cs, _ := newChallenges()
	for name, try := range map[string]func(ch []byte) bool{
		"another address": func(ch []byte) bool { return cs.Take("10.77.0.15", passkey.Using, ch) },
		"another kind":    func(ch []byte) bool { return cs.Take("10.77.0.14", passkey.Adding, ch) },
	} {
		ch, err := cs.Make("10.77.0.14", passkey.Using)
		if err != nil {
			t.Fatal(err)
		}
		if try(ch) {
			t.Errorf("%s: taken", name)
		}
		if cs.Take("10.77.0.14", passkey.Using, ch) {
			t.Errorf("%s: taken after", name)
		}
	}
	ch, _ := cs.Make("10.77.0.14", passkey.Using)
	for _, bad := range [][]byte{nil, ch[:16], append(bytes.Clone(ch), 0), bytes.Repeat([]byte{1}, passkey.ChallengeSize)} {
		if cs.Take("10.77.0.14", passkey.Using, bad) {
			t.Errorf("%x taken", bad)
		}
	}
	if !cs.Take("10.77.0.14", passkey.Using, ch) {
		t.Error("the real one was lost to a wrong guess")
	}
	if _, err := cs.Make("", passkey.Using); err == nil {
		t.Error("a challenge for no one")
	}
	if _, err := cs.Make("10.77.0.14", passkey.Kind(9)); err == nil {
		t.Error("a challenge of no kind")
	}
}

// Using a passkey has two minutes; adding one has five.
func TestAChallengeEnds(t *testing.T) {
	for _, c := range []struct {
		kind passkey.Kind
		life time.Duration
	}{{passkey.Using, 2 * time.Minute}, {passkey.Adding, 5 * time.Minute}} {
		cs, clk := newChallenges()
		inTime, _ := cs.Make("s", c.kind)
		late, _ := cs.Make("s", c.kind)
		clk.pass(c.life - time.Second)
		if !cs.Take("s", c.kind, inTime) {
			t.Errorf("%d: not taken a second before it ends", c.kind)
		}
		clk.pass(time.Second)
		if cs.Take("s", c.kind, late) {
			t.Errorf("%d: taken as it ended", c.kind)
		}
	}
}

// At most eight wait for one holder and 1024 in all; one that ends, is
// taken or is forgotten makes room again.
func TestChallengesAreBounded(t *testing.T) {
	cs, clk := newChallenges()
	var first []byte
	for i := range passkey.PerHolder {
		ch, err := cs.Make("10.77.0.14", passkey.Using)
		if err != nil {
			t.Fatalf("%d: %v", i, err)
		}
		first = cmpOr(first, ch)
	}
	if _, err := cs.Make("10.77.0.14", passkey.Using); !errors.Is(err, passkey.ErrBusy) {
		t.Fatalf("a fifth: %v", err)
	}
	if _, err := cs.Make("10.77.0.15", passkey.Using); err != nil {
		t.Fatalf("another holder: %v", err)
	}
	cs.Take("10.77.0.14", passkey.Using, first)
	if _, err := cs.Make("10.77.0.14", passkey.Using); err != nil {
		t.Fatalf("after one was taken: %v", err)
	}
	cs.Forget("10.77.0.14")
	if cs.Waiting() != 1 {
		t.Fatalf("%d wait after forgetting one holder", cs.Waiting())
	}
	for i := 1; i < passkey.AllMax; i++ {
		if _, err := cs.Make(fmt.Sprint("holder ", i), passkey.Using); err != nil {
			t.Fatalf("%d: %v", i, err)
		}
	}
	if _, err := cs.Make("one more", passkey.Using); !errors.Is(err, passkey.ErrBusy) {
		t.Fatalf("past %d: %v", passkey.AllMax, err)
	}
	clk.pass(passkey.UsingLife)
	if _, err := cs.Make("one more", passkey.Using); err != nil || cs.Waiting() != 1 {
		t.Fatalf("after they ended: %v, %d wait", err, cs.Waiting())
	}
}

func cmpOr(a, b []byte) []byte {
	if a != nil {
		return a
	}
	return b
}
