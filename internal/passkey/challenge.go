package passkey

import (
	"crypto/rand"
	"errors"
	"sync"
	"time"
)

// Kind is what a challenge is for.
type Kind uint8

const (
	// Adding is a challenge for adding a passkey.
	Adding Kind = iota + 1
	// Using is a challenge for using one: to unlock, sign in or confirm.
	Using
)

// How long a challenge lives: adding a passkey takes a name and a prompt,
// using one only a touch.
const (
	AddingLife = 5 * time.Minute
	UsingLife  = 2 * time.Minute
)

// Bounds on challenges waiting, so no one can spend the gate's memory. A
// page asks for its challenge before the tap (ADR 0011), and one it does
// not use waits until it ends, so a holder keeps room for a few.
const (
	PerHolder = 8
	AllMax    = 1024
)

// ErrBusy means too many challenges wait, for that holder or in all. The
// caller asks the person to wait; old ones end within minutes.
var ErrBusy = errors.New("too many passkey challenges wait")

// Challenges are the challenges Borte gave and has not seen back, in
// memory only: a restart drops them, and the page asks again. Each is for
// one holder (a device's address, or an admin's session) and one kind, and
// is taken once.
type Challenges struct {
	now func() time.Time

	mu      sync.Mutex
	waiting map[string]challenge // by the challenge's bytes
	held    map[string]int       // how many each holder has waiting
}

type challenge struct {
	holder string
	kind   Kind
	until  time.Time
}

// NewChallenges returns an empty set that tells time by now.
func NewChallenges(now func() time.Time) *Challenges {
	return &Challenges{now: now, waiting: map[string]challenge{}, held: map[string]int{}}
}

// Make gives holder a new challenge of kind: ChallengeSize random bytes.
func (c *Challenges) Make(holder string, kind Kind) ([]byte, error) {
	life := UsingLife
	switch kind {
	case Adding:
		life = AddingLife
	case Using:
	default:
		return nil, ErrBusy
	}
	if holder == "" {
		return nil, ErrBusy
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	c.drop(now)
	if c.held[holder] >= PerHolder || len(c.waiting) >= AllMax {
		return nil, ErrBusy
	}
	raw := make([]byte, ChallengeSize)
	if _, err := rand.Read(raw); err != nil {
		return nil, err
	}
	c.waiting[string(raw)] = challenge{holder: holder, kind: kind, until: now.Add(life)}
	c.held[holder]++
	return raw, nil
}

// Take reports whether got is a challenge of kind that holder was given
// and that has not ended. A challenge found is gone after this, whether it
// was holder's or not: none is taken twice.
func (c *Challenges) Take(holder string, kind Kind, got []byte) bool {
	if len(got) != ChallengeSize {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	ch, ok := c.waiting[string(got)]
	if !ok {
		return false
	}
	c.forget(string(got), ch)
	return ch.holder == holder && ch.kind == kind && c.now().Before(ch.until)
}

// Forget drops every challenge holder has waiting: when a session ends, or
// a device is no one's any more.
func (c *Challenges) Forget(holder string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for k, ch := range c.waiting {
		if ch.holder == holder {
			c.forget(k, ch)
		}
	}
}

// Waiting is how many challenges wait, ended or not.
func (c *Challenges) Waiting() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.waiting)
}

func (c *Challenges) drop(now time.Time) {
	for k, ch := range c.waiting {
		if !now.Before(ch.until) {
			c.forget(k, ch)
		}
	}
}

func (c *Challenges) forget(k string, ch challenge) {
	delete(c.waiting, k)
	if c.held[ch.holder]--; c.held[ch.holder] <= 0 {
		delete(c.held, ch.holder)
	}
}
