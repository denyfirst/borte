package admins

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net/netip"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/factor"
	"github.com/denyfirst/borte/internal/passkey"
	"github.com/denyfirst/borte/internal/seal"
	"github.com/denyfirst/borte/internal/store"
)

// Limits on wrong codes. They are counted on the admin's record, which
// names their one admin device and outlives a restart of borted. The first
// FreeWrong wrong codes in a row cost nothing; the FreeWrong-th closes
// sign-in for FirstWait, and each one after it doubles the wait, up to
// LongestWait. A right code opens it again and starts the count anew.
const (
	FreeWrong   = 5
	FirstWait   = 15 * time.Minute
	LongestWait = 24 * time.Hour
	// MaxFailures is where the count stops growing; the wait is long
	// before then.
	MaxFailures = 1 << 16
)

// WaitAfter is how long sign-in stays closed after the n-th wrong code in
// a row: nothing before FreeWrong. A person's unlocking follows the same
// rule (ADR 0010).
func WaitAfter(n int) time.Duration {
	if n < FreeWrong {
		return 0
	}
	wait := FirstWait
	for range n - FreeWrong {
		if wait >= LongestWait {
			break
		}
		wait *= 2
	}
	return min(wait, LongestWait)
}

// Use is what a code is typed for.
type Use uint8

const (
	// SignIn takes a code from the sign-in key or a recovery code.
	SignIn Use = 1
	// Confirm takes only a code from the sign-in key: the fresh factor.
	Confirm Use = 2
)

// Proof is what an admin typed: a code from their sign-in key, or one of
// their recovery codes. Exactly one is given.
type Proof struct {
	Code     string
	Recovery string
}

// Attempt is how a typed code went.
type Attempt struct {
	OK           bool
	ByRecovery   bool
	RecoveryLeft int
	Wrong        int       // wrong codes in a row, this one included
	Wait         time.Time // no code is tried before then; zero for none
	Closed       bool      // this wrong code closed sign-in
}

// Prove checks a code an admin typed, in the transaction that keeps what
// it changes: the step taken, so a code works once; a recovery code used;
// the count of wrong codes and the wait it brings. While sign-in is closed,
// no code is tried, nothing is written, and the error is ErrWait.
// Malformed input is ErrInput, and is not counted: it cannot be right.
func Prove(tx *bolt.Tx, keys *seal.Keys, id string, use Use, p Proof, now time.Time) (Attempt, error) {
	b := tx.Bucket(store.Admins)
	v := b.Get([]byte(id))
	if v == nil {
		return Attempt{}, ErrNotFound
	}
	r, err := decode([]byte(id), v)
	if err != nil {
		return Attempt{}, err
	}
	if now.Unix() < r.Wait {
		return Attempt{Wrong: r.Failures, Wait: time.Unix(r.Wait, 0)}, ErrWait
	}
	var letters string
	switch {
	case keys == nil || now.Unix() <= 0:
		return Attempt{}, ErrInput
	case use == SignIn && p.Code == "" && p.Recovery != "":
		var ok bool
		if letters, ok = factor.ParseRecovery(p.Recovery); !ok {
			return Attempt{}, ErrInput
		}
	case (use == SignIn || use == Confirm) && p.Recovery == "" && validCode(p.Code):
	default:
		return Attempt{}, ErrInput
	}

	a := Attempt{}
	if letters != "" {
		d, err := keys.Digest(id, letters)
		if err != nil {
			return Attempt{}, err
		}
		at := -1
		for i, h := range r.Recovery {
			if subtle.ConstantTimeCompare(h, d[:]) == 1 {
				at = i
			}
		}
		if at >= 0 {
			r.Recovery = append(r.Recovery[:at], r.Recovery[at+1:]...)
			a.OK, a.ByRecovery = true, true
		}
	} else {
		seed, err := keys.Open(sealUse, id, r.Seed)
		if err != nil {
			return Attempt{}, ErrRecord
		}
		var s factor.Seed
		if len(seed) != len(s) {
			clear(seed)
			return Attempt{}, ErrRecord
		}
		copy(s[:], seed)
		clear(seed)
		step, ok := factor.Check(s, p.Code, now, r.Last)
		clear(s[:])
		if ok {
			r.Last = step
			a.OK = true
		}
	}

	return settle(b, id, r, a, use, now)
}

// settle keeps how an attempt went on the admin's record: a right one
// opens sign-in again and starts the count anew, and notes a sign-in; a
// wrong one counts, and closes sign-in by the rule above.
func settle(b *bolt.Bucket, id string, r record, a Attempt, use Use, now time.Time) (Attempt, error) {
	if a.OK {
		r.Failures, r.Wait = 0, 0
		if use == SignIn {
			r.SignedIn = now.Unix()
		}
	} else {
		r.Failures = min(r.Failures+1, MaxFailures)
		if wait := WaitAfter(r.Failures); wait > 0 {
			r.Wait = now.Add(wait).Unix()
			a.Wait, a.Closed = time.Unix(r.Wait, 0), true
		}
	}
	a.Wrong, a.RecoveryLeft = r.Failures, len(r.Recovery)
	v, err := json.Marshal(r)
	if err != nil {
		return Attempt{}, err
	}
	if err := b.Put([]byte(id), v); err != nil {
		return Attempt{}, err
	}
	return a, nil
}

// ProvePasskey checks a passkey an admin used to sign in or to confirm
// ([ADR 0011]), in the transaction that keeps what it changes: check says
// whether it is right, with nil, or refused, with passkey.ErrRefused or
// passkey.ErrCounter. While sign-in is closed check is not run, nothing is
// written, and the error is ErrWait. A refused passkey counts as a wrong
// code, by the same rule; a right one counts as a right code. Any other
// error from check is returned as it is, and nothing is counted.
//
// [ADR 0011]: https://github.com/denyfirst/borte/blob/main/docs/adr/0011-passkeys.md
func ProvePasskey(tx *bolt.Tx, id string, use Use, now time.Time, check func() error) (Attempt, error) {
	b := tx.Bucket(store.Admins)
	v := b.Get([]byte(id))
	if v == nil {
		return Attempt{}, ErrNotFound
	}
	r, err := decode([]byte(id), v)
	if err != nil {
		return Attempt{}, err
	}
	if now.Unix() < r.Wait {
		return Attempt{Wrong: r.Failures, Wait: time.Unix(r.Wait, 0)}, ErrWait
	}
	if (use != SignIn && use != Confirm) || now.Unix() <= 0 {
		return Attempt{}, ErrInput
	}
	switch err := check(); {
	case errors.Is(err, passkey.ErrRefused) || errors.Is(err, passkey.ErrCounter):
		return settle(b, id, r, Attempt{}, use, now)
	case err != nil:
		return Attempt{}, err
	}
	return settle(b, id, r, Attempt{OK: true}, use, now)
}

// validCode is six decimal digits, the only form a sign-in code takes.
func validCode(code string) bool {
	if len(code) != factor.Digits {
		return false
	}
	for i := range len(code) {
		if code[i] < '0' || code[i] > '9' {
			return false
		}
	}
	return true
}

// ByDevice returns the admin whose admin device is at addr.
func ByDevice(tx *bolt.Tx, addr netip.Addr) (Admin, error) {
	all, err := List(tx)
	if err != nil {
		return Admin{}, err
	}
	for _, a := range all {
		if a.Device == addr {
			return a, nil
		}
	}
	return Admin{}, ErrNotFound
}

// ByID returns the admin with that ID.
func ByID(tx *bolt.Tx, id string) (Admin, error) {
	v := tx.Bucket(store.Admins).Get([]byte(id))
	if v == nil {
		return Admin{}, ErrNotFound
	}
	r, err := decode([]byte(id), v)
	if err != nil {
		return Admin{}, err
	}
	return r.admin(id), nil
}
