// Package session keeps the admin pages' sessions ([ADR 0007]).
//
// A session lives only in borted's memory, under the SHA-256 of its token:
// the token itself is in the admin's cookie alone, and a restart of borted
// ends every session. A session is bound to the device it started on, by
// tunnel address and public key; a request from another address ends it.
// It ends after Idle without a request and after Total in all, and the
// caller ends it when its device leaves the admin-device set or its admin
// is removed.
//
// [ADR 0007]: https://github.com/denyfirst/borte/blob/main/docs/adr/0007-admin-pages-and-sign-in.md
package session

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"net/netip"
	"sync"
	"time"
)

// Lifetimes and bounds.
const (
	Idle     = 15 * time.Minute
	Total    = 8 * time.Hour
	FreshFor = 10 * time.Minute
	// PerAdmin bounds one admin's sessions: a new one past it ends their
	// oldest.
	PerAdmin = 4
	// TokenLength is a token's length in its cookie: 256 bits in unpadded
	// base64url.
	TokenLength = 43
)

var (
	// ErrNone is a token that names no open session.
	ErrNone = errors.New("no open session")
	// ErrMoved is a session asked for from another address; asking ended it.
	ErrMoved = errors.New("the session was asked for from another address, so it has ended")
	// ErrInput is a session the package will not start.
	ErrInput = errors.New("not a session this package starts")
)

var b64 = base64.RawURLEncoding

// Session is what a caller sees of a session. It holds no token.
type Session struct {
	Admin   string     // the admin's ID
	Device  netip.Addr // the device's tunnel address
	Key     [32]byte   // and its public key
	Started time.Time
	Seen    time.Time // the last request
	Fresh   time.Time // the last code typed
	csrf    [32]byte
}

// Ends is when the session ends if nothing else ends it first.
func (s Session) Ends() time.Time {
	idle, total := s.Seen.Add(Idle), s.Started.Add(Total)
	if idle.Before(total) {
		return idle
	}
	return total
}

// FreshUntil is when the last code typed stops counting as fresh.
func (s Session) FreshUntil() time.Time { return s.Fresh.Add(FreshFor) }

// IsFresh reports whether a code was typed within FreshFor of now.
func (s Session) IsFresh(now time.Time) bool { return now.Before(s.FreshUntil()) }

// CSRF is the session's token for requests that change something. The page
// carries it and sends it back in a header.
func (s Session) CSRF() string { return b64.EncodeToString(s.csrf[:]) }

// CheckCSRF compares a header's value with the session's token in constant
// time.
func (s Session) CheckCSRF(sent string) bool {
	return len(sent) == TokenLength && subtle.ConstantTimeCompare([]byte(sent), []byte(s.CSRF())) == 1
}

// Store holds the open sessions. Its zero value is ready.
type Store struct {
	mu   sync.Mutex
	open map[[32]byte]*Session
}

// hash is a token's key in the store. A token is 32 random bytes, so one
// SHA-256 is enough: nothing slow protects what cannot be guessed.
func hash(token string) ([32]byte, bool) {
	if len(token) != TokenLength {
		return [32]byte{}, false
	}
	raw, err := b64.DecodeString(token)
	if err != nil || len(raw) != 32 || b64.EncodeToString(raw) != token {
		return [32]byte{}, false
	}
	return sha256.Sum256(raw), true
}

// Start opens a session for an admin on their device and returns its
// token. byCode says the admin signed in with a code from their sign-in
// key, which counts as fresh; a recovery code signs in but renews nothing.
// Past PerAdmin, the admin's oldest session ends.
func (st *Store) Start(admin string, device netip.Addr, key [32]byte, now time.Time, byCode bool) (string, Session, error) {
	if admin == "" || !device.IsValid() || key == ([32]byte{}) || now.IsZero() {
		return "", Session{}, ErrInput
	}
	var raw [32]byte
	s := &Session{Admin: admin, Device: device, Key: key, Started: now, Seen: now}
	if byCode {
		s.Fresh = now
	}
	if _, err := rand.Read(raw[:]); err != nil {
		return "", Session{}, err
	}
	if _, err := rand.Read(s.csrf[:]); err != nil {
		return "", Session{}, err
	}
	token := b64.EncodeToString(raw[:])
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.open == nil {
		st.open = make(map[[32]byte]*Session)
	}
	st.sweep(now)
	var mine [][32]byte
	for h, o := range st.open {
		if o.Admin == admin {
			mine = append(mine, h)
		}
	}
	for len(mine) >= PerAdmin {
		oldest := 0
		for i, h := range mine {
			if st.open[h].Started.Before(st.open[mine[oldest]].Started) {
				oldest = i
			}
		}
		delete(st.open, mine[oldest])
		mine = append(mine[:oldest], mine[oldest+1:]...)
	}
	st.open[sha256.Sum256(raw[:])] = s
	return token, *s, nil
}

// sweep ends every session past its time. The caller holds mu.
func (st *Store) sweep(now time.Time) {
	for h, s := range st.open {
		if !now.Before(s.Ends()) {
			delete(st.open, h)
		}
	}
}

// Find returns the open session the token names and counts this request as
// its latest. A token from another address ends the session; the session
// ended comes back with ErrMoved, so the caller can say whose it was.
func (st *Store) Find(token string, from netip.Addr, now time.Time) (Session, error) {
	return st.find(token, from, now, true)
}

// Peek is Find for a request no person made, such as a page checking
// whether what it shows has changed: it holds every rule Find holds, ending
// a session that is idle, too old or asked from elsewhere, but leaves the
// session idle, so it still ends 15 minutes after the last real request.
func (st *Store) Peek(token string, from netip.Addr, now time.Time) (Session, error) {
	return st.find(token, from, now, false)
}

func (st *Store) find(token string, from netip.Addr, now time.Time, touch bool) (Session, error) {
	h, ok := hash(token)
	if !ok {
		return Session{}, ErrNone
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	s, ok := st.open[h]
	switch {
	case !ok:
		return Session{}, ErrNone
	case !now.Before(s.Ends()):
		delete(st.open, h)
		return Session{}, ErrNone
	case s.Device != from:
		delete(st.open, h)
		return *s, ErrMoved
	}
	if touch {
		s.Seen = now
	}
	return *s, nil
}

// Refresh records a code typed now in the session the token names.
func (st *Store) Refresh(token string, now time.Time) bool {
	h, ok := hash(token)
	if !ok {
		return false
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	s, ok := st.open[h]
	if ok {
		s.Fresh, s.Seen = now, now
	}
	return ok
}

// End ends the session the token names.
func (st *Store) End(token string) bool {
	h, ok := hash(token)
	if !ok {
		return false
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	_, ok = st.open[h]
	delete(st.open, h)
	return ok
}

// Keep ends every session keep refuses and returns how many it ended.
func (st *Store) Keep(keep func(Session) bool) int {
	st.mu.Lock()
	defer st.mu.Unlock()
	ended := 0
	for h, s := range st.open {
		if !keep(*s) {
			delete(st.open, h)
			ended++
		}
	}
	return ended
}

// EndAdmin ends every session of the admin with that ID.
func (st *Store) EndAdmin(id string) int {
	return st.Keep(func(s Session) bool { return s.Admin != id })
}

// Count returns how many sessions are open.
// Open reports whether the admin with that ID has a session open now.
func (st *Store) Open(id string, now time.Time) bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	for _, s := range st.open {
		if s.Admin == id && now.Before(s.Ends()) {
			return true
		}
	}
	return false
}

func (st *Store) Count() int {
	st.mu.Lock()
	defer st.mu.Unlock()
	return len(st.open)
}
