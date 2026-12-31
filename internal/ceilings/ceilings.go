// Package ceilings keeps what the gate knows of its ceiling over time ([ADR
// 0020]): which one borted saw last, so that a change of root's is in the
// audit log, and since when the devices it adds send to each network. What a
// device sends into the tunnel stands in its own WireGuard app from the day it
// was added, and the gate cannot change that.
//
// It decides nothing. The ceiling itself is root's file, which borte-netd
// holds every grant to.
//
// [ADR 0020]: https://github.com/denyfirst/borte/blob/main/docs/adr/0020-the-first-ten-minutes.md
package ceilings

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/ceiling"
	"github.com/denyfirst/borte/internal/store"
)

// maxWays bounds the networks kept.
const maxWays = 512

// Way is a network that devices added since then send to.
type Way struct {
	Network netip.Prefix `json:"network"`
	// Since is in Unix seconds, and 0 for a network that was there before the
	// gate kept this: every device sends to it.
	Since int64 `json:"since,omitempty"`
}

// State is what is kept.
type State struct {
	Last string `json:"last"` // the ceiling borted saw last, as its file has it
	Ways []Way  `json:"ways,omitempty"`
}

// key is the state's place in the store's Meta bucket.
var key = []byte("ceiling")

// ErrState is returned for a state this version does not understand.
var ErrState = errors.New("ceilings: what the gate knows of its earlier ceiling cannot be read")

// Read reads the state: the zero State before the first Note.
func Read(tx *bolt.Tx) (State, error) {
	var s State
	v := tx.Bucket(store.Meta).Get(key)
	if v == nil {
		return s, nil
	}
	d := json.NewDecoder(bytes.NewReader(v))
	d.DisallowUnknownFields()
	if err := d.Decode(&s); err != nil || !s.valid() {
		return State{}, ErrState
	}
	return s, nil
}

func (s State) valid() bool {
	if _, err := ceiling.Parse([]byte(s.Last)); err != nil || len(s.Ways) > maxWays {
		return false
	}
	return !slices.ContainsFunc(s.Ways, func(w Way) bool {
		return !w.Network.IsValid() || w.Network.Masked() != w.Network || w.Since < 0
	})
}

// Since says since when the devices added here send to the whole of p, in Unix
// seconds, and for which network. It is not ok when none of them does.
func (s State) Since(p netip.Prefix) (network netip.Prefix, since int64, ok bool) {
	for _, w := range s.Ways {
		if ceiling.In(p, w.Network) && (!ok || w.Since < since) {
			network, since, ok = w.Network, w.Since, true
		}
	}
	return network, since, ok
}

// Sends reports whether a device borted found at found, in Unix seconds, sends
// to the whole of p. If not, network is the one it was added before, or not
// valid when no device added here sends there. Before the first Note nothing
// is known of any, and all count as sending.
func (s State) Sends(found int64, p netip.Prefix) (network netip.Prefix, sends bool) {
	if s.Last == "" {
		return network, true
	}
	network, since, ok := s.Since(p)
	return network, ok && since <= found
}

// Note keeps c as the ceiling the gate has now, and sends as what a device
// added from now on sends into the tunnel. It returns what changed since the
// last time: nothing the first time, and nothing when it is the same. A state
// that cannot be read is begun anew, and told as an error beside.
func Note(tx *bolt.Tx, c *ceiling.Ceiling, sends []netip.Prefix, now time.Time) ([]ceiling.Change, error) {
	s, unread := Read(tx)
	next := State{Last: string(c.Marshal())}
	var changed []ceiling.Change
	if s.Last == "" {
		for _, p := range sends {
			next.Ways = append(next.Ways, Way{Network: p})
		}
	} else {
		was, err := ceiling.Parse([]byte(s.Last))
		if err != nil {
			return nil, err // Read tried it
		}
		changed = slices.DeleteFunc(ceiling.Compare(was.Rules(), c.Rules()), func(x ceiling.Change) bool { return x.Fate == ceiling.Kept })
		next.Ways = s.after(sends, now)
	}
	b, err := json.Marshal(next)
	if err != nil {
		return nil, err
	}
	if v := tx.Bucket(store.Meta).Get(key); !bytes.Equal(v, b) {
		if err := tx.Bucket(store.Meta).Put(key, b); err != nil {
			return nil, err
		}
	}
	return changed, unread
}

// after is Ways once devices send to sends. A network that lies in one they
// sent to before keeps that one's day. A wider one is new, and the older
// devices still send to what they knew of it.
func (s State) after(sends []netip.Prefix, now time.Time) (out []Way) {
	for _, p := range sends {
		if _, since, ok := s.Since(p); ok {
			out = append(out, Way{p, since})
			continue
		}
		out = append(out, Way{p, now.Unix()})
		for _, w := range s.Ways {
			if ceiling.In(w.Network, p) {
				out = append(out, w)
			}
		}
	}
	return out[:min(len(out), maxWays)]
}
