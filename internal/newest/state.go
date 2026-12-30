// Package newest has borted look for a newer Borte, and keeps what the gate
// knows of one ([ADR 0019]).
//
// borte-updates asks GitHub, and holds the answer to denyfirst's signature.
// borted hears a release's name or a reason why there is none. A signature
// says who made a release, not that it is the newest. So the newest that the
// gate ever heard of is kept: when GitHub names an older one later, a release
// was taken back, or somebody keeps it from this gate.
//
// Nothing is looked for until an admin asks.
//
// [ADR 0019]: https://github.com/denyfirst/borte/blob/main/docs/adr/0019-a-newer-release.md
package newest

import (
	"bytes"
	"encoding/json"
	"errors"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/store"
	"github.com/denyfirst/borte/internal/updates"
	"github.com/denyfirst/borte/internal/version"
)

// State is what the gate knows. Every time is in Unix seconds, and zero when
// there is none.
type State struct {
	// Daily says that an admin has the gate look every day.
	Daily bool `json:"daily,omitempty"`
	// Asked says that an admin asked for a look, and that it has not ended.
	Asked bool `json:"asked,omitempty"`
	// By is the release key that all below was held to. What another key
	// signed counts for nothing: whoever stole the old one could have named a
	// release that is newer than all of denyfirst's.
	By string `json:"by,omitempty"`

	// Tried is when the last look ended, whatever came of it.
	Tried int64 `json:"tried,omitempty"`
	// Looked is when GitHub last said which release is the newest, and Named
	// is that one: "" when it had none.
	Looked int64  `json:"looked,omitempty"`
	Named  string `json:"named,omitempty"`

	// Newest is the newest release the gate ever heard of, or ran, and Since
	// is when it first did.
	Newest string `json:"newest,omitempty"`
	Since  int64  `json:"since,omitempty"`
	// Back is since when GitHub names an older one than that, or none.
	Back int64 `json:"back,omitempty"`

	// Failing is since when no look has said which release is the newest, and
	// Why is how the last one ended: 0 when borte-updates itself did not
	// answer.
	Failing int64          `json:"failing,omitempty"`
	Why     updates.Result `json:"why,omitempty"`
	// Unsigned is since when GitHub gives a list that denyfirst did not sign.
	// A look that hears nothing does not end that.
	Unsigned int64 `json:"unsigned,omitempty"`
}

// key is the state's place in the store's Meta bucket.
var key = []byte("updates")

// ErrState is returned for a state this version does not understand.
var ErrState = errors.New("newest: what the gate knows of newer releases cannot be read")

// Read reads the state: the zero State until somebody asked.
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
	if s.By != updates.ReleaseKey {
		return State{Daily: s.Daily, Asked: s.Asked}, nil
	}
	return s, nil
}

func (s State) valid() bool {
	for _, at := range []int64{s.Tried, s.Looked, s.Since, s.Back, s.Failing, s.Unsigned} {
		if at < 0 {
			return false
		}
	}
	for _, r := range []string{s.Named, s.Newest} {
		if r != "" && !version.Final(r) {
			return false
		}
	}
	return s.Why == 0 || updates.Answer{Result: s.Why}.Valid()
}

// change runs f on the state. One that cannot be read is begun anew.
func change(tx *bolt.Tx, f func(*State)) error {
	s, err := Read(tx)
	if err != nil {
		s = State{}
	}
	f(&s)
	s.By = updates.ReleaseKey
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	return tx.Bucket(store.Meta).Put(key, b)
}

// Turn has the gate look every day from now on, beginning at once, or no
// longer. It reports whether that changed anything.
func Turn(tx *bolt.Tx, daily bool) (changed bool, err error) {
	s, err := Read(tx)
	if err == nil && s.Daily == daily {
		return false, nil
	}
	return true, change(tx, func(s *State) {
		s.Daily, s.Asked = daily, daily
		if daily { // what failed before was a look now and then
			s.Failing, s.Why = 0, 0
		}
	})
}

// Ask has the gate look once, at once. The look goes on without whoever asked,
// and one that is asked for already is not asked for twice.
func Ask(tx *bolt.Tx) error {
	if s, err := Read(tx); err == nil && s.Asked {
		return nil
	}
	return change(tx, func(s *State) { s.Asked = true })
}

// Newer reports whether a newer release is out than the one that runs, and
// nothing speaks against taking it.
func (s State) Newer(running string) bool {
	return s.Back == 0 && s.Unsigned == 0 && version.Older(running, s.Newest)
}

// How often the gate looks by itself.
const (
	lookEvery = 24 * time.Hour
	// againEvery is how soon after a look that failed.
	againEvery = time.Hour
)

// wait is how long until the gate looks again, and zero when it is time or an
// admin asked. One longer than any wait is a clock's that was wrong.
func (s State) wait(now time.Time) time.Duration {
	if s.Asked {
		return 0
	}
	every := lookEvery
	if s.Failing != 0 {
		every = againEvery
	}
	if d := time.Unix(s.Tried, 0).Add(every).Sub(now); d > 0 && d <= every {
		return d
	}
	return 0
}

// ended keeps how a look of the gate, which runs release running, ended: with
// a, or with the zero Answer when borte-updates did not answer.
func (s *State) ended(a updates.Answer, running string, now time.Time) {
	at := now.Unix()
	s.Tried, s.Asked = at, false
	if a.Result != updates.Found && a.Result != updates.NoRelease {
		s.Why = a.Result
		if s.Failing == 0 {
			s.Failing = at
		}
		if a.Result == updates.NotSigned && s.Unsigned == 0 {
			s.Unsigned = at
		}
		return
	}
	s.Looked, s.Named = at, a.Release
	s.Failing, s.Why, s.Unsigned = 0, 0, 0
	// The one that runs here was checked when it was put in place.
	for _, r := range []string{running, a.Release} {
		if version.Final(r) && (s.Newest == "" || version.Older(s.Newest, r)) {
			s.Newest, s.Since = r, at
		}
	}
	switch {
	case s.Named == s.Newest:
		s.Back = 0
	case s.Back == 0:
		s.Back = at
	}
}
