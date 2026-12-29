// Package auditcopy has borted send a copy of the audit log to the
// organisation's own log server ([ADR 0018]): what is sent and when, and what
// is kept of how far it is.
//
// The log itself is the queue. borted keeps the number of the last record that
// arrived, and sends what comes after it. It has no network: borte-log sends,
// to the server that stands in a file of root's, and borted asks it which one
// that is before each call. So root's file decides where the copy goes, and
// borted follows.
//
// A server root names is on trial until the whole log arrived there. The one
// before it keeps its place until then, and has it again when root takes the
// new one back.
//
// [ADR 0018]: https://github.com/denyfirst/borte/blob/main/docs/adr/0018-a-copy-of-the-audit-log.md
package auditcopy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/audit"
	"github.com/denyfirst/borte/internal/logsafe"
	"github.com/denyfirst/borte/internal/logserver"
	"github.com/denyfirst/borte/internal/store"
)

// State is what the gate knows of its audit log's copy. The zero State is a
// gate without one.
type State struct {
	On    *Copy `json:"on,omitempty"`    // the copy that is on
	Trial *Copy `json:"trial,omitempty"` // one root named, until the whole log arrived there
}

// Copy is one log server's, and how far it is. Every time is in Unix seconds,
// and zero when there is none.
type Copy struct {
	// Server is the log server as borte-log's file has it.
	Server string `json:"server"`
	Since  int64  `json:"since"` // when it was on, or for a trial begun

	// Sent is the last record that arrived, and Hash its hash: with another
	// one in the log now, the log is not the one that was sent.
	Sent uint64 `json:"sent,omitempty"`
	Hash []byte `json:"hash,omitempty"`
	// Ends is that the server ended TLS once. It has to each time then: one
	// that closes instead may be somebody on the way.
	Ends bool `json:"ends,omitempty"`

	// Arrived is when a record arrived last, and Heard when the server took
	// anything last, if only how far the log is. Next is when to try again,
	// Failing when the first try failed since then, Tries how many did, and Why
	// how the last one ended: 0 when borte-log itself did not answer.
	Arrived int64            `json:"arrived,omitempty"`
	Heard   int64            `json:"heard,omitempty"`
	Next    int64            `json:"next,omitempty"`
	Failing int64            `json:"failing,omitempty"`
	Tries   int              `json:"tries,omitempty"`
	Why     logserver.Result `json:"why,omitempty"`
}

// key is the state's place in the store's Meta bucket.
var key = []byte("audit-copy")

// ErrState is returned for a state this version does not understand.
var ErrState = errors.New("auditcopy: what the gate knows of its audit log's copy cannot be read")

// Read reads the state: the zero State until root named a log server.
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

// valid reports whether s is one this package keeps.
func (s State) valid() bool {
	return (s.On == nil || s.On.valid()) && (s.Trial == nil || s.Trial.valid())
}

func (c *Copy) valid() bool {
	_, err := logserver.ParseServer(c.Server)
	return err == nil && c.Since > 0 && (len(c.Hash) == 32) == (c.Sent > 0) && (c.Sent > 0 || len(c.Hash) == 0) &&
		c.Arrived >= 0 && c.Heard >= 0 && c.Next >= 0 && c.Failing >= 0 && (c.Failing > 0) == (c.Tries > 0) && c.Tries >= 0 &&
		(c.Why == 0 || c.Why.Valid() && c.Failing > 0)
}

// At is the log server c is about.
func (c *Copy) At() logserver.Server {
	s, _ := logserver.ParseServer(c.Server) // valid held it to be one
	return s
}

// change runs f on the state. One that cannot be read is begun anew: root's
// file still says where the copy goes, and all of it goes there once more.
func change(tx *bolt.Tx, f func(*State) error) error {
	s, err := Read(tx)
	if err != nil {
		s = State{}
	}
	if err := f(&s); err != nil {
		return err
	}
	if !s.valid() {
		return ErrState
	}
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	return tx.Bucket(store.Meta).Put(key, b)
}

// Now is the copy that is sent to: the trial's while there is one, or nil.
func (s State) Now() *Copy {
	if s.Trial != nil {
		return s.Trial
	}
	return s.On
}

// follows reports whether the copy goes to the log server to by what is kept.
func (s State) follows(to logserver.Server) bool {
	c := s.Now()
	return c != nil && c.Server == to.String()
}

// Begin puts the log server to on trial: the whole log goes there from its
// first record on, also where it had some of it before.
func Begin(tx *bolt.Tx, to logserver.Server, now time.Time) error {
	return change(tx, func(s *State) error {
		s.Trial = &Copy{Server: to.String(), Since: now.Unix()}
		return nil
	})
}

// follow has the state follow root's file, which names to. The server that was
// on before a trial goes on where it was, and any other is on trial.
func follow(tx *bolt.Tx, to logserver.Server, now time.Time) error {
	if s, err := Read(tx); err == nil && s.Trial != nil && s.On != nil && s.On.Server == to.String() {
		return Back(tx, now)
	}
	return Begin(tx, to, now)
}

// done ends the trial: the whole log arrived, so the copy is on, and the audit
// log says so.
func done(tx *bolt.Tx, now time.Time) error {
	return change(tx, func(s *State) error {
		to := s.Trial.At()
		at := fmt.Sprintf("%s port %d", to.At.Addr(), to.At.Port())
		if to.Name != to.At.Addr().String() {
			at = to.Name + ", " + at
		}
		held := "SHA-256 " + to.Cert.Fingerprint()
		if to.Cert.Public() {
			held = "a public certificate for " + to.Cert.Name
		}
		s.On, s.Trial = s.Trial, nil
		s.On.Since = now.Unix()
		return record(tx, audit.Done, "Root turned on the audit log's copy, to "+at+", known by "+held+".", now)
	})
}

// Back keeps that root took the trial back, or that it failed. The copy that
// was on before is on again.
func Back(tx *bolt.Tx, now time.Time) error {
	s, err := Read(tx)
	if err != nil || s.Trial == nil {
		return err
	}
	return change(tx, func(s *State) error {
		why := ""
		switch t := s.Trial; {
		case t.Failing != 0 && t.Why == 0:
			why = ": borte-log did not answer"
		case t.Failing != 0:
			why = ": " + t.Why.String()
		}
		some := "No record is known to have arrived there."
		if s.Trial.Sent != 0 {
			some = "Part of the log had arrived there."
		}
		say := "Root did not turn on the audit log's copy, to " + s.Trial.At().Host() + why + ". " + some
		s.Trial = nil
		return record(tx, audit.Failed, say, now)
	})
}

// End keeps that root turned the copy off. One that was off already is nothing
// to record.
func End(tx *bolt.Tx, now time.Time) error {
	if err := Back(tx, now); err != nil && !errors.Is(err, ErrState) {
		return err
	}
	if s, err := Read(tx); err == nil && s.On == nil {
		return nil
	}
	return change(tx, func(s *State) error {
		where := ""
		if s.On != nil {
			where = ", which went to " + s.On.At().Host()
		}
		*s = State{}
		return record(tx, audit.Done, "Root turned off the audit log's copy"+where+".", now)
	})
}

// Restored turns the copy off, as the gate comes back from a backup: the
// backup does not hold the file that lets borte-log send. It returns the log
// server the old gate had.
func Restored(tx *bolt.Tx) (was *logserver.Server, err error) {
	err = change(tx, func(s *State) error {
		if s.On != nil {
			at := s.On.At()
			was = &at
		}
		*s = State{}
		return nil
	})
	return was, err
}

// Action is the audit log's word for what root did with its copy.
const Action = "audit-copy"

// record has the audit log say it. A name that looks like a secret is left out
// of the sentence, and the end of one that is too long.
func record(tx *bolt.Tx, o audit.Outcome, say string, now time.Time) error {
	say = logsafe.Clean(say)
	if len(say) > audit.MaxSay {
		say = say[:audit.MaxSay-3] + "…" // a server's name and all the rest are ASCII
	}
	_, err := audit.Append(tx, audit.Record{Time: now.Unix(), Actor: "root", Action: Action, Outcome: o, Say: say})
	return err
}
