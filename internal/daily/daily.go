// Package daily keeps what the gate knows of its backups ([ADR 0014]):
// whether Borte makes one every day, when the last one was made, how the
// last days went, and when root made the recovery code. The gate's page
// shows it. No secret is in it, and no backup: those are root's.
//
// A day is the server's own, so every time given here must be in its zone.
//
// [ADR 0014]: https://github.com/denyfirst/borte/blob/main/docs/adr/0014-backup-and-restore.md
package daily

import (
	"bytes"
	"encoding/json"
	"errors"
	"slices"
	"time"
	"unicode/utf8"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/store"
)

// Dir is where the daily backups are, a folder of root's alone.
const Dir = "/var/backups/borte"

// Keep is how many of the daily backups stay, and how many days the gate's
// page looks back on.
const Keep = 14

// due is the hour by which the day's backup is made: its timer starts it
// between three and four.
const due = 5

// MaxWhy bounds the reason a backup failed for, in bytes.
const MaxWhy = 400

// Day is a day on which a backup was made or failed.
type Day struct {
	Date string `json:"date"` // such as 2026-12-27
	Made bool   `json:"made"`
}

// State is what the gate knows of its backups. Every time is in Unix
// seconds, and zero when there is none.
type State struct {
	Code  int64 `json:"code,omitempty"` // when root made the recovery code
	On    bool  `json:"on,omitempty"`   // one is made every day
	Since int64 `json:"since,omitempty"`
	Made  int64 `json:"made,omitempty"` // the last one, daily or by hand
	Size  int64 `json:"size,omitempty"` // in bytes
	// Failed is the last daily one that failed since Made, and Why says in
	// words what stopped it.
	Failed int64  `json:"failed,omitempty"`
	Why    string `json:"why,omitempty"`
	Days   []Day  `json:"days,omitempty"` // the newest Keep of them, in order
}

// key is the state's place in the store's Meta bucket.
var key = []byte("backups")

// ErrState is returned for a state this version does not understand.
var ErrState = errors.New("daily: what the gate knows of its backups cannot be read")

// Read reads the state: the zero State before the first backup.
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
	if s.Code < 0 || s.Since < 0 || s.Made < 0 || s.Size < 0 || s.Failed < 0 || len(s.Why) > MaxWhy ||
		(s.Failed == 0) != (s.Why == "") || s.On != (s.Since != 0) || len(s.Days) > Keep {
		return false
	}
	for i, d := range s.Days {
		if _, err := time.Parse(time.DateOnly, d.Date); err != nil || i > 0 && d.Date <= s.Days[i-1].Date {
			return false
		}
	}
	return true
}

func change(tx *bolt.Tx, f func(*State)) error {
	s, err := Read(tx)
	if err != nil {
		// Nothing else of the gate goes by it, so what cannot be read is
		// begun anew.
		s = State{}
	}
	f(&s)
	if !s.valid() {
		return ErrState
	}
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	return tx.Bucket(store.Meta).Put(key, b)
}

// NewCode keeps that root made a recovery code at now.
func NewCode(tx *bolt.Tx, now time.Time) error {
	return change(tx, func(s *State) { s.Code = now.Unix() })
}

// Turn keeps whether a backup is made every day from now on.
func Turn(tx *bolt.Tx, on bool, now time.Time) error {
	return change(tx, func(s *State) {
		switch {
		case !on:
			s.On, s.Since = false, 0
		case !s.On:
			s.On, s.Since = true, now.Unix()
		}
	})
}

// Made keeps that a backup of so many bytes was made at now.
func Made(tx *bolt.Tx, size int64, now time.Time) error {
	return change(tx, func(s *State) {
		s.Made, s.Size, s.Failed, s.Why = now.Unix(), size, 0, ""
		s.day(now, true)
	})
}

// Failed keeps that the daily backup failed at now, and why, as far as
// MaxWhy.
func Failed(tx *bolt.Tx, why string, now time.Time) error {
	for len(why) > MaxWhy {
		_, n := utf8.DecodeLastRuneInString(why)
		why = why[:len(why)-n]
	}
	return change(tx, func(s *State) {
		s.Failed, s.Why = now.Unix(), why
		s.day(now, false)
	})
}

// Restored forgets what is the old server's alone, as the gate comes back
// from a backup on another: no backup is on this one yet, and none is made
// every day until root's command turns that on here. It reports whether it
// was on there.
func Restored(tx *bolt.Tx) (wasOn bool, err error) {
	err = change(tx, func(s *State) {
		wasOn = s.On
		*s = State{Code: s.Code}
	})
	return wasOn, err
}

// day keeps how now's day went. One backup is enough for a day, whatever
// else failed on it. Days after now's are a clock's that was wrong.
func (s *State) day(now time.Time, made bool) {
	date := now.Format(time.DateOnly)
	s.Days = slices.DeleteFunc(s.Days, func(d Day) bool { return d.Date > date })
	if n := len(s.Days); n != 0 && s.Days[n-1].Date == date {
		s.Days[n-1].Made = s.Days[n-1].Made || made
	} else {
		s.Days = append(s.Days, Day{date, made})
	}
	s.Days = s.Days[max(0, len(s.Days)-Keep):]
}

// Mark is how a day went.
type Mark byte

const (
	// None is a day of which nothing was heard.
	None Mark = iota
	// Fail is a day whose backup failed.
	Fail
	// Good is a day with a backup.
	Good
)

// Without is how many of the newest days have no backup while one is made
// every day, as Row counts its days, but as far back as it goes.
func (s State) Without(now time.Time) int {
	if !s.On {
		return 0
	}
	// A server's day as one where no clock is ever changed.
	date := func(t time.Time) time.Time {
		return time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.UTC)
	}
	today := date(now)
	last := today // the newest day that has a backup, or should have one
	known := len(s.Days) != 0 && s.Days[len(s.Days)-1].Date == today.Format(time.DateOnly)
	if !known && now.Hour() < due {
		last = last.AddDate(0, 0, -1)
	}
	good := date(time.Unix(s.Since, 0).In(now.Location())).AddDate(0, 0, -1) // nothing was due yet
	if made := date(time.Unix(s.Made, 0).In(now.Location())); s.Made != 0 && made.After(good) {
		good = made
	}
	return max(0, int(last.Sub(good)/(24*time.Hour)))
}

// Row is how the last days went, at most Keep of them and the newest last,
// since a backup is made every day; nothing while none is. Today is among
// them once its backup was made or failed, or should have been.
func (s State) Row(now time.Time) []Mark {
	if !s.On {
		return nil
	}
	went := map[string]Mark{}
	for _, d := range s.Days {
		went[d.Date] = Fail
		if d.Made {
			went[d.Date] = Good
		}
	}
	// The server's date, counted back where no clock is ever changed.
	day := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	if went[day.Format(time.DateOnly)] == None && now.Hour() < due {
		day = day.AddDate(0, 0, -1)
	}
	first := time.Unix(s.Since, 0).In(now.Location()).Format(time.DateOnly)
	var row []Mark
	for ; len(row) < Keep && day.Format(time.DateOnly) >= first; day = day.AddDate(0, 0, -1) {
		row = append(row, went[day.Format(time.DateOnly)])
	}
	slices.Reverse(row)
	return row
}
