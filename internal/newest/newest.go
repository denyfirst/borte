package newest

import (
	"context"
	"log/slog"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/store"
	"github.com/denyfirst/borte/internal/updates"
)

// Asker has GitHub asked. *updates.Client is it.
type Asker interface {
	Newest(ctx context.Context) (updates.Answer, error)
}

// Looker looks for a newer Borte when an admin asks, and once a day while one
// has it so.
type Looker struct {
	Store   *store.Store
	Updates Asker  // borte-updates
	Running string // the release that runs here
	Now     func() time.Time
	Log     *slog.Logger
}

const (
	// longest is how long the looker sleeps at most: a timer stands still
	// while a virtual machine does, and the day does not.
	longest = time.Hour
	// pace is the least time between two readings of the store.
	pace = time.Second
)

// Run looks whenever it is time, until ctx ends.
func (l *Looker) Run(ctx context.Context) {
	for {
		// Taken before the store is read, so nothing that changes meanwhile
		// is missed.
		changed := l.Store.Changed()
		timer := time.NewTimer(l.step(ctx))
		select {
		case <-changed:
			timer.Stop()
			select {
			case <-time.After(pace):
			case <-ctx.Done():
				return
			}
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			return
		}
	}
}

// step looks if it is time, and returns how long to wait when nothing in the
// store changes.
func (l *Looker) step(ctx context.Context) time.Duration {
	var s State
	err := l.Store.View(func(tx *bolt.Tx) (err error) { s, err = Read(tx); return err })
	if err == nil && (s.Daily || s.Asked) {
		if wait := s.wait(l.Now()); wait > 0 {
			return min(wait, longest)
		}
		err = l.look(ctx)
	}
	if err != nil {
		l.Log.Error("looking for a newer Borte: what the gate knows of it was not read or kept", "why", err.Error())
	}
	return longest
}

// look has GitHub asked, and keeps what came of it.
func (l *Looker) look(ctx context.Context) error {
	a, err := l.Updates.Newest(ctx)
	if ctx.Err() != nil { // borted is stopping, and nothing was heard
		return nil
	}
	if err != nil {
		a = updates.Answer{}
	}
	now := l.Now()
	var was, is State
	if err := l.Store.Update(func(tx *bolt.Tx) error {
		return change(tx, func(s *State) {
			was = *s
			s.ended(a, l.Running, now)
			is = *s
		})
	}); err != nil {
		return err
	}
	switch { // what GitHub itself said is in borte-updates' journal
	case err != nil && was.Failing == 0:
		l.Log.Error("looking for a newer Borte: borte-updates does not answer; see: journalctl -u borte-updates", "why", err.Error())
	case is.Back != 0 && was.Back == 0:
		l.Log.Warn("GitHub names an older Borte than this gate heard of before", "names", is.Named, "before", is.Newest)
	case is.Named != was.Named:
		l.Log.Info("GitHub names another newest Borte than before", "names", is.Named, "runs_here", l.Running)
	}
	return nil
}
