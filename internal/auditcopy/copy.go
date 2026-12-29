package auditcopy

import (
	"context"
	"errors"
	"log/slog"
	"sync/atomic"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/audit"
	"github.com/denyfirst/borte/internal/auditsend"
	"github.com/denyfirst/borte/internal/logserver"
	"github.com/denyfirst/borte/internal/store"
)

// Sender is borte-log as borted asks it. *auditsend.Client is it.
type Sender interface {
	Where(ctx context.Context) (logserver.Server, error)
	Send(ctx context.Context, rs []audit.Record) (logserver.Result, error)
	SendLast(ctx context.Context, seq uint64, hash [32]byte) (logserver.Result, error)
}

// Copier sends the copy while its Run runs.
type Copier struct {
	Store  *store.Store
	Sender Sender
	Now    func() time.Time
	Log    *slog.Logger

	quiet atomic.Int64 // until when nothing is sent, in Unix seconds, see rest
}

const (
	// pace is the least time between two readings of the store.
	pace = time.Second
	// lastEvery is the longest the log server hears nothing. Then it is told
	// how far the log is.
	lastEvery = time.Hour
)

// again is when a call that failed is made again, after each try; the last one
// stands for all that follow.
var again = [...]time.Duration{10 * time.Second, time.Minute, 5 * time.Minute, longest}

const longest = 15 * time.Minute

// Run sends what there is to send until ctx ends.
func (c *Copier) Run(ctx context.Context) {
	for {
		// Taken before the store is read, so nothing that changes meanwhile
		// is missed.
		changed := c.Store.Changed()
		timer := time.NewTimer(max(c.step(ctx), pace))
		select {
		case <-changed:
			timer.Stop()
			select {
			case <-time.After(pace): // what comes at once goes at once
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

// step sends all there is to send now, and returns how long to wait when
// nothing in the store changes.
func (c *Copier) step(ctx context.Context) time.Duration {
	for ctx.Err() == nil {
		if wait := c.one(ctx); wait > 0 {
			return wait
		}
	}
	return 0
}

// call is one to make: records to send, or none when the log server is only
// told how far the log is.
type call struct {
	of      Copy // the copy it is for, as it was then
	records []audit.Record
	upto    uint64 // the last record it has once this arrived
	last    uint64 // the log's last record, and its hash
	hash    [32]byte
}

// one makes one call, and returns how long to wait before the next: zero when
// there may be more to send at once.
func (c *Copier) one(ctx context.Context) time.Duration {
	now := c.Now()
	if wait := time.Unix(c.quiet.Load(), 0).Sub(now); wait > 0 && wait <= longest {
		return wait
	}
	s, err := c.read()
	if err != nil {
		return c.rest("reading how far it is", err)
	}
	made, wait, err := c.next(s, now)
	if err != nil {
		return c.rest("reading the log", err)
	}
	if made == nil && s.Now() != nil {
		return wait
	}
	// Root's file says where it goes, and may name a log server that root's
	// command did not come to tell borted of.
	to, err := c.Sender.Where(ctx)
	switch {
	case ctx.Err() != nil:
		return 0
	case err == nil && !s.follows(to):
		if err := c.Store.Update(func(tx *bolt.Tx) error { return follow(tx, to, now) }); err != nil {
			return c.rest("following root's file", err)
		}
		return 0
	case made == nil && errors.Is(err, auditsend.ErrOff):
		return wait
	case made == nil:
		return c.rest("asking borte-log where it goes", err)
	}
	var r logserver.Result // 0 when borte-log does not answer
	if err == nil {
		if len(made.records) != 0 {
			r, err = c.Sender.Send(ctx, made.records)
		} else {
			r, err = c.Sender.SendLast(ctx, made.last, made.hash)
		}
	}
	if ctx.Err() != nil { // what a stop cut off goes again after the start
		return 0
	}
	if err != nil {
		if r = 0; made.of.Failing == 0 {
			c.Log.Error("the audit log's copy: borte-log does not answer; see: journalctl -u borte-log", "why", err.Error())
		}
	}
	if err := c.keep(made, r); err != nil {
		return c.rest("keeping how far it is", err)
	}
	return 0
}

// rest has nothing go out for a while, after something on this server failed:
// the same records would go again and again.
func (c *Copier) rest(what string, err error) time.Duration {
	c.quiet.Store(c.Now().Add(longest).Unix())
	c.Log.Error("the audit log's copy: "+what+"; nothing goes out for a while", "why", err.Error())
	return longest
}

// ErrEmpty is returned for a log with no record in it: nothing would show
// whether it arrives.
var ErrEmpty = errors.New("auditcopy: the audit log is empty")

// Begin puts the log server that borte-log sends to now on trial, at once: root
// waits for it.
func (c *Copier) Begin(ctx context.Context) error {
	to, err := c.Sender.Where(ctx)
	if err != nil {
		return err
	}
	c.quiet.Store(0)
	return c.Store.Update(func(tx *bolt.Tx) error {
		if audit.Last(tx) == 0 {
			return ErrEmpty
		}
		return Begin(tx, to, c.Now())
	})
}

// read reads the state. One this version does not understand is none.
func (c *Copier) read() (s State, err error) {
	err = c.Store.View(func(tx *bolt.Tx) error {
		s, err = Read(tx)
		if errors.Is(err, ErrState) {
			s, err = State{}, nil
		}
		return err
	})
	return s, err
}

// next is the call to make now, or nil and how long to wait for one.
func (c *Copier) next(s State, now time.Time) (*call, time.Duration, error) {
	of := s.Now()
	if of == nil {
		return nil, lastEvery, nil
	}
	if wait := of.wait(now); wait > 0 {
		return nil, wait, nil
	}
	out := &call{of: *of}
	err := c.Store.View(func(tx *bolt.Tx) error {
		from := of.Sent
		if from != 0 && audit.HashAt(tx, from) != [32]byte(of.Hash) {
			c.Log.Error("the audit log is not the one that was sent, so all of it goes to the log server again", "record", from)
			from = 0
		}
		out.records, out.upto = audit.Next(tx, from, auditsend.MaxRecords)
		out.last = audit.Last(tx)
		out.hash = audit.HashAt(tx, out.last)
		return nil
	})
	switch quiet := now.Sub(time.Unix(of.Heard, 0)); {
	case err != nil:
		return nil, 0, err
	case out.last == 0: // nothing to say yet
		return nil, lastEvery, nil
	// A time to come is a clock's that was wrong.
	case out.upto == of.Sent && quiet >= 0 && quiet < lastEvery:
		return nil, lastEvery - quiet, nil
	}
	return out, 0, nil
}

// keep keeps how a call ended.
func (c *Copier) keep(made *call, r logserver.Result) error {
	now := c.Now()
	return c.Store.Update(func(tx *bolt.Tx) error {
		all := false
		err := change(tx, func(s *State) error {
			of := s.Now()
			if of == nil || of.Server != made.of.Server || of.Since != made.of.Since || of.Sent != made.of.Sent {
				return nil // root turned it off or elsewhere meanwhile
			}
			if of.ended(r, now) {
				hash := audit.HashAt(tx, made.upto)
				of.Sent, of.Hash = made.upto, hash[:]
				if len(made.records) != 0 {
					of.Arrived = of.Heard
				}
				all = of == s.Trial && of.Sent == audit.Last(tx)
			}
			return nil
		})
		if err != nil || !all {
			return err
		}
		return done(tx, now)
	})
}

// wait is how long until c is tried again, and zero when it is time. One
// longer than any wait is a clock's that was wrong.
func (c *Copy) wait(now time.Time) time.Duration {
	if d := time.Unix(c.Next, 0).Sub(now); d > 0 && d <= longest {
		return d
	}
	return 0
}

// ended keeps how a call ended, 0 when borte-log did not answer, and reports
// whether the server has what was in it.
func (c *Copy) ended(r logserver.Result, now time.Time) bool {
	if !r.Took() || r == logserver.Closed && c.Ends {
		if c.Failing == 0 {
			c.Failing = now.Unix()
		}
		c.Why = r
		c.Next = now.Add(again[min(c.Tries, len(again)-1)]).Unix()
		c.Tries++
		return false
	}
	c.Ends = r == logserver.Arrived // one that did before does now, see above
	c.Heard, c.Next, c.Failing, c.Tries, c.Why = now.Unix(), 0, 0, 0, 0
	return true
}
