package telling

import (
	"context"
	"errors"
	"log/slog"
	"math"
	"strconv"
	"sync"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/audit"
	"github.com/denyfirst/borte/internal/auditcopy"
	"github.com/denyfirst/borte/internal/daily"
	"github.com/denyfirst/borte/internal/newest"
	"github.com/denyfirst/borte/internal/notice"
	"github.com/denyfirst/borte/internal/noticeclient"
	"github.com/denyfirst/borte/internal/store"
)

// Notices is borte-notice as borted asks it. *noticeclient.Client is it.
type Notices interface {
	Tell(ctx context.Context, to notice.Channel, m notice.Message) (notice.Result, error)
	On(ctx context.Context) (map[notice.Channel]string, error)
}

// Certificate is one of the gate's that somebody has to see to: it ended, or
// ends soon and Borte does not renew it, could not, or waits for a record
// somebody has to write.
type Certificate struct {
	Kind  notice.Kind // one of the eight of certificates
	Until time.Time
}

// Teller tells what the gate has to tell while its Run runs.
type Teller struct {
	Store   *store.Store
	Notices Notices
	// Certificates are those that need somebody, as the gate's page says.
	Certificates func(tx *bolt.Tx, now time.Time) []Certificate
	// Running is the release that runs here.
	Running string
	// Now is the server's clock, in the server's own zone.
	Now func() time.Time
	Log *slog.Logger

	// seen is the last audit record looked at. It is ahead of the kept mark
	// while nothing is to tell, so that no record is read twice.
	seen   uint64
	looked time.Time // when the gate itself was looked at
	lookAt time.Time // when it is next
	quiet  time.Time // until when nothing is sent, see send
}

// How often the gate itself is looked at.
const (
	// firstLook is how long after borted's start: by then the renewers have
	// heard how things stand.
	firstLook = time.Minute
	lookEvery = time.Hour
	// pace is the least time between two readings of the store.
	pace = time.Second
)

// After how many days without a backup, or without the audit log's copy, it is
// told, and how many more days until it is told again. A newer Borte is told
// from the first day.
const (
	noBackup  = 3
	noCopy    = 1
	daysAgain = 7
)

// told is what a record of the audit log is told as. Only its action and its
// outcome count: its sentence holds names, which could say anything.
var told = map[string]struct {
	outcome audit.Outcome
	kind    notice.Kind
}{
	"admin-add":        {audit.Done, notice.Admin},
	"admin-codes":      {audit.Done, notice.AdminCodes},
	"sign-in-recovery": {audit.Done, notice.RecoveryUsed},
	"sign-in-closed":   {audit.Refused, notice.AdminClosed},
	"unlock-closed":    {audit.Refused, notice.PersonClosed},
	"device-add":       {audit.Done, notice.Device}, // on the pages
	"device-found":     {audit.Done, notice.Device}, // root's own, in the terminal
	"place-outside":    {audit.Refused, notice.Outside},
	"everyone-out":     {audit.Done, notice.EveryoneOut},
	"place-stop":       {audit.Done, notice.PlaceStopped},
	"ceiling":          {audit.Done, notice.Ceiling},
}

// KindOf is what r is told as, and whether it is told at all.
func KindOf(r audit.Record) (notice.Kind, bool) {
	t, ok := told[r.Action]
	return t.kind, ok && r.Outcome == t.outcome
}

// Run tells what there is to tell until ctx ends.
func (t *Teller) Run(ctx context.Context) {
	t.looked = t.Now()
	t.lookAt = t.looked.Add(firstLook)
	for {
		// Taken before the store is read, so nothing that changes meanwhile
		// is missed.
		changed := t.Store.Changed()
		timer := time.NewTimer(max(t.step(ctx), pace))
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

// step tells what is to be told now, and returns how long to wait when
// nothing in the store changes.
func (t *Teller) step(ctx context.Context) time.Duration {
	now := t.Now()
	s, err := t.read()
	if err != nil {
		t.Log.Error("notices: reading what is to be told", "why", err.Error())
		return lookEvery
	}
	look := !now.Before(t.lookAt)
	for _, c := range s.On {
		// One that just came on hears at once what is wrong now. One from the
		// future came on before the clock was put back.
		look = look || c.Since > t.looked.Unix() && c.Since <= now.Unix()
	}
	var wrong []trouble
	if look {
		t.looked, t.lookAt = now, now.Add(lookEvery)
		wrong = t.look(ctx, now)
	}
	if s, err = t.take(now, wrong); err != nil {
		t.Log.Error("notices: keeping what is to be told", "why", err.Error())
		return again[0]
	}
	s = t.send(ctx, s, now)
	next := t.lookAt
	for _, c := range s.On {
		if at := time.Unix(c.Next, 0); len(c.Waiting) > 0 && at.Before(next) {
			next = at
		}
	}
	return next.Sub(t.Now())
}

func (t *Teller) read() (s State, err error) {
	err = t.Store.View(func(tx *bolt.Tx) error {
		s, err = Read(tx)
		if errors.Is(err, ErrState) { // begun anew once there is something to keep
			s, err = State{}, nil
		}
		return err
	})
	return s, err
}

// take keeps for every channel what the audit log holds since the last time,
// and what is wrong and was not told yet, and returns the state. Most changes
// of the store are nothing to tell, and write nothing.
func (t *Teller) take(now time.Time, wrong []trouble) (State, error) {
	var last uint64
	add := func(tx *bolt.Tx, s *State) (some bool) {
		if len(s.On) == 0 {
			last = audit.Last(tx)
			return false
		}
		last = audit.After(tx, max(s.Mark, t.seen), func(r audit.Record) {
			k, ok := KindOf(r)
			for i := range s.On {
				if ok {
					s.On[i].add(k, 1, r.Time, now)
				}
			}
			some = some || ok
		})
		for i := range s.On {
			for _, w := range wrong {
				some = s.On[i].warn(w, now) || some
			}
		}
		s.Mark = last
		return some
	}
	s, err := t.read()
	if err != nil {
		return s, err
	}
	some := false
	if err := t.Store.View(func(tx *bolt.Tx) error { some = add(tx, &s); return nil }); err != nil {
		return s, err
	}
	if some {
		if err := t.Store.Update(func(tx *bolt.Tx) error {
			return change(tx, func(kept *State) { add(tx, kept); s = *kept })
		}); err != nil {
			return s, err
		}
	}
	t.seen = last
	return s, nil
}

// trouble is something that is wrong with the gate, as it stands now.
type trouble struct {
	kind notice.Kind
	n    uint8
	said Said
}

// warn has the channel tell w, unless it told it already, or something worse
// of the same one.
func (c *Channel) warn(w trouble, now time.Time) bool {
	if was, ok := c.Said[w.kind]; ok && was.Which == w.said.Which && was.Step >= w.said.Step {
		return false
	}
	c.add(w.kind, w.n, now.Unix(), now)
	if c.Said == nil {
		c.Said = map[notice.Kind]Said{}
	}
	c.Said[w.kind] = w.said
	return true
}

// look finds what is wrong with the gate that the audit log does not record.
// It first asks borte-notice which channels are on, for one that root's
// command could not tell borted of. borte-notice is asked nothing on a gate
// without notices: its socket is not there.
func (t *Teller) look(ctx context.Context, now time.Time) []trouble {
	on, err := t.Notices.On(ctx)
	if err != nil && !errors.Is(err, noticeclient.ErrOff) && ctx.Err() == nil {
		t.Log.Warn("notices: borte-notice does not say which channels are on", "why", err.Error())
	}
	s, err := t.read()
	if err != nil {
		return nil // step said so
	}
	for c, called := range on {
		if _, known := s.find(c); known {
			continue
		}
		if err := t.Store.Update(func(tx *bolt.Tx) error { return TurnOn(tx, c, called, now) }); err != nil {
			t.Log.Error("notices: keeping a channel that is on", "channel", c.String(), "why", err.Error())
			continue
		}
		t.Log.Info("notices: borte-notice has a channel on that borted was not told of", "channel", c.String())
	}
	if s, err = t.read(); err != nil || len(s.On) == 0 {
		return nil
	}
	var wrong []trouble
	_ = t.Store.View(func(tx *bolt.Tx) error {
		for _, c := range t.Certificates(tx, now) {
			if step, days := certStep(c.Kind, c.Until.Sub(now)); step > 0 {
				wrong = append(wrong, trouble{c.Kind, days, Said{strconv.FormatInt(c.Until.Unix(), 10), step}})
			}
		}
		if b, err := daily.Read(tx); err == nil {
			if n := b.Without(now); n >= noBackup {
				wrong = append(wrong, trouble{notice.NoBackup, uint8(min(n, notice.MaxTimes)), // #nosec G115 -- at most MaxTimes.
					Said{strconv.FormatInt(max(b.Made, b.Since), 10), 1 + (n-noBackup)/daysAgain}})
			}
		}
		if c, err := auditcopy.Read(tx); err == nil {
			if n := c.Days(now); n >= noCopy {
				wrong = append(wrong, trouble{notice.NoCopy, uint8(min(n, notice.MaxTimes)), // #nosec G115 -- at most MaxTimes.
					Said{strconv.FormatInt(c.Now().Failing, 10), 1 + (n-noCopy)/daysAgain}})
			}
		}
		if n, err := newest.Read(tx); err == nil && n.Newer(t.Running) {
			since := max(0, int(now.Sub(time.Unix(n.Since, 0))/(24*time.Hour)))
			wrong = append(wrong, trouble{notice.Newer, 1, Said{n.Newest, 1 + since/daysAgain}})
		}
		if c := audit.Verify(tx); !c.Whole {
			wrong = append(wrong, trouble{notice.AuditBroken, 1, Said{strconv.FormatUint(c.At, 10), 1}})
		}
		return nil
	})
	return wrong
}

// certSteps are the days before its end at which a certificate is told, and
// the end itself. handSteps are those of one whose record somebody has to
// write: nothing comes of it by itself, so the last week is told day by day.
var (
	certSteps = []int{notice.MaxCertDays, 7, 3, 1, 0}
	handSteps = []int{notice.MaxCertDays, 7, 6, 5, 4, 3, 2, 1, 0}
)

// certStep is the last of its steps that a certificate of that kind with so
// long left has reached, from 1 on, 0 for none, and the days a notice says it
// has left. It says 0 only once the certificate ended. One to be renewed weeks
// before its end has a step for every day: a CA that is about to take it back
// does not say when.
func certStep(kind notice.Kind, left time.Duration) (step int, days uint8) {
	const day = 24 * time.Hour
	steps := certSteps
	switch kind {
	case notice.PagesHand, notice.PlacesHand:
		steps = handSteps
	case notice.PagesEarly, notice.PlacesEarly:
		// No certificate has as many days as that: time.Duration ends at 106,751.
		return 200_000 - int(left/day), 1
	}
	for i, d := range steps {
		if left <= time.Duration(d)*day {
			step = i + 1
		}
	}
	if step == 0 || left <= 0 {
		return step, 0
	}
	return step, uint8(max(1, math.Round(float64(left)/float64(day)))) // #nosec G115 -- from 1 to MaxCertDays.
}

// send has each channel tell what waits for it, when it is time, each by
// itself. It returns the state after that. When the store does not take how
// it went, as on a full disk, the same notice would go out again and again,
// so nothing does for an hour.
func (t *Teller) send(ctx context.Context, s State, now time.Time) State {
	if now.Before(t.quiet) {
		return s
	}
	type end struct {
		to notice.Channel
		r  notice.Result
	}
	ends := make(chan end, len(s.On))
	var all sync.WaitGroup
	for _, c := range s.On {
		if !c.due(now) {
			continue
		}
		all.Go(func() {
			r, err := t.Notices.Tell(ctx, c.Channel, c.Message(now))
			if err != nil {
				r = 0
				if ctx.Err() == nil && c.Tries == 0 {
					t.Log.Error("notices: borte-notice did not take a notice; see: journalctl -u borte-notice", "channel", c.Channel.String(), "why", err.Error())
				}
			}
			ends <- end{c.Channel, r}
		})
	}
	all.Wait()
	close(ends)
	if len(ends) == 0 || ctx.Err() != nil { // what a stop cut off goes out after the start
		return s
	}
	now = t.Now()
	after := s
	if err := t.Store.Update(func(tx *bolt.Tx) error {
		return change(tx, func(kept *State) {
			for e := range ends {
				if i, on := kept.find(e.to); on { // else root turned it off meanwhile
					t.ended(&kept.On[i], e.r, now)
				}
			}
			after = *kept
		})
	}); err != nil {
		t.quiet = now.Add(lookEvery)
		t.Log.Error("notices: keeping how a notice went; none goes out for an hour", "why", err.Error())
	}
	return after
}

// ended keeps how a try of c's ended, and says in the journal when a channel
// begins to fail and when it is well again.
func (t *Teller) ended(c *Channel, r notice.Result, now time.Time) {
	failing, name := c.Failing != 0, c.Channel.String()
	gone := c.ended(r, now)
	switch {
	case failing && c.Failing == 0:
		t.Log.Info("notices arrive again", "channel", name)
	case !failing && c.Failing != 0 && r != 0:
		t.Log.Warn("notices do not arrive; borted tries again", "channel", name, "why", r.Say(c.Channel))
	}
	if gone > 0 {
		t.Log.Error("notices were given up after a day; the audit log and the gate's page have all of it", "channel", name, "kinds", gone)
	}
}
