// Package telling has borted tell the gate's admins, outside the pages, what
// happened and what is wrong ([ADR 0016]): what is told, when it goes out,
// and what is kept of it until it arrived.
//
// What the audit log records is told from the audit log, after a mark kept
// beside it, so there is no notice of something the log does not hold and a
// restart loses none. What the log does not record is looked at once an hour.
// borted hands over which thing it is and how often it happened, never a
// text: borte-notice has the words and the secrets.
//
// [ADR 0016]: https://github.com/denyfirst/borte/blob/main/docs/adr/0016-notices.md
package telling

import (
	"bytes"
	"encoding/json"
	"errors"
	"slices"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/audit"
	"github.com/denyfirst/borte/internal/notice"
	"github.com/denyfirst/borte/internal/store"
)

// State is what the gate knows of its notices. No secret is in it: those are
// borte-notice's. Every time is in Unix seconds, and zero when there is none.
type State struct {
	// Mark is the last record of the audit log that was looked at.
	Mark uint64 `json:"mark,omitempty"`
	// On is each channel root turned on, in their order.
	On []Channel `json:"on,omitempty"`
}

// Channel is one way notices go, and how that goes.
type Channel struct {
	Channel notice.Channel `json:"channel"`
	To      string         `json:"to"` // the chat, or the first address and how many more
	Since   int64          `json:"since"`

	// Waiting is what this channel has still to tell, in the order of its
	// kinds, and Next is when it is tried, 0 for at once.
	Waiting []Waiting `json:"waiting,omitempty"`
	Next    int64     `json:"next,omitempty"`

	// Failing is when a notice first did not arrive, since the last one that
	// did, Tries is how many tries that is, and Why is how the last one ended:
	// 0 when borte-notice itself did not answer.
	Failing int64         `json:"failing,omitempty"`
	Tries   int           `json:"tries,omitempty"`
	Why     notice.Result `json:"why,omitempty"`

	// Last is what arrived last, when that was, and how: for every address,
	// or only for some.
	Last      []notice.Event `json:"last,omitempty"`
	Arrived   int64          `json:"arrived,omitempty"`
	ArrivedAs notice.Result  `json:"arrived_as,omitempty"`

	// Said is how far each thing that is wrong was told.
	Said map[notice.Kind]Said `json:"said,omitempty"`
}

// Waiting is one thing to tell.
type Waiting struct {
	Kind notice.Kind `json:"kind"`
	N    uint8       `json:"n"`
	At   int64       `json:"at"`   // when the first of them happened
	Kept int64       `json:"kept"` // when the last of them was found
}

// Said is how far something that is wrong was told: about which one, and at
// which of the steps it is told at.
type Said struct {
	Which string `json:"which"`
	Step  int    `json:"step"`
}

// key is the state's place in the store's Meta bucket.
var key = []byte("notices")

// ErrState is returned for a state this version does not understand.
var ErrState = errors.New("telling: what the gate knows of its notices cannot be read")

// Read reads the state: the zero State until root turned a channel on.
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
	for i, c := range s.On {
		if i > 0 && c.Channel <= s.On[i-1].Channel || !c.valid() {
			return false
		}
	}
	return true
}

func (c Channel) valid() bool {
	if !c.Channel.Valid() || c.To == "" || c.To != notice.Title(c.To) || c.Since < 0 || c.Next < 0 ||
		c.Failing < 0 || c.Tries < 0 || c.Arrived < 0 || c.Why != 0 && !c.Why.Valid() || c.ArrivedAs != 0 && !c.ArrivedAs.Arrived() ||
		len(c.Waiting) > notice.MaxEvents || len(c.Last) > notice.MaxEvents {
		return false
	}
	for i, w := range c.Waiting {
		if !(notice.Event{Kind: w.Kind, N: w.N}).Valid() || w.At < 0 || w.Kept < 0 || i > 0 && w.Kind <= c.Waiting[i-1].Kind {
			return false
		}
	}
	return !slices.ContainsFunc(c.Last, func(e notice.Event) bool { return !e.Valid() })
}

// change runs f on the state. A state that cannot be read is begun anew:
// borte-notice still knows which channels are on, and is asked.
func change(tx *bolt.Tx, f func(*State)) error {
	s, err := Read(tx)
	if err != nil {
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

// find is channel c's place among those that are on, and whether it is.
func (s *State) find(c notice.Channel) (int, bool) {
	return slices.BinarySearchFunc(s.On, c, func(o Channel, c notice.Channel) int { return int(o.Channel) - int(c) })
}

// TurnOn keeps that root has notices go by c, to what is called so, from now
// on. The first channel hears of nothing that happened before. What waited
// for this one, while its old settings did not do, goes out at once.
func TurnOn(tx *bolt.Tx, c notice.Channel, called string, now time.Time) error {
	return change(tx, func(s *State) {
		if len(s.On) == 0 {
			s.Mark = audit.Last(tx)
		}
		i, on := s.find(c)
		if !on {
			s.On = slices.Insert(s.On, i, Channel{Channel: c, Since: now.Unix()})
		}
		o := &s.On[i]
		o.To, o.Next, o.Failing, o.Tries, o.Why = called, 0, 0, 0, 0
	})
}

// TurnOff keeps that root has no notices go by c any more, and forgets what
// waited for it. It reports whether any did go there.
func TurnOff(tx *bolt.Tx, c notice.Channel) (was bool, err error) {
	s, err := Read(tx)
	if _, on := s.find(c); err == nil && !on {
		return false, nil
	}
	return err == nil, change(tx, func(s *State) {
		if i, on := s.find(c); on {
			s.On = slices.Delete(s.On, i, i+1)
		}
	})
}

// Restored turns every channel off, as the gate comes back from a backup:
// what a channel goes with is in none, so root turns them on again there. It
// returns those that were on.
func Restored(tx *bolt.Tx) ([]notice.Channel, error) {
	var was []notice.Channel
	err := change(tx, func(s *State) {
		for _, c := range s.On {
			was = append(was, c.Channel)
		}
		*s = State{}
	})
	return was, err
}

// How long things wait.
const (
	// together is how long the first thing waits for others, so that what
	// comes at once goes in one message.
	together = time.Minute
	// full is how long a channel rests once borte-notice sends no more this
	// hour.
	full = 10 * time.Minute
	// giveUp is after how long a thing that never arrives is given up.
	giveUp = 24 * time.Hour
)

// again is when a notice that did not arrive is tried again, after each try;
// the last one stands for all that follow.
var again = [...]time.Duration{time.Minute, 5 * time.Minute, 15 * time.Minute, time.Hour}

// add keeps that n of k happened, the first at at, for the channel to tell.
func (c *Channel) add(k notice.Kind, n uint8, at int64, now time.Time) {
	if len(c.Waiting) == 0 {
		// Counted from when it happened, so what a restart held up goes at
		// once.
		c.Next = max(now.Unix(), min(at, now.Unix())+int64(together/time.Second))
	}
	i, there := slices.BinarySearchFunc(c.Waiting, k, func(w Waiting, k notice.Kind) int { return int(w.Kind) - int(k) })
	switch {
	case !there:
		c.Waiting = slices.Insert(c.Waiting, i, Waiting{Kind: k, N: n, At: at})
	case k.Adds():
		c.Waiting[i].N = uint8(min(int(c.Waiting[i].N)+int(n), notice.MaxTimes)) // #nosec G115 -- at most MaxTimes.
	default:
		c.Waiting[i].N, c.Waiting[i].At = n, at
	}
	c.Waiting[i].Kept = now.Unix()
}

// Message is what waits, as one message.
func (c *Channel) Message(now time.Time) notice.Message {
	since := now.Unix()
	var events []notice.Event
	for _, w := range c.Waiting {
		events = append(events, notice.Event{Kind: w.Kind, N: w.N})
		if w.At > 0 {
			since = min(since, w.At)
		}
	}
	return notice.Message{Events: events, Since: time.Unix(since, 0)}
}

// GivesUp is when the last of what waits is given up, if it never arrives:
// the zero time when nothing waits.
func (c *Channel) GivesUp() time.Time {
	if len(c.Waiting) == 0 {
		return time.Time{}
	}
	var kept int64
	for _, w := range c.Waiting {
		kept = max(kept, w.Kept)
	}
	return time.Unix(kept, 0).Add(giveUp)
}

// due reports whether what waits is to be tried now. A time further away than
// any wait is a clock's that was wrong.
func (c *Channel) due(now time.Time) bool {
	return len(c.Waiting) > 0 && (c.Next <= now.Unix() || c.Next > now.Add(again[len(again)-1]).Unix())
}

// ended keeps how the try to tell what waits ended: r, or 0 when borte-notice
// did not answer. It returns how many things were given up. When nothing
// waits, root turned the channel off and on again meanwhile, so the try was
// not this one's.
func (c *Channel) ended(r notice.Result, now time.Time) (gone int) {
	switch {
	case len(c.Waiting) == 0:
		return 0
	case r.Arrived():
		c.Last, c.Arrived, c.ArrivedAs = c.Message(now).Events, now.Unix(), r
		c.Waiting, c.Next, c.Failing, c.Tries, c.Why = nil, 0, 0, 0, 0
		return 0
	case r == notice.TooMany:
		c.Next = now.Add(full).Unix()
		return 0
	}
	if c.Failing == 0 {
		c.Failing = now.Unix()
	}
	c.Why = r
	c.Next = now.Add(again[min(c.Tries, len(again)-1)]).Unix()
	c.Tries++
	before := len(c.Waiting)
	c.Waiting = slices.DeleteFunc(c.Waiting, func(w Waiting) bool { return now.Unix()-w.Kept >= int64(giveUp/time.Second) })
	return before - len(c.Waiting)
}
