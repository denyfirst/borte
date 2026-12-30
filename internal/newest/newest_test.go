package newest

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"reflect"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/store"
	"github.com/denyfirst/borte/internal/store/storetest"
	"github.com/denyfirst/borte/internal/updates"
)

var t0 = time.Date(2026, 12, 20, 9, 12, 0, 0, time.UTC)

// stand is a gate with a clock and a borte-updates of the test's.
type stand struct {
	*Looker
	t    *testing.T
	logs bytes.Buffer

	mu    sync.Mutex
	now   time.Time
	says  updates.Answer
	err   error
	asked int
	while func() // what happens while GitHub is asked
}

func (s *stand) Newest(context.Context) (updates.Answer, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.asked++
	if s.while != nil {
		s.while()
	}
	return s.says, s.err
}

func (s *stand) times() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.asked
}

func newStand(t *testing.T, running string) *stand {
	t.Helper()
	db, err := store.Open(storetest.Dir(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	s := &stand{t: t, now: t0}
	s.Looker = &Looker{Store: db, Updates: s, Running: running, Now: func() time.Time { return s.now }, Log: slog.New(slog.NewTextHandler(&s.logs, nil))}
	return s
}

func (s *stand) turn(daily bool) {
	s.t.Helper()
	was := s.state().Daily
	if err := s.Store.Update(func(tx *bolt.Tx) error {
		changed, err := Turn(tx, daily)
		if changed != (daily != was) {
			s.t.Errorf("turned from %t to %t, and that changed something: %t", was, daily, changed)
		}
		return err
	}); err != nil {
		s.t.Fatal(err)
	}
}

// ask is an admin's Check now.
func (s *stand) ask() {
	s.t.Helper()
	if err := s.Store.Update(Ask); err != nil {
		s.t.Fatal(err)
	}
}

func (s *stand) state() State {
	s.t.Helper()
	var out State
	if err := s.Store.View(func(tx *bolt.Tx) (err error) { out, err = Read(tx); return err }); err != nil {
		s.t.Fatal(err)
	}
	return out
}

// keeps puts what into the store as it is.
func (s *stand) keeps(what string) {
	s.t.Helper()
	if err := s.Store.Update(func(tx *bolt.Tx) error { return tx.Bucket(store.Meta).Put(key, []byte(what)) }); err != nil {
		s.t.Fatal(err)
	}
}

// hears has the gate look d later, and hear a.
func (s *stand) hears(d time.Duration, a updates.Answer) State {
	s.t.Helper()
	s.now, s.says, s.err = s.now.Add(d), a, nil
	if err := s.look(s.t.Context()); err != nil {
		s.t.Fatal(err)
	}
	return s.state()
}

func found(release string) updates.Answer {
	return updates.Answer{Result: updates.Found, Release: release}
}

func at(d time.Duration) int64 { return t0.Add(d).Unix() }

func TestNobodyIsAskedUntilAnAdminSaysSo(t *testing.T) {
	s := newStand(t, "v0.1.0")
	for range 3 {
		if wait := s.step(t.Context()); wait != longest || s.asked != 0 {
			t.Fatalf("a new gate: asked %d times, and then waits %v", s.asked, wait)
		}
		s.now = s.now.Add(48 * time.Hour)
	}
	if s.state() != (State{}) {
		t.Errorf("a new gate knows %+v", s.state())
	}
	s.turn(true)
	s.says = found("v0.1.0")
	s.step(t.Context())
	s.turn(false)
	s.now = s.now.Add(48 * time.Hour)
	if s.step(t.Context()); s.asked != 1 {
		t.Errorf("turned off again, and asked %d times", s.asked)
	}
	if got := s.state(); got.Named != "v0.1.0" || got.Daily {
		t.Errorf("turned off, the gate knows %+v", got)
	}
}

// Once a day, and once an hour while no look names a release.
func TestTheGateLooksOnceADay(t *testing.T) {
	s := newStand(t, "v0.1.0")
	s.turn(true)
	looks := func(what string, says updates.Answer, err error, after time.Duration) {
		t.Helper()
		s.says, s.err = says, err
		was := s.asked
		if s.step(t.Context()); s.asked != was+1 {
			t.Fatalf("%s: it does not look", what)
		}
		if wait := s.step(t.Context()); s.asked != was+1 || wait != min(after, longest) {
			t.Fatalf("%s: asked %d times at once, and then waits %v", what, s.asked-was, wait)
		}
		s.now = s.now.Add(after - time.Second)
		if wait := s.step(t.Context()); s.asked != was+1 || wait != time.Second {
			t.Fatalf("%s: asked %d times within %v, and then waits %v", what, s.asked-was, after, wait)
		}
		s.now = s.now.Add(time.Second)
	}
	const day = 24 * time.Hour
	looks("the first time", found("v0.1.0"), nil, day)
	looks("a day later", found("v0.2.0"), nil, day)
	looks("no release", updates.Answer{Result: updates.NoRelease}, nil, day)
	for r := updates.NoName; r <= updates.NotSigned; r++ {
		looks(r.String(), updates.Answer{Result: r}, nil, time.Hour)
	}
	looks("borte-updates does not answer", updates.Answer{}, errors.New("no such socket"), time.Hour)
	looks("again", found("v0.2.0"), nil, day)
	s.now = s.now.Add(-30 * day) // a clock that was wrong
	looks("the clock put back", found("v0.2.0"), nil, day)
}

func TestWhatIsKeptOfALook(t *testing.T) {
	const day = 24 * time.Hour
	s := newStand(t, "v0.1.0")
	s.turn(true)
	steps := []struct {
		what  string
		after time.Duration
		hears updates.Answer
		want  State
	}{
		{"the newest runs here", 0, found("v0.1.0"),
			State{Tried: at(0), Looked: at(0), Named: "v0.1.0", Newest: "v0.1.0", Since: at(0)}},
		{"a newer one is out", day, found("v0.2.0"),
			State{Tried: at(day), Looked: at(day), Named: "v0.2.0", Newest: "v0.2.0", Since: at(day)}},
		{"it still is", day, found("v0.2.0"),
			State{Tried: at(2 * day), Looked: at(2 * day), Named: "v0.2.0", Newest: "v0.2.0", Since: at(day)}},
		{"nobody answers", day, updates.Answer{Result: updates.Unreachable},
			State{Tried: at(3 * day), Looked: at(2 * day), Named: "v0.2.0", Newest: "v0.2.0", Since: at(day), Failing: at(3 * day), Why: updates.Unreachable}},
		{"somebody else signed", time.Hour, updates.Answer{Result: updates.NotSigned},
			State{Tried: at(3*day + time.Hour), Looked: at(2 * day), Named: "v0.2.0", Newest: "v0.2.0", Since: at(day), Failing: at(3 * day), Why: updates.NotSigned, Unsigned: at(3*day + time.Hour)}},
		{"and again", time.Hour, updates.Answer{Result: updates.NotSigned},
			State{Tried: at(3*day + 2*time.Hour), Looked: at(2 * day), Named: "v0.2.0", Newest: "v0.2.0", Since: at(day), Failing: at(3 * day), Why: updates.NotSigned, Unsigned: at(3*day + time.Hour)}},
		{"which silence does not end", time.Hour, updates.Answer{},
			State{Tried: at(3*day + 3*time.Hour), Looked: at(2 * day), Named: "v0.2.0", Newest: "v0.2.0", Since: at(day), Failing: at(3 * day), Unsigned: at(3*day + time.Hour)}},
		{"a newer one, signed", time.Hour, found("v0.10.0"),
			State{Tried: at(3*day + 4*time.Hour), Looked: at(3*day + 4*time.Hour), Named: "v0.10.0", Newest: "v0.10.0", Since: at(3*day + 4*time.Hour)}},
		{"an older one, signed too", day, found("v0.9.0"),
			State{Tried: at(4*day + 4*time.Hour), Looked: at(4*day + 4*time.Hour), Named: "v0.9.0", Newest: "v0.10.0", Since: at(3*day + 4*time.Hour), Back: at(4*day + 4*time.Hour)}},
		{"none at all", day, updates.Answer{Result: updates.NoRelease},
			State{Tried: at(5*day + 4*time.Hour), Looked: at(5*day + 4*time.Hour), Newest: "v0.10.0", Since: at(3*day + 4*time.Hour), Back: at(4*day + 4*time.Hour)}},
		{"it is there again", day, found("v0.10.0"),
			State{Tried: at(6*day + 4*time.Hour), Looked: at(6*day + 4*time.Hour), Named: "v0.10.0", Newest: "v0.10.0", Since: at(3*day + 4*time.Hour)}},
	}
	for _, step := range steps {
		step.want.Daily, step.want.By = true, updates.ReleaseKey
		if got := s.hears(step.after, step.hears); got != step.want {
			t.Errorf("%s:\n%+v\nnot\n%+v", step.what, got, step.want)
		}
	}
}

// The release that runs here was once the newest, whether borted heard of it or
// not: root may have been the one who looked.
func TestTheReleaseThatRunsCountsAsHeardOf(t *testing.T) {
	for _, c := range []struct {
		running  string
		says     updates.Answer
		newest   string
		wentBack bool
		journal  string
	}{
		{"v0.3.0", found("v0.2.0"), "v0.3.0", true, "level=WARN msg=\"GitHub names an older Borte than this gate heard of before\" names=v0.2.0 before=v0.3.0"},
		{"v0.3.0", updates.Answer{Result: updates.NoRelease}, "v0.3.0", true, "names=\"\" before=v0.3.0"},
		{"v0.3.0", found("v0.3.0"), "v0.3.0", false, "level=INFO msg=\"GitHub names another newest Borte than before\" names=v0.3.0 runs_here=v0.3.0"},
		{"v0.3.0", found("v0.3.1"), "v0.3.1", false, "names=v0.3.1 runs_here=v0.3.0"},
		// Nobody ever called these the newest.
		{"v0.3.0-rc2", found("v0.2.0"), "v0.2.0", false, "level=INFO"},
		{"v0.3.0-rc2", found("v0.3.0"), "v0.3.0", false, "level=INFO"},
		{"development", found("v0.2.0"), "v0.2.0", false, "names=v0.2.0 runs_here=development"},
		{"development", updates.Answer{Result: updates.NoRelease}, "", false, ""},
	} {
		s := newStand(t, c.running)
		got := s.hears(0, c.says)
		if got.Newest != c.newest || (got.Back != 0) != c.wentBack || got.Named != c.says.Release {
			t.Errorf("%s runs and GitHub names %q: %+v", c.running, c.says.Release, got)
		}
		if said := s.logs.String(); c.journal == "" && said != "" || c.journal != "" && strings.Count(said, "\n") != 1 || !strings.Contains(said, c.journal) {
			t.Errorf("%s runs and GitHub names %q: the journal says %q", c.running, c.says.Release, said)
		}
		// The next look, which says the same, is not told again.
		if s.logs.Reset(); s.hears(time.Hour, c.says).Tried == got.Tried || s.logs.Len() != 0 {
			t.Errorf("told twice: %s", &s.logs)
		}
	}
}

// Whoever stole a release key could have named a release that is newer than all
// of denyfirst's. Once the gate runs a Borte with a new key, that is forgotten,
// and the gate looks at once.
func TestWhatAnotherKeySignedIsForgotten(t *testing.T) {
	s := newStand(t, "v0.4.0")
	s.keeps(`{"daily":true,"asked":true,"by":"another"}`)
	if got := s.state(); got != (State{Daily: true, Asked: true}) {
		t.Errorf("another key's, and a look is asked for: %+v", got)
	}
	s.keeps(`{"daily":true,"by":"another","tried":` + number(t0.Add(-time.Minute).Unix()) + `,"looked":1,"named":"v99.0.0","newest":"v99.0.0","since":1,"back":1,"failing":1,"why":8,"unsigned":1}`)
	if got := s.state(); got != (State{Daily: true}) {
		t.Errorf("another key's: %+v", got)
	}
	s.says = found("v0.4.0")
	s.step(t.Context())
	if got, want := s.state(), (State{Daily: true, By: updates.ReleaseKey, Tried: at(0), Looked: at(0), Named: "v0.4.0", Newest: "v0.4.0", Since: at(0)}); got != want || s.asked != 1 {
		t.Errorf("then %+v, not %+v, after %d looks", got, want, s.asked)
	}
}

// Check now has the gate look once, whether it looks every day or not, and
// starts the day anew.
func TestCheckNowLooksOnce(t *testing.T) {
	const day = 24 * time.Hour
	s := newStand(t, "v0.1.0")
	s.says = found("v0.2.0")
	s.ask()
	s.ask() // somebody else, before the first look ended
	if got := s.state(); got != (State{Asked: true, By: updates.ReleaseKey}) || s.asked != 0 {
		t.Fatalf("asked: %+v, after %d looks", got, s.asked)
	}
	s.step(t.Context())
	want := State{By: updates.ReleaseKey, Tried: at(0), Looked: at(0), Named: "v0.2.0", Newest: "v0.2.0", Since: at(0)}
	if got := s.state(); got != want || s.asked != 1 {
		t.Fatalf("after %d looks: %+v, not %+v", s.asked, got, want)
	}
	s.now = s.now.Add(30 * day)
	if s.step(t.Context()); s.asked != 1 {
		t.Errorf("not asked again, and looked %d times", s.asked)
	}
	// One that has no answer ends it too: nobody is asked again for it.
	s.ask()
	s.says = updates.Answer{Result: updates.Unreachable}
	s.step(t.Context())
	s.now = s.now.Add(2 * time.Hour)
	if s.step(t.Context()); s.asked != 2 || s.state().Asked || s.state().Why != updates.Unreachable {
		t.Errorf("without an answer it looked %d times, and knows %+v", s.asked, s.state())
	}

	// The daily look begins at once, and forgets that single looks failed.
	s.turn(true)
	if got := s.state(); !got.Asked || got.Failing != 0 || got.Why != 0 || got.Newest != "v0.2.0" {
		t.Errorf("turned on: %+v", got)
	}
	s.says = found("v0.2.0")
	s.step(t.Context())
	s.now = s.now.Add(20 * time.Hour)
	s.ask()
	s.step(t.Context())
	if wait := s.state().wait(s.now); s.asked != 4 || wait != day {
		t.Errorf("within the day it looked %d times, and then waits %v", s.asked, wait)
	}
	// Turned off before it looked: it looks no more.
	s.ask()
	s.turn(false)
	if s.step(t.Context()); s.asked != 4 || s.state().Asked {
		t.Errorf("turned off, it looked %d times: %+v", s.asked, s.state())
	}
	// Turning it to what it is changes nothing.
	was := s.state()
	if s.turn(false); s.state() != was {
		t.Errorf("turned off twice: %+v, not %+v", s.state(), was)
	}
}

// A newer one is good news only while GitHub still names it and denyfirst's
// signature holds.
func TestWhatIsANewerRelease(t *testing.T) {
	for _, c := range []struct {
		runs string
		s    State
		want bool
	}{
		{"v0.1.0", State{Newest: "v0.2.0"}, true},
		{"v0.9.0", State{Newest: "v0.10.0"}, true},
		{"v0.2.0-rc1", State{Newest: "v0.2.0"}, true},
		{"v0.1.0", State{Newest: "v0.2.0", Failing: 1}, true},
		{"v0.1.0", State{}, false},
		{"v0.2.0", State{Newest: "v0.2.0"}, false},
		{"v0.3.0", State{Newest: "v0.2.0"}, false},
		{"v0.1.0", State{Newest: "v0.2.0", Back: 1}, false},
		{"v0.1.0", State{Newest: "v0.2.0", Unsigned: 1}, false},
		{"development", State{Newest: "v0.2.0"}, false},
	} {
		if got := c.s.Newer(c.runs); got != c.want {
			t.Errorf("%s runs, and %+v: newer %t", c.runs, c.s, got)
		}
	}
}

func number(n int64) string { b, _ := json.Marshal(n); return string(b) }

func TestAStateThatIsNoneIsNotTaken(t *testing.T) {
	whole := State{Daily: true, Asked: true, By: updates.ReleaseKey, Tried: 7, Looked: 6, Named: "v0.1.0", Newest: "v0.2.0", Since: 5, Back: 4, Failing: 3, Why: updates.NotSigned, Unsigned: 2}
	for i := range reflect.TypeFor[State]().NumField() {
		if reflect.ValueOf(whole).Field(i).IsZero() {
			t.Fatalf("the test's state has no %s", reflect.TypeFor[State]().Field(i).Name)
		}
	}
	b, err := json.Marshal(whole)
	if err != nil {
		t.Fatal(err)
	}
	s := newStand(t, "v0.1.0")
	if s.keeps(string(b)); s.state() != whole {
		t.Errorf("it comes back as %+v", s.state())
	}
	for _, change := range [][2]string{{`"tried":7`, `"tried":-7`}, {`"looked":6`, `"looked":-6`}, {`"since":5`, `"since":-5`}, {`"back":4`, `"back":-4`},
		{`"failing":3`, `"failing":-3`}, {`"unsigned":2`, `"unsigned":-2`}, {`"named":"v0.1.0"`, `"named":"v0.1.0-rc1"`}, {`"newest":"v0.2.0"`, `"newest":"<b>"`},
		{`"why":8`, `"why":9`}, {`"why":8`, `"why":1`}, {`"daily"`, `"weekly"`}, {`{`, ``}} {
		bad := strings.Replace(string(b), change[0], change[1], 1)
		if bad == string(b) {
			t.Fatalf("%s is not in %s", change[0], b)
		}
		s.keeps(bad)
		if err := s.Store.View(func(tx *bolt.Tx) error {
			got, err := Read(tx)
			if got != (State{}) {
				t.Errorf("%s: %+v", change[1], got)
			}
			return err
		}); !errors.Is(err, ErrState) {
			t.Errorf("%s: %v", change[1], err)
		}
		s.logs.Reset()
		if wait := s.step(t.Context()); wait != longest || s.asked != 0 || !strings.Contains(s.logs.String(), "level=ERROR") {
			t.Errorf("%s: asked %d times, waits %v, and says %q", change[1], s.asked, wait, &s.logs)
		}
	}
	// The page begins it anew.
	for what, begin := range map[string]func(*bolt.Tx) error{
		"on":  func(tx *bolt.Tx) error { _, err := Turn(tx, true); return err },
		"off": func(tx *bolt.Tx) error { _, err := Turn(tx, false); return err },
		"ask": Ask,
	} {
		s.keeps(`{`)
		if err := s.Store.Update(begin); err != nil {
			t.Fatal(err)
		}
		if got, want := s.state(), (State{Daily: what == "on", Asked: what != "off", By: updates.ReleaseKey}); got != want {
			t.Errorf("%s, begun anew: %+v", what, got)
		}
	}
}

// borted being stopped is no answer.
func TestALookThatAStopCutsOffIsNotKept(t *testing.T) {
	s := newStand(t, "v0.1.0")
	s.turn(true)
	was := s.state()
	if !was.Asked {
		t.Fatal("no look is asked for")
	}
	ctx, stop := context.WithCancel(t.Context())
	s.while, s.err = stop, context.Canceled
	s.step(ctx)
	if s.asked != 1 || s.state() != was || s.logs.Len() != 0 {
		t.Errorf("asked %d times, and then %+v: %s", s.asked, s.state(), &s.logs)
	}
}

func TestTheJournalSaysOnceThatNobodyAnswers(t *testing.T) {
	s := newStand(t, "v0.1.0")
	s.turn(true)
	s.err = errors.New("connection refused")
	for range 3 {
		s.step(t.Context())
		s.now = s.now.Add(time.Hour)
	}
	if said := s.logs.String(); s.asked != 3 || strings.Count(said, "level=ERROR") != 1 || strings.Count(said, "\n") != 1 || !strings.Contains(said, "connection refused") {
		t.Errorf("after %d looks: %s", s.asked, said)
	}
}

// Run looks as soon as the page's switch is on, wakes by itself a day later,
// and ends with borted.
func TestRunFollowsTheSwitch(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newStand(t, "v0.1.0")
		began := time.Now()
		s.Now = time.Now
		s.says = found("v0.2.0")
		ctx, stop := context.WithCancel(t.Context())
		ended := make(chan struct{})
		go func() { s.Run(ctx); close(ended) }()
		time.Sleep(100 * time.Hour)
		if s.times() != 0 {
			t.Fatalf("off, and asked %d times", s.times())
		}
		s.turn(true)
		time.Sleep(2 * pace)
		if s.times() != 1 {
			t.Fatalf("on, and asked %d times", s.times())
		}
		time.Sleep(24*time.Hour - 3*pace)
		if s.times() != 1 {
			t.Fatalf("asked %d times within a day", s.times())
		}
		time.Sleep(24*time.Hour + 6*pace)
		if s.times() != 3 {
			t.Fatalf("asked %d times in two days", s.times())
		}
		stop()
		<-ended
		if d := time.Since(began); d > 150*time.Hour {
			t.Errorf("it ended only after %v", d)
		}
	})
}
