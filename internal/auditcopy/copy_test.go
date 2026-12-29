package auditcopy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/appcert"
	"github.com/denyfirst/borte/internal/audit"
	"github.com/denyfirst/borte/internal/auditsend"
	"github.com/denyfirst/borte/internal/logserver"
	"github.com/denyfirst/borte/internal/store"
	"github.com/denyfirst/borte/internal/store/storetest"
)

var (
	t0   = time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)
	logs = logserver.Server{At: netip.MustParseAddrPort("10.20.1.50:6514"), Name: "logs.example.org", Cert: appcert.Cert{SHA256: [32]byte{0x4e, 31: 0xaa}, Until: 2_000_000_000}}
	next = logserver.Server{At: netip.MustParseAddrPort("10.20.1.51:6514"), Name: "next.example.org", Cert: appcert.Cert{Name: "next.example.org"}}
)

// stand is a gate's Copier with a clock, and a borte-log and a log server of
// the test's.
type stand struct {
	*Copier
	t    *testing.T
	now  time.Time
	said bytes.Buffer

	mu     sync.Mutex
	to     logserver.Server    // where borte-log sends
	off    bool                // its socket is not there
	err    error               // it does not answer
	ends   logserver.Result    // how a call ends: Arrived unless said
	has    map[string][]uint64 // what each log server read, by its name
	lasts  []uint64            // what it was told of the last record
	calls  int                 // to send something
	during func()              // what happens meanwhile
}

func (s *stand) Where(ctx context.Context) (logserver.Server, error) {
	if s.off {
		return logserver.Server{}, auditsend.ErrOff
	}
	return s.to, errors.Join(s.err, ctx.Err())
}

func (s *stand) Send(ctx context.Context, rs []audit.Record) (logserver.Result, error) {
	if len(rs) == 0 || len(rs) > auditsend.MaxRecords {
		s.t.Errorf("borte-log would refuse %d records", len(rs))
	}
	return s.call(ctx, func() {
		for _, r := range rs {
			s.has[s.to.Name] = append(s.has[s.to.Name], r.Seq)
		}
	})
}

func (s *stand) SendLast(ctx context.Context, seq uint64, _ [32]byte) (logserver.Result, error) {
	return s.call(ctx, func() { s.lasts = append(s.lasts, seq) })
}

func (s *stand) call(ctx context.Context, read func()) (logserver.Result, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls++
	if s.during != nil {
		s.during()
	}
	if err := errors.Join(s.err, ctx.Err()); err != nil {
		return 0, err
	}
	if s.ends == 0 || s.ends.Took() {
		read()
	}
	if s.ends != 0 {
		return s.ends, nil
	}
	return logserver.Arrived, nil
}

// newStand is a gate with so many records and no copy.
func newStand(t *testing.T, records int) *stand {
	t.Helper()
	db, err := store.Open(storetest.Dir(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	s := &stand{t: t, now: t0, off: true, has: map[string][]uint64{}}
	s.Copier = &Copier{Store: db, Sender: s, Now: func() time.Time { return s.now }, Log: slog.New(slog.NewTextHandler(&s.said, nil))}
	s.happens(records)
	return s
}

func (s *stand) do(f func(tx *bolt.Tx) error) {
	s.t.Helper()
	if err := s.Store.Update(f); err != nil {
		s.t.Fatal(err)
	}
}

// happens writes n records to the audit log now.
func (s *stand) happens(n int) {
	s.t.Helper()
	s.do(func(tx *bolt.Tx) error {
		for range n {
			if _, err := audit.Append(tx, audit.Record{Time: s.now.Unix(), Actor: "Leyla Aliyeva", Action: "lock", Outcome: audit.Done, Say: "Leyla Aliyeva locked their places."}); err != nil {
				return err
			}
		}
		return nil
	})
}

// after lets so long pass, and sends what there is to send. It returns how
// long the Copier waits then.
func (s *stand) after(d time.Duration) time.Duration {
	s.t.Helper()
	s.now = s.now.Add(d)
	return s.step(s.t.Context())
}

// names has root's file name to, as root's command does.
func (s *stand) names(to logserver.Server) {
	s.off, s.to = false, to
	if err := s.Begin(s.t.Context()); err != nil {
		s.t.Fatal(err)
	}
}

func (s *stand) state() State {
	s.t.Helper()
	st, err := s.read()
	if err != nil {
		s.t.Fatal(err)
	}
	return st
}

// newest are the audit log's last records, newest first.
func (s *stand) newest(n int) (out []audit.Record) {
	s.t.Helper()
	if err := s.Store.View(func(tx *bolt.Tx) (err error) { out, err = audit.Newest(tx, 0, n); return err }); err != nil {
		s.t.Fatal(err)
	}
	return out
}

// upTo are the numbers from 1 on.
func upTo(n uint64) (out []uint64) {
	for i := uint64(1); i <= n; i++ {
		out = append(out, i)
	}
	return out
}

// on is a gate whose copy goes to logs, and has all of the log.
func on(t *testing.T, records int) *stand {
	t.Helper()
	s := newStand(t, records)
	s.names(logs)
	s.after(0)
	if st := s.state(); st.On == nil || st.Trial != nil || st.On.Sent != uint64(records)+1 { // #nosec G115 -- a small log.
		t.Fatalf("the copy is not on: %+v\n%s", st, s.said.String())
	}
	s.calls = 0
	return s
}

func TestAGateWithoutACopySendsNothing(t *testing.T) {
	s := newStand(t, 3)
	if wait := s.after(0); wait != lastEvery || s.calls != 0 || s.said.Len() != 0 {
		t.Errorf("it waits %v, after %d calls: %s", wait, s.calls, s.said.String())
	}
	if st := s.state(); st != (State{}) {
		t.Errorf("%+v", st)
	}
}

// The whole log goes to the log server root named, from the first record on.
// Only then the copy is on, and the audit log says so, in a record that goes
// there too.
func TestTheWholeLogArrivesBeforeTheCopyIsOn(t *testing.T) {
	const records = 2*auditsend.MaxRecords + 7
	s := newStand(t, records)
	s.names(logs)
	s.during = func() {
		if st := s.state(); st.On != nil && len(s.has[logs.Name]) < records {
			t.Error("it is on before all of it arrived")
		}
		s.now = s.now.Add(time.Second)
	}
	if wait := s.after(0); wait != lastEvery {
		t.Errorf("it waits %v", wait)
	}
	if got := s.has[logs.Name]; !slices.Equal(got, upTo(records+1)) || s.calls != 4 {
		t.Errorf("%d records arrived by %d calls", len(got), s.calls)
	}
	if got, want := s.newest(1)[0], "Root turned on the audit log's copy, to logs.example.org, 10.20.1.50 port 6514, known by SHA-256 "+logs.Cert.Fingerprint()+"."; got.Say != want || got.Actor != "root" || got.Action != Action || got.Outcome != audit.Done {
		t.Errorf("%+v", got)
	}
	st := s.state()
	if st.Trial != nil || st.On.At() != logs || st.On.Since != t0.Unix()+3 || st.On.Sent != records+1 || !st.On.Ends || st.On.Arrived != t0.Unix()+4 {
		t.Errorf("%+v", st.On)
	}
}

// A log with no record in it cannot show that it arrives.
func TestAnEmptyLogHasNoCopyYet(t *testing.T) {
	s := newStand(t, 0)
	s.off, s.to = false, logs
	if err := s.Begin(t.Context()); !errors.Is(err, ErrEmpty) || s.state() != (State{}) {
		t.Errorf("begun: %v, %+v", err, s.state())
	}
	// Nor is anything sent where root's file names a log server all the same.
	if wait := s.after(0); wait != lastEvery || s.calls != 0 || s.state().On != nil {
		t.Errorf("it waits %v after %d calls: %+v", wait, s.calls, s.state())
	}
	s.happens(1)
	if s.after(0); s.state().On == nil || !slices.Equal(s.has[logs.Name], upTo(2)) {
		t.Errorf("%+v, %v", s.state(), s.has)
	}
}

func TestANewRecordGoesAtOnceAndAQuietHourIsSaid(t *testing.T) {
	s := on(t, 2)
	s.happens(2)
	if wait := s.after(time.Minute); wait != lastEvery || !slices.Equal(s.has[logs.Name], upTo(5)) || s.calls != 1 {
		t.Errorf("it waits %v; %v arrived by %d calls", wait, s.has[logs.Name], s.calls)
	}
	if wait := s.after(20 * time.Minute); wait != 40*time.Minute || s.calls != 1 {
		t.Errorf("it waits %v after %d calls", wait, s.calls)
	}
	if wait := s.after(40 * time.Minute); wait != lastEvery || !slices.Equal(s.lasts, []uint64{5}) || s.calls != 2 {
		t.Errorf("it waits %v; the last record was said to be %v", wait, s.lasts)
	}
	if c := s.state().On; c.Heard != s.now.Unix() || c.Arrived != t0.Add(time.Minute).Unix() {
		t.Errorf("a record arrived an hour ago, and not now: %+v", c)
	}
	// A clock that was ahead does not keep it silent.
	s.now = t0.Add(-24 * time.Hour)
	if s.after(0); len(s.lasts) != 2 {
		t.Errorf("silent since the clock was put back: %v", s.lasts)
	}
}

func TestWhatDoesNotArriveGoesAgain(t *testing.T) {
	s := on(t, 2)
	s.happens(1)
	s.ends = logserver.Unreachable
	began := s.now
	for i, want := range []time.Duration{10 * time.Second, time.Minute, 5 * time.Minute, 15 * time.Minute, 15 * time.Minute} {
		if got := s.after(0); got != want || s.calls != i+1 {
			t.Errorf("try %d: it waits %v, not %v", s.calls, got, want)
		}
		if got := s.after(want - time.Second); got != time.Second || s.calls != i+1 {
			t.Errorf("a second before its time it waits %v, after %d calls", got, s.calls)
		}
		s.now = s.now.Add(time.Second)
	}
	c := s.state().On
	if c.Failing != began.Unix() || c.Tries != 5 || c.Why != logserver.Unreachable || c.Sent != 3 {
		t.Errorf("%+v", c)
	}
	s.ends = 0
	s.happens(auditsend.MaxRecords)
	if s.after(0); !slices.Equal(s.has[logs.Name], upTo(4+auditsend.MaxRecords)) {
		t.Errorf("%v arrived", s.has[logs.Name])
	}
	if c := s.state().On; c.Failing != 0 || c.Tries != 0 || c.Why != 0 || c.Next != 0 || c.Arrived != s.now.Unix() {
		t.Errorf("%+v", c)
	}
	// A quiet hour whose line does not arrive is tried again as soon.
	s.ends = logserver.Broke
	if wait := s.after(time.Hour); wait != again[0] {
		t.Errorf("it waits %v", wait)
	}
	// A clock put back does not hold a try up for longer than any wait.
	s.ends, s.now, s.calls = 0, s.now.Add(-48*time.Hour), 0
	if s.after(0); s.calls != 1 {
		t.Errorf("%d calls after the clock was put back", s.calls)
	}
}

// borte-log that does not answer is no other than a log server that does not.
func TestABorteLogThatDoesNotAnswerIsTriedAgain(t *testing.T) {
	s := on(t, 2)
	s.happens(1)
	for _, off := range []bool{true, false} {
		s.off, s.err = off, nil
		if !off {
			s.err = errors.New("it hangs")
		}
		s.now = s.now.Add(time.Hour)
		if s.after(0); s.calls != 0 {
			t.Errorf("%d calls to a borte-log that does not say where it sends", s.calls)
		}
	}
	if c := s.state().On; c.Tries != 2 || c.Why != 0 || c.Failing == 0 || c.Sent != 3 {
		t.Errorf("%+v", c)
	}
	if n := strings.Count(s.said.String(), "borte-log does not answer"); n != 1 {
		t.Errorf("the journal says it %d times: %s", n, s.said.String())
	}
	s.off, s.err = false, nil
	if s.after(time.Hour); !slices.Equal(s.has[logs.Name], upTo(4)) {
		t.Errorf("%v arrived", s.has[logs.Name])
	}
}

// A server that ended TLS once has to do it each time. One that never did is
// taken as it is.
func TestAServerThatEndedTLSOnceHasToDoItEachTime(t *testing.T) {
	s := on(t, 2)
	s.happens(1)
	s.ends = logserver.Closed
	if s.after(0); s.state().On.Why != logserver.Closed || s.state().On.Sent != 3 {
		t.Errorf("%+v", s.state().On)
	}
	s = newStand(t, 2)
	s.ends = logserver.Closed
	s.names(logs)
	if s.after(0); s.state().On == nil || s.state().On.Ends || s.state().On.Failing != 0 {
		t.Errorf("%+v", s.state())
	}
	s.ends = logserver.Arrived
	s.happens(1)
	if s.after(0); !s.state().On.Ends {
		t.Errorf("%+v", s.state().On)
	}
}

// Another server is on trial until the whole log is there. Taken back, the one
// before goes on where it was, and the audit log says what became of it.
func TestAServerThatFailsItsTrialLeavesTheOneBefore(t *testing.T) {
	s := on(t, 2)
	s.names(next)
	s.ends = logserver.NoTLS
	s.after(0)
	st := s.state()
	if st.Trial == nil || st.Trial.At() != next || st.Trial.Why != logserver.NoTLS || st.On == nil || st.On.At() != logs || st.On.Failing != 0 {
		t.Fatalf("%+v", st)
	}
	s.ends, s.to = 0, logs
	s.do(func(tx *bolt.Tx) error { return Back(tx, s.now) })
	if s.after(0); !slices.Equal(s.has[logs.Name], upTo(4)) || len(s.has[next.Name]) != 0 {
		t.Errorf("%v", s.has)
	}
	if got := s.newest(1)[0]; got.Outcome != audit.Failed || got.Say != "Root did not turn on the audit log's copy, to next.example.org: "+logserver.NoTLS.String()+". No record is known to have arrived there." {
		t.Errorf("%+v", got)
	}
	if st := s.state(); st.Trial != nil || st.On.At() != logs || st.On.Sent != 4 {
		t.Errorf("%+v", st)
	}
	// Twice says it once.
	s.do(func(tx *bolt.Tx) error { return Back(tx, s.now) })
	if s.newest(1)[0].Seq != 4 {
		t.Error("a trial that was over was taken back again")
	}
	// Now it takes them, and the copy goes there alone.
	s.names(next)
	s.after(0)
	if st := s.state(); st.Trial != nil || st.On.At() != next || !slices.Equal(s.has[next.Name], upTo(5)) || !slices.Equal(s.has[logs.Name], upTo(4)) {
		t.Errorf("%+v, %v", st, s.has)
	}
	if got := s.newest(1)[0].Say; got != "Root turned on the audit log's copy, to next.example.org, 10.20.1.51 port 6514, known by a public certificate for next.example.org." {
		t.Error(got)
	}
}

// The audit log says why a copy was not turned on, and whether some of the log
// is there now all the same.
func TestWhatIsKeptOfACopyThatWasNotTurnedOn(t *testing.T) {
	for _, tt := range []struct {
		name string
		ends logserver.Result // of every call but the first
		err  error
		all  bool // the first one fails too
		want string
	}{
		{"root took it back at once", 0, nil, false, ". No record is known to have arrived there."},
		{"borte-log stops", 0, errors.New("it hangs"), true, ": borte-log did not answer. No record is known to have arrived there."},
		{"the server stops", logserver.Broke, nil, false, ": " + logserver.Broke.String() + ". Part of the log had arrived there."},
	} {
		s := newStand(t, auditsend.MaxRecords+1)
		s.names(logs)
		fails := func() { s.ends, s.err = tt.ends, tt.err }
		if s.during = fails; !tt.all {
			s.during = func() { s.during = fails }
		}
		if tt.ends != 0 || tt.err != nil {
			s.after(0)
		}
		s.do(func(tx *bolt.Tx) error { return Back(tx, s.now) })
		if got, want := s.newest(1)[0].Say, "Root did not turn on the audit log's copy, to logs.example.org"+tt.want; got != want || s.state() != (State{}) {
			t.Errorf("%s: %q\nwant %q", tt.name, got, want)
		}
	}
}

// A log server that root named by its address is said once.
func TestACopyToAnAddressIsSaidOnce(t *testing.T) {
	s, to := newStand(t, 1), logs
	to.Name = to.At.Addr().String()
	s.names(to)
	if s.after(0); !strings.HasPrefix(s.newest(1)[0].Say, "Root turned on the audit log's copy, to 10.20.1.50 port 6514, known by ") {
		t.Error(s.newest(1)[0].Say)
	}
}

// Root names a log server while a call to one is on its way. Its end says
// nothing of the new trial, which begins with the first record.
func TestACallFromBeforeRootsCommandCountsForNothing(t *testing.T) {
	for name, tt := range map[string]struct {
		on   bool // the copy was on
		to   logserver.Server
		ends logserver.Result
	}{
		"another server, in the same second": {false, next, 0},
		"the same one, which failed":         {false, logs, logserver.Unreachable},
		"the same one, which has all of it":  {true, logs, 0},
	} {
		s := newStand(t, 2)
		s.names(logs)
		if tt.on {
			s.after(0)
			s.happens(1)
		}
		ctx, stop := context.WithCancel(t.Context())
		s.ends, s.during = tt.ends, func() {
			if tt.to == logs && !tt.on {
				s.now = s.now.Add(time.Second)
			}
			s.names(tt.to)
			s.during = stop // the next call is cut off, and counts for nothing
		}
		s.step(ctx)
		if c := s.state().Trial; c == nil || c.At() != tt.to || c.Sent != 0 || c.Tries != 0 || c.Heard != 0 {
			t.Errorf("%s: %+v", name, c)
		}
	}
}

// Root's file decides where the copy goes, whatever borted was told.
func TestTheCopyFollowsRootsFile(t *testing.T) {
	// Nobody told borted.
	s := newStand(t, 2)
	s.off, s.to = false, logs
	if s.after(0); s.state().On == nil || !slices.Equal(s.has[logs.Name], upTo(3)) {
		t.Errorf("%+v, %v", s.state(), s.has)
	}
	// Root's command names it again: all of it goes there once more.
	s.names(logs)
	if s.after(0); !slices.Equal(s.has[logs.Name], append(upTo(3), upTo(4)...)) {
		t.Errorf("%v", s.has)
	}
	// Another server, while a call is on its way: none of it is taken for the
	// new one's.
	s.happens(1)
	s.during = func() {
		s.during = nil
		s.names(next)
	}
	if s.after(0); s.state().On.At() != next || s.has[next.Name][len(s.has[next.Name])-1] != 6 || !slices.Contains(s.has[next.Name], 1) {
		t.Errorf("%+v, %v", s.state().On, s.has)
	}
	// The file names the one before again, and nobody told borted.
	s.ends = logserver.Unreachable
	s.names(logs)
	s.after(0)
	s.ends, s.to = 0, next
	if s.after(time.Minute); s.state().Trial != nil || s.state().On.At() != next || s.newest(1)[0].Outcome != audit.Failed {
		t.Errorf("%+v", s.state())
	}
}

func TestRootTurnsTheCopyOff(t *testing.T) {
	s := on(t, 2)
	s.names(next)
	end := func(tx *bolt.Tx) error { return End(tx, s.now) }
	s.do(end)
	s.off = true
	if s.after(0); s.state() != (State{}) || s.calls != 0 {
		t.Errorf("%+v after %d calls", s.state(), s.calls)
	}
	if got := s.newest(2); got[0].Say != "Root turned off the audit log's copy, which went to logs.example.org." || got[0].Outcome != audit.Done || got[1].Outcome != audit.Failed {
		t.Errorf("%+v", got)
	}
	s.do(end)
	if s.newest(1)[0].Seq != 5 {
		t.Error("what was off was turned off again")
	}
	// While a call is on its way.
	s.names(logs)
	s.during = func() { s.during, s.off = nil, true; s.do(end) }
	if s.after(0); s.state() != (State{}) {
		t.Errorf("%+v", s.state())
	}
	// Where it went cannot be read any more: it is off, and that is said.
	s.do(func(tx *bolt.Tx) error { return tx.Bucket(store.Meta).Put(key, []byte("no")) })
	s.do(end)
	if got := s.newest(1)[0]; s.state() != (State{}) || got.Say != "Root turned off the audit log's copy." {
		t.Errorf("%+v, %+v", s.state(), got)
	}
}

func TestARestoredGateSendsNothingYet(t *testing.T) {
	s := on(t, 2)
	var was *logserver.Server
	restored := func(tx *bolt.Tx) (err error) { was, err = Restored(tx); return err }
	s.do(restored)
	if s.off = true; was == nil || *was != logs || s.state() != (State{}) || s.newest(1)[0].Seq != 3 {
		t.Errorf("%v, %+v", was, s.state())
	}
	if s.do(restored); was != nil {
		t.Errorf("no copy, and it went to %v", was)
	}
}

// Where the log is not the one that was sent, as after somebody put an older
// database back, all of it goes again: its records have the same numbers and
// say something else, which the copy has to show.
func TestALogThatWasWrittenAnewGoesAgain(t *testing.T) {
	s := on(t, 3)
	s.do(func(tx *bolt.Tx) error {
		for i := byte(3); i <= 4; i++ {
			if err := tx.Bucket(store.Audit).Delete([]byte{7: i}); err != nil {
				return err
			}
		}
		return tx.Bucket(store.Meta).Put([]byte("audit-head"), append([]byte{7: 2}, hashAt(tx, 2)...))
	})
	s.happens(1)
	if s.after(0); !slices.Equal(s.has[logs.Name], append(upTo(4), upTo(3)...)) || !strings.Contains(s.said.String(), "is not the one that was sent") {
		t.Errorf("%v: %s", s.has, s.said.String())
	}
	s.happens(2)
	if s.after(0); !slices.Equal(s.has[logs.Name][7:], []uint64{4, 5}) {
		t.Errorf("%v", s.has)
	}
}

func hashAt(tx *bolt.Tx, seq uint64) []byte { h := audit.HashAt(tx, seq); return h[:] }

// A record that was changed before it was sent does not hold up those behind
// it. The copy misses it, which shows.
func TestARecordThatWasChangedDoesNotStopTheCopy(t *testing.T) {
	s := on(t, 2)
	s.happens(3)
	s.do(func(tx *bolt.Tx) error {
		b := tx.Bucket(store.Audit)
		return b.Put([]byte{7: 5}, bytes.Replace(b.Get([]byte{7: 5}), []byte("locked"), []byte("opened"), 1))
	})
	if s.after(0); !slices.Equal(s.has[logs.Name], []uint64{1, 2, 3, 4, 6}) || s.state().On.Sent != 6 || s.state().On.Failing != 0 {
		t.Errorf("%v", s.has)
	}
	// The last one, too.
	s.happens(1)
	s.do(func(tx *bolt.Tx) error { return tx.Bucket(store.Audit).Put([]byte{7: 7}, []byte("no record")) })
	if s.after(0); !slices.Equal(s.lasts, []uint64{7}) || s.state().On.Sent != 7 {
		t.Errorf("%v, %+v", s.lasts, s.state().On)
	}
	if s.after(time.Minute); s.calls != 2 {
		t.Errorf("%d calls", s.calls)
	}
}

// What borted cannot keep does not go out again and again.
func TestAStoreThatFailsStopsTheCopyForAWhile(t *testing.T) {
	s := on(t, 2)
	s.happens(1)
	db := s.Store
	s.during = func() { _ = db.Close() }
	if wait := s.after(0); wait != longest || s.calls != 1 {
		t.Errorf("it waits %v after %d calls", wait, s.calls)
	}
	if wait := s.after(time.Minute); wait != longest-time.Minute || s.calls != 1 || strings.Count(s.said.String(), "\n") != 1 {
		t.Errorf("it waits %v after %d calls: %s", wait, s.calls, s.said.String())
	}
	// A clock put back does not make the while longer.
	if s.after(-48 * time.Hour); strings.Count(s.said.String(), "\n") != 2 {
		t.Errorf("after the clock was put back: %s", s.said.String())
	}
}

// A borte-log that is there and does not say where it sends is asked again
// only after a while, or when root names a log server.
func TestABorteLogThatDoesNotSayWhereIsLeftForAWhile(t *testing.T) {
	s := newStand(t, 2)
	s.off, s.err = false, errors.New("it hangs")
	if wait := s.after(0); wait != longest || strings.Count(s.said.String(), "\n") != 1 {
		t.Errorf("it waits %v: %s", wait, s.said.String())
	}
	if err := s.Begin(t.Context()); err == nil || s.state() != (State{}) {
		t.Errorf("begun, and nobody knows where: %v, %+v", err, s.state())
	}
	s.err, s.to = nil, logs
	if s.after(time.Minute); s.calls != 0 {
		t.Errorf("%d calls", s.calls)
	}
	s.names(logs)
	if s.after(0); s.state().On == nil {
		t.Errorf("%+v", s.state())
	}
}

func TestAStateThatCannotBeReadIsBegunAnew(t *testing.T) {
	good, err := json.Marshal(State{On: &Copy{Server: logs.String(), Since: 1, Sent: 2, Hash: make([]byte, 32), Failing: 1, Tries: 1}})
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"no", "{", `{"on":{}}`, `{"more":1}`, `{"on":{"server":"` + logs.String() + `","since":1,"hash":"AAAA"}}`,
		strings.Replace(string(good), `"since":1`, `"since":0`, 1), strings.Replace(string(good), "logs", "LOGS", 1), strings.Replace(string(good), `"sent":2`, `"sent":0`, 1),
		strings.Replace(string(good), `"hash":"AAAA`, `"hash":"`, 1), strings.Replace(string(good), `"tries":1`, `"tries":0`, 1), strings.Replace(string(good), `"tries":1`, `"tries":1,"why":12`, 1),
		strings.Replace(string(good), `"tries":1`, `"tries":1,"next":-1`, 1), strings.Replace(string(good), `"tries":1`, `"tries":1,"arrived":-1`, 1), strings.Replace(string(good), `"failing":1,"tries":1`, `"why":3`, 1)} {
		s := newStand(t, 2)
		put := func(text string) {
			s.do(func(tx *bolt.Tx) error { return tx.Bucket(store.Meta).Put(key, []byte(text)) })
		}
		if put(string(good)); s.state().On == nil {
			t.Fatalf("not a state: %s", good)
		}
		put(bad)
		if err := s.Store.View(func(tx *bolt.Tx) error { _, err := Read(tx); return err }); !errors.Is(err, ErrState) {
			t.Errorf("%s was read: %v", bad, err)
		}
		s.off, s.to = false, logs
		if s.after(0); s.state().On == nil || !slices.Equal(s.has[logs.Name], upTo(3)) {
			t.Errorf("%s: %+v", bad, s.state())
		}
	}
}

// Run sends a record within seconds, and ends when it is told to.
func TestRunSendsWhatIsWritten(t *testing.T) {
	s := on(t, 2)
	ctx, cancel := context.WithCancel(t.Context())
	arrived := make(chan struct{}, 9)
	s.during = func() { arrived <- struct{}{} }
	ended := make(chan struct{})
	go func() { s.Run(ctx); close(ended) }()
	s.happens(1)
	select {
	case <-arrived:
	case <-time.After(20 * time.Second):
		t.Error("the record was not sent")
	}
	cancel()
	select {
	case <-ended:
	case <-time.After(20 * time.Second):
		t.Error("Run does not end")
	}
}

// A call that a stop cut off counts for nothing, and is made again.
func TestAStopWhileACallIsOnItsWay(t *testing.T) {
	s := on(t, 2)
	s.happens(1)
	ctx, cancel := context.WithCancel(t.Context())
	s.during = cancel
	s.step(ctx)
	if c := s.state().On; c.Failing != 0 || c.Sent != 3 {
		t.Errorf("%+v", c)
	}
	s.during = nil
	if s.after(0); !slices.Equal(s.has[logs.Name], upTo(4)) {
		t.Errorf("%v", s.has)
	}
}

// Every way a call can fail has words for a person, and nothing that did not
// fail has any.
func TestEveryTroubleHasItsWords(t *testing.T) {
	c := &Copy{Server: next.String(), Since: 1, Sent: 1272}
	if len(c.Wrong()) != 0 || c.Waiting(1284) != "" {
		t.Errorf("a copy that arrives: %q", c.Wrong().String()+c.Waiting(1284))
	}
	c.Failing = 1
	seen := map[string]bool{"": true}
	for r := logserver.Result(0); r == 0 || r.Valid(); r++ {
		c.Why = r
		if say := c.Wrong().String(); r != logserver.Arrived && (seen[say] || strings.Contains(say, "HOST") || !strings.HasSuffix(say, ".")) {
			t.Errorf("result %d: %q", r, say)
		} else {
			seen[say] = true
		}
	}
	for _, tt := range []struct {
		why  logserver.Result
		last uint64
		want string
	}{
		{logserver.Unreachable, 1284, "next.example.org does not answer. Nothing is lost: 12 records wait here, and go once it does. Borte tries again every 15 minutes."},
		{logserver.Unreachable, 1273, "next.example.org does not answer. Nothing is lost: 1 record waits here, and goes once it does. Borte tries again every 15 minutes."},
		{logserver.Unreachable, 1272, "next.example.org does not answer. Borte tries again every 15 minutes."},
		{logserver.Unreachable, 3, "next.example.org does not answer. Borte tries again every 15 minutes."},
		{logserver.Another, 3272, "next.example.org shows another certificate than the one root said yes to, so Borte sends it nothing. If the server got a new one, " +
			"root looks at it and says yes with sudo borte audit --to next.example.org. Nothing is lost: 2,000 records wait here. Borte tries again every 15 minutes."},
	} {
		if c.Why = tt.why; c.Wrong().String()+" "+c.Waiting(tt.last) != tt.want {
			t.Errorf("%s %s", c.Wrong(), c.Waiting(tt.last))
		}
	}
}

// A page shows what is wrong and what root types apart, and a terminal says
// the same words: no mark is left in them, also not one a name might hold.
func TestAPageShowsPartsOfTheWords(t *testing.T) {
	c := &Copy{Server: logs.String(), Since: 1, Failing: 1, Why: logserver.Another}
	want := Text{{Text: "logs.example.org shows another certificate", Strong: true}, {Text: " than the one root said yes to, so Borte sends it nothing. If the server got a new one, root looks at it and says yes with "},
		{Text: "sudo borte audit --to logs.example.org", Code: true}, {Text: "."}}
	if got := c.Wrong(); !slices.Equal(got, want) {
		t.Errorf("%+v", got)
	}
	for r, say := range says {
		if got := parts(say, "a*b`c"); strings.Count(got.String(), "a*b`c") != strings.Count(say, "HOST") || strings.Count(got.String(), "*")+strings.Count(got.String(), "`") != 2*strings.Count(say, "HOST") {
			t.Errorf("result %d: %q", r, got)
		}
		strong, at := 0, 0
		for i, p := range parts(say, "h") {
			if p.Strong {
				strong, at = strong+1, i
			}
			if p.Strong && p.Code || p.Text == "" {
				t.Errorf("result %d: %+v", r, p)
			}
		}
		if strong != 1 || at != 0 {
			t.Errorf("result %d does not begin with the one thing that is wrong", r)
		}
	}
}

func TestTheDaysACopyDoesNotArrive(t *testing.T) {
	const day = 24 * time.Hour
	fails := func(since time.Time) *Copy {
		return &Copy{Server: logs.String(), Since: 1, Failing: since.Unix(), Tries: 1}
	}
	for name, tt := range map[string]struct {
		s    State
		want int
	}{
		"no copy": {State{}, 0}, "one that arrives": {State{On: &Copy{Server: logs.String(), Since: 1}}, 0},
		"less than a day": {State{On: fails(t0.Add(-day + time.Second))}, 0}, "a day": {State{On: fails(t0.Add(-day))}, 1},
		"nearly nine": {State{On: fails(t0.Add(-9*day + time.Second))}, 8}, "a clock put back": {State{On: fails(t0.Add(30 * day))}, 0},
		"the one on trial": {State{On: fails(t0.Add(-9 * day)), Trial: fails(t0.Add(-2 * day))}, 2},
	} {
		if got := tt.s.Days(t0); got != tt.want {
			t.Errorf("%s: %d days, want %d", name, got, tt.want)
		}
	}
}

// The longest name a log server can have fits in a record, and one that looks
// like a secret is left out of it.
func TestARecordTakesEveryServersName(t *testing.T) {
	for name, want := range map[string]string{
		strings.Repeat(strings.Repeat("a", 30)+".", 8) + "org": "…",
		"0123456789abcdef0123456789abcdef.example.org":         "to [withheld].example.org, ",
	} {
		s := newStand(t, 1)
		to := logs
		to.Name, to.At = name, netip.MustParseAddrPort("[2001:db8:1234:5678:9abc:def0:1234:5678]:65535")
		s.names(to)
		s.after(0)
		if got := s.newest(1)[0].Say; s.state().On == nil || !strings.Contains(got, want) || len(got) > audit.MaxSay {
			t.Errorf("%s: %q", name, got)
		}
	}
}
