package telling

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/appcert"
	"github.com/denyfirst/borte/internal/audit"
	"github.com/denyfirst/borte/internal/auditcopy"
	"github.com/denyfirst/borte/internal/daily"
	"github.com/denyfirst/borte/internal/logserver"
	"github.com/denyfirst/borte/internal/newest"
	"github.com/denyfirst/borte/internal/notice"
	"github.com/denyfirst/borte/internal/noticeclient"
	"github.com/denyfirst/borte/internal/store"
	"github.com/denyfirst/borte/internal/store/storetest"
	"github.com/denyfirst/borte/internal/updates"
)

var t0 = time.Date(2026, 12, 20, 9, 0, 0, 0, time.FixedZone("", 4*3600))

// gone is one notice as borte-notice was asked to send it.
type gone struct {
	to notice.Channel
	m  notice.Message
}

// stand is a gate's teller with a clock and a borte-notice of the test's.
type stand struct {
	*Teller
	t    *testing.T
	now  time.Time
	logs bytes.Buffer

	mu     sync.Mutex
	sent   []gone
	ends   map[notice.Channel]notice.Result // how a try ends: Sent unless said
	err    error                            // borte-notice does not answer
	during func()                           // what happens while a notice is on its way
	on     map[notice.Channel]string        // what borte-notice says is on
	onErr  error
	asked  int
	certs  []Certificate
}

func (s *stand) Tell(ctx context.Context, to notice.Channel, m notice.Message) (notice.Result, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !m.Valid() {
		s.t.Errorf("a message borte-notice does not take: %+v", m)
	}
	s.sent = append(s.sent, gone{to, m})
	if s.during != nil {
		s.during()
	}
	if err := errors.Join(s.err, ctx.Err()); err != nil {
		return 0, err
	}
	if r, ok := s.ends[to]; ok {
		return r, nil
	}
	return notice.Sent, nil
}

func (s *stand) On(context.Context) (map[notice.Channel]string, error) {
	s.asked++
	return s.on, s.onErr
}

func newStand(t *testing.T, on ...notice.Channel) *stand {
	t.Helper()
	db, err := store.Open(storetest.Dir(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	s := &stand{t: t, now: t0, ends: map[notice.Channel]notice.Result{}, onErr: noticeclient.ErrOff}
	s.Teller = &Teller{Store: db, Notices: s, Running: "v0.1.0", Now: func() time.Time { return s.now },
		Certificates: func(*bolt.Tx, time.Time) []Certificate { return s.certs }, Log: slog.New(slog.NewTextHandler(&s.logs, nil))}
	for _, c := range on {
		s.do(func(tx *bolt.Tx) error { return TurnOn(tx, c, called(c), s.now) })
	}
	s.start()
	return s
}

func called(c notice.Channel) string {
	if c == notice.Mail {
		return "it@example.org and 1 more"
	}
	return "IT on call"
}

// start is borted's start, as Run begins.
func (s *stand) start() {
	s.seen, s.quiet = 0, time.Time{}
	s.looked = s.now
	s.lookAt = s.now.Add(firstLook)
}

func (s *stand) do(f func(tx *bolt.Tx) error) {
	s.t.Helper()
	if err := s.Store.Update(f); err != nil {
		s.t.Fatal(err)
	}
}

// happens writes a record to the audit log now.
func (s *stand) happens(action string, outcome audit.Outcome) {
	s.t.Helper()
	s.do(func(tx *bolt.Tx) error {
		_, err := audit.Append(tx, audit.Record{Time: s.now.Unix(), Actor: "root", Action: action, Outcome: outcome, Say: "Something happened."})
		return err
	})
}

// after lets so long pass, looks, and returns what went out.
func (s *stand) after(d time.Duration) []gone {
	s.t.Helper()
	s.now = s.now.Add(d)
	s.step(s.t.Context())
	out := s.sent
	s.sent = nil
	return out
}

func (s *stand) state() State {
	s.t.Helper()
	st, err := s.read()
	if err != nil {
		s.t.Fatal(err)
	}
	return st
}

// tells is what went out when it is one message to one channel.
func tells(t *testing.T, got []gone, to notice.Channel, want ...notice.Event) notice.Message {
	t.Helper()
	if len(got) != 1 || got[0].to != to || !slices.Equal(got[0].m.Events, want) {
		t.Fatalf("went out: %+v; want %v by %s", got, want, to)
	}
	return got[0].m
}

func none(t *testing.T, when string, got []gone) {
	t.Helper()
	if len(got) != 0 {
		t.Fatalf("%s went out: %+v", when, got)
	}
}

func TestWhatTheAuditLogRecordsIsToldTogetherAndOnce(t *testing.T) {
	s := newStand(t, notice.Telegram)
	none(t, "before anything happened", s.after(0))
	first := s.now
	s.happens("device-add", audit.Done)
	s.happens("sign-in", audit.Done) // nothing to tell
	none(t, "at once", s.after(time.Second))
	if s.seen != 2 {
		t.Errorf("%d records were looked at, not both", s.seen)
	}
	s.happens("unlock-closed", audit.Refused)
	s.happens("device-found", audit.Done)
	none(t, "within the minute", s.after(58*time.Second))
	m := tells(t, s.after(time.Second), notice.Telegram, notice.Event{Kind: notice.PersonClosed, N: 1}, notice.Event{Kind: notice.Device, N: 2})
	if !m.Since.Equal(first) || m.More {
		t.Errorf("since %v, more %v", m.Since, m.More)
	}
	c := s.state().On[0]
	if len(c.Waiting) != 0 || c.Arrived != s.now.Unix() || c.ArrivedAs != notice.Sent || !slices.Equal(c.Last, m.Events) || c.Failing != 0 {
		t.Errorf("kept: %+v", c)
	}
	for range 5 {
		none(t, "again", s.after(time.Hour))
	}
	s.happens("device-add", audit.Done)
	tells(t, s.after(time.Minute), notice.Telegram, notice.Event{Kind: notice.Device, N: 1})
}

// Every kind there is comes from somewhere, and a record is told by its
// action and its outcome alone.
func TestEveryNoticeHasItsSource(t *testing.T) {
	from := map[notice.Kind]bool{notice.PagesCert: true, notice.PagesOwnCert: true, notice.PlacesCert: true, notice.PlacesOwnCert: true,
		notice.NoBackup: true, notice.AuditBroken: true, notice.NoCopy: true, notice.Newer: true, notice.PagesHand: true, notice.PlacesHand: true,
		notice.PagesEarly: true, notice.PlacesEarly: true} // looked at
	for action, as := range told {
		for _, o := range []audit.Outcome{audit.Done, audit.Refused, audit.Failed} {
			k, ok := KindOf(audit.Record{Action: action, Outcome: o})
			if ok != (o == as.outcome) || k != as.kind {
				t.Errorf("%s, outcome %d: %d, %v", action, o, k, ok)
			}
		}
		from[as.kind] = true
	}
	for k := range 256 {
		if k := notice.Kind(k); (notice.Event{Kind: k, N: 1}).Valid() != from[k] {
			t.Errorf("kind %d: told of from somewhere: %v", k, from[k])
		}
	}
	if _, ok := KindOf(audit.Record{Action: "place-add", Outcome: audit.Refused, Say: "place-outside"}); ok {
		t.Error("a record is told by its sentence")
	}
}

func TestAChannelHearsNothingFromBeforeItCameOn(t *testing.T) {
	s := newStand(t)
	s.happens("everyone-out", audit.Done)
	none(t, "with notices off", s.after(time.Minute))
	s.do(func(tx *bolt.Tx) error { return TurnOn(tx, notice.Mail, called(notice.Mail), s.now) })
	none(t, "of what was before", s.after(time.Hour))
	s.happens("admin-add", audit.Done)
	tells(t, s.after(time.Minute), notice.Mail, notice.Event{Kind: notice.Admin, N: 1})
	// The same after a restart between the two: the mark is kept.
	s = newStand(t)
	s.happens("everyone-out", audit.Done)
	s.do(func(tx *bolt.Tx) error { return TurnOn(tx, notice.Mail, called(notice.Mail), s.now) })
	s.start()
	none(t, "of what was before a restart", s.after(time.Hour))
}

func TestARestartLosesNoNotice(t *testing.T) {
	s := newStand(t, notice.Telegram)
	at := s.now
	s.happens("sign-in-recovery", audit.Done)
	s.now = s.now.Add(3 * 24 * time.Hour) // the host was off before it was told
	s.start()
	m := tells(t, s.after(0), notice.Telegram, notice.Event{Kind: notice.RecoveryUsed, N: 1})
	if !m.Since.Equal(at) {
		t.Errorf("since %v, not %v", m.Since, at)
	}
	// And one that waited already.
	s.ends[notice.Telegram] = notice.Unreachable
	s.happens("device-add", audit.Done)
	if got := s.after(time.Minute); len(got) != 1 {
		t.Fatalf("%+v", got)
	}
	s.now = s.now.Add(40 * time.Hour)
	delete(s.ends, notice.Telegram)
	s.start()
	tells(t, s.after(0), notice.Telegram, notice.Event{Kind: notice.Device, N: 1})
}

// A stop cuts off what is on its way: it is no failure, and goes out after
// the start.
func TestAStopWhileANoticeIsOnItsWay(t *testing.T) {
	s := newStand(t, notice.Telegram)
	s.happens("device-add", audit.Done)
	s.now = s.now.Add(time.Minute)
	ctx, stop := context.WithCancel(t.Context())
	s.during = stop
	s.step(ctx)
	if c := s.state().On[0]; len(s.sent) != 1 || c.Failing != 0 || c.Tries != 0 || len(c.Waiting) != 1 || strings.Contains(s.logs.String(), "level=ERROR") {
		t.Fatalf("sent %d, kept %+v, logs %s", len(s.sent), c, s.logs.String())
	}
	s.during, s.sent = nil, nil
	s.start()
	tells(t, s.after(0), notice.Telegram, notice.Event{Kind: notice.Device, N: 1})
}

func TestANoticeThatDoesNotArriveIsTriedAgainForADay(t *testing.T) {
	s := newStand(t, notice.Telegram)
	s.ends[notice.Telegram] = notice.SignInRefused
	s.happens("device-add", audit.Done)
	first := s.now.Add(time.Minute)
	if got := s.after(time.Minute); len(got) != 1 {
		t.Fatalf("the first try: %+v", got)
	}
	for i, wait := range []time.Duration{time.Minute, 5 * time.Minute, 15 * time.Minute, time.Hour, time.Hour, time.Hour} {
		none(t, "too early", s.after(wait-time.Second))
		if got := s.after(time.Second); len(got) != 1 {
			t.Fatalf("try %d after %v: %+v", i+2, wait, got)
		}
	}
	if c := s.state().On[0]; c.Failing != first.Unix() || c.Tries != 7 || c.Why != notice.SignInRefused || len(c.Waiting) != 1 || c.Arrived != 0 {
		t.Errorf("kept: %+v", c)
	}
	// What happens meanwhile goes along, and no sooner.
	s.happens("device-add", audit.Done)
	s.happens("admin-codes", audit.Done)
	none(t, "for something new", s.after(time.Minute))
	tells(t, s.after(59*time.Minute), notice.Telegram, notice.Event{Kind: notice.AdminCodes, N: 1}, notice.Event{Kind: notice.Device, N: 2})
	// A day after the last of them was found all are given up, and those of
	// a kind that came again no sooner than that.
	tries := 0
	for range 30 {
		if got := s.after(time.Hour); len(got) != 0 {
			tries++
			tells(t, got, notice.Telegram, notice.Event{Kind: notice.AdminCodes, N: 1}, notice.Event{Kind: notice.Device, N: 2})
		}
	}
	if c := s.state().On[0]; tries != 24 || len(c.Waiting) != 0 || c.Failing != first.Unix() {
		t.Errorf("%d more tries, kept %+v", tries, c)
	}
	if got := strings.Count(s.logs.String(), "notices do not arrive"); got != 1 || !strings.Contains(s.logs.String(), "given up after a day") {
		t.Errorf("%d warnings: %s", got, s.logs.String())
	}
	// The next one is tried like any other, and then every hour.
	s.happens("everyone-out", audit.Done)
	tells(t, s.after(time.Minute), notice.Telegram, notice.Event{Kind: notice.EveryoneOut, N: 1})
	none(t, "before the hour", s.after(59*time.Minute))
	delete(s.ends, notice.Telegram)
	tells(t, s.after(time.Minute), notice.Telegram, notice.Event{Kind: notice.EveryoneOut, N: 1})
	if c := s.state().On[0]; c.Failing != 0 || c.Tries != 0 || c.Why != 0 || !strings.Contains(s.logs.String(), "notices arrive again") {
		t.Errorf("kept %+v, logs %s", c, s.logs.String())
	}
}

func TestEachChannelIsTriedByItself(t *testing.T) {
	s := newStand(t, notice.Mail, notice.Telegram)
	s.ends[notice.Telegram] = notice.Unreachable
	s.ends[notice.Mail] = notice.SentToSome
	s.happens("device-add", audit.Done)
	if got := s.after(time.Minute); len(got) != 2 || got[0].to == got[1].to {
		t.Fatalf("%+v", got)
	}
	st := s.state()
	if tg, mail := st.On[0], st.On[1]; tg.Channel != notice.Telegram || tg.Failing == 0 || mail.Failing != 0 || mail.ArrivedAs != notice.SentToSome || len(mail.Waiting) != 0 {
		t.Fatalf("%+v", st)
	}
	s.happens("device-add", audit.Done)
	delete(s.ends, notice.Telegram)
	got := s.after(time.Minute)
	slices.SortFunc(got, func(a, b gone) int { return int(a.to) - int(b.to) })
	if len(got) != 2 || got[0].m.Events[0].N != 2 || got[1].m.Events[0].N != 1 {
		t.Errorf("Telegram owes two and mail one: %+v", got)
	}
}

func TestAChannelThatSaidEnoughRests(t *testing.T) {
	s := newStand(t, notice.Telegram)
	s.ends[notice.Telegram] = notice.TooMany
	s.happens("device-add", audit.Done)
	if got := s.after(time.Minute); len(got) != 1 {
		t.Fatal(got)
	}
	if c := s.state().On[0]; c.Failing != 0 || c.Tries != 0 || len(c.Waiting) != 1 {
		t.Errorf("a full hour is no failure: %+v", c)
	}
	none(t, "while it rests", s.after(full-time.Second))
	delete(s.ends, notice.Telegram)
	tells(t, s.after(time.Second), notice.Telegram, notice.Event{Kind: notice.Device, N: 1})
}

// A borte-notice that is not there, though root has notices on, is a failure
// that shows, not a quiet end.
func TestABorteNoticeThatDoesNotAnswerIsAFailure(t *testing.T) {
	s := newStand(t, notice.Telegram)
	s.err = noticeclient.ErrOff
	s.happens("device-add", audit.Done)
	s.after(time.Minute)
	s.after(time.Minute)
	if c := s.state().On[0]; c.Failing == 0 || c.Why != 0 || c.Tries != 2 || len(c.Waiting) != 1 {
		t.Errorf("kept: %+v", c)
	}
	if got := strings.Count(s.logs.String(), "journalctl -u borte-notice"); got != 1 {
		t.Errorf("said %d times: %s", got, s.logs.String())
	}
}

func TestMoreThanANoticeCountsStaysInItsBounds(t *testing.T) {
	s := newStand(t, notice.Telegram)
	for range 120 {
		s.happens("sign-in-closed", audit.Refused)
	}
	tells(t, s.after(time.Minute), notice.Telegram, notice.Event{Kind: notice.AdminClosed, N: notice.MaxTimes})
}

func TestACertificateIsToldAtEachStepAndWhenItEnded(t *testing.T) {
	s := newStand(t, notice.Telegram)
	end := s.now.Add(15*24*time.Hour + time.Minute)
	s.certs = []Certificate{{notice.PlacesCert, end}}
	var said []uint8
	when := map[uint8]time.Duration{}
	for range 24*18 + 1 {
		for _, g := range s.after(time.Hour) {
			if len(g.m.Events) != 1 || g.m.Events[0].Kind != notice.PlacesCert {
				t.Fatalf("%+v", g)
			}
			said = append(said, g.m.Events[0].N)
			when[g.m.Events[0].N] = end.Sub(s.now)
		}
	}
	if !slices.Equal(said, []uint8{14, 7, 3, 1, 0}) {
		t.Fatalf("said %v", said)
	}
	for n, left := range when {
		if by := time.Duration(n) * 24 * time.Hour; left > by || by-left > 2*time.Hour {
			t.Errorf("%d days were told with %v left", n, left)
		}
	}
	// Renewed, it says nothing; another that ends is told of anew.
	s.certs = nil
	none(t, "once it was renewed", s.after(time.Hour))
	s.certs = []Certificate{{notice.PlacesCert, s.now.Add(50 * time.Hour)}}
	none(t, "at once", s.after(time.Hour))
	tells(t, s.after(time.Minute), notice.Telegram, notice.Event{Kind: notice.PlacesCert, N: 2})
	none(t, "at the same step", s.after(time.Hour))
}

// TestACertificateToRenewEarlyIsToldEveryDay: from the day the CA asks, and not
// again once it is renewed.
func TestACertificateToRenewEarlyIsToldEveryDay(t *testing.T) {
	s := newStand(t, notice.Telegram)
	s.certs = []Certificate{{notice.PagesEarly, s.now.Add(60*24*time.Hour + 30*time.Minute)}}
	told := 0
	for hour := range 24 * 5 {
		for _, g := range s.after(time.Hour) {
			if told++; !slices.Equal(g.m.Events, []notice.Event{{Kind: notice.PagesEarly, N: 1}}) {
				t.Fatalf("%+v", g)
			}
		}
		if hour == 2 && told != 1 {
			t.Errorf("told %d times in the first hours", told)
		}
	}
	if told != 5 {
		t.Errorf("told %d times in five days", told)
	}
	s.certs = nil
	none(t, "once it was renewed", s.after(25*time.Hour))
}

// What waited is told as it is by then, not as it was, and not added up.
func TestACertificateThatWaitedIsToldAsItIsNow(t *testing.T) {
	s := newStand(t, notice.Telegram)
	s.ends[notice.Telegram] = notice.Unreachable
	s.certs = []Certificate{{notice.PagesCert, s.now.Add(3*24*time.Hour + 5*time.Hour)}}
	for range 9 {
		s.after(time.Hour)
	}
	delete(s.ends, notice.Telegram)
	m := tells(t, s.after(time.Hour), notice.Telegram, notice.Event{Kind: notice.PagesCert, N: 3})
	if late := s.now.Sub(m.Since); late > 6*time.Hour {
		t.Errorf("three days were left %v ago, it says", late)
	}
}

func TestTheDaysACertificateHasLeft(t *testing.T) {
	const day = 24 * time.Hour
	for _, tt := range []struct {
		left time.Duration
		step int
		days uint8
	}{
		{14*day + time.Second, 0, 0}, {14 * day, 1, 14}, {10*day + 11*time.Hour, 1, 10}, {7*day + time.Second, 1, 7}, {7 * day, 2, 7}, {3 * day, 3, 3},
		{36*time.Hour + time.Second, 3, 2}, {day + time.Second, 3, 1}, {day, 4, 1}, {time.Second, 4, 1}, {0, 5, 0}, {-90 * day, 5, 0},
	} {
		for _, kind := range []notice.Kind{notice.PagesCert, notice.PagesOwnCert, notice.PlacesCert, notice.PlacesOwnCert} {
			if step, days := certStep(kind, tt.left); step != tt.step || days != tt.days {
				t.Errorf("%v left: step %d, %d days; want %d, %d", tt.left, step, days, tt.step, tt.days)
			}
		}
	}
	// A record somebody has to write is asked for two weeks before, one week
	// before, and then every day.
	for _, kind := range []notice.Kind{notice.PagesHand, notice.PlacesHand} {
		var told []uint8
		last := 0
		for left := 20 * day; left >= -2*day; left -= time.Hour {
			if step, days := certStep(kind, left); step > last {
				last, told = step, append(told, days)
			}
		}
		if want := []uint8{14, 7, 6, 5, 4, 3, 2, 1, 0}; !slices.Equal(told, want) {
			t.Errorf("kind %d is told with %v days left, not %v", kind, told, want)
		}
	}
	// One to be renewed weeks before its end is told at once, and then once a day.
	for _, kind := range []notice.Kind{notice.PagesEarly, notice.PlacesEarly} {
		if step, _ := certStep(kind, 106_751*day); step < 1 {
			t.Errorf("kind %d is not told of a certificate of 290 years: step %d", kind, step)
		}
		told, last := 0, 0
		for left := 60 * day; left > 50*day; left -= time.Hour {
			if step, n := certStep(kind, left); step > last {
				last, told = step, told+1
				if n != 1 {
					t.Errorf("kind %d is told with %d", kind, n)
				}
			}
		}
		if told != 11 {
			t.Errorf("kind %d is told %d times in ten days", kind, told)
		}
	}
}

func TestThreeDaysWithoutABackupAreTold(t *testing.T) {
	s := newStand(t, notice.Telegram)
	s.do(func(tx *bolt.Tx) error { return daily.Turn(tx, true, s.now) })
	s.do(func(tx *bolt.Tx) error { return daily.Made(tx, 5, s.now) })
	days := func(n int) (said []uint8) {
		t.Helper()
		for range 24 * n {
			for _, g := range s.after(time.Hour) {
				if len(g.m.Events) != 1 || g.m.Events[0].Kind != notice.NoBackup {
					t.Fatalf("%+v", g)
				}
				said = append(said, g.m.Events[0].N)
			}
		}
		return said
	}
	if got := days(2); len(got) != 0 {
		t.Fatalf("after two days: %v", got)
	}
	if got := days(20); !slices.Equal(got, []uint8{3, 10, 17}) {
		t.Fatalf("after 22 days: %v", got)
	}
	s.do(func(tx *bolt.Tx) error { return daily.Made(tx, 5, s.now) })
	if got := days(2); len(got) != 0 {
		t.Fatalf("after one was made: %v", got)
	}
	if got := days(3); !slices.Equal(got, []uint8{3}) {
		t.Fatalf("three days later: %v", got)
	}
	// A notice says no more than 99 days, however long it was.
	s.do(func(tx *bolt.Tx) error { return daily.Turn(tx, false, s.now) })
	s.do(func(tx *bolt.Tx) error { return daily.Turn(tx, true, s.now.Add(-300*24*time.Hour)) })
	s.do(func(tx *bolt.Tx) error { return daily.Made(tx, 5, s.now.Add(-300*24*time.Hour)) })
	if got := days(1); !slices.Equal(got, []uint8{notice.MaxTimes}) {
		t.Fatalf("after 300 days: %v", got)
	}
	s.do(func(tx *bolt.Tx) error { return daily.Turn(tx, false, s.now) })
	if got := days(20); len(got) != 0 {
		t.Fatalf("with none made every day: %v", got)
	}
}

// A copy of the audit log that does not arrive for a day is told, and every
// seven days from then on; one that arrives again and stops anew is told anew.
func TestADayWithoutTheAuditLogsCopyIsTold(t *testing.T) {
	s := newStand(t, notice.Telegram)
	to := logserver.Server{At: netip.MustParseAddrPort("10.20.1.50:6514"), Name: "logs.example.org", Cert: appcert.Cert{Name: "logs.example.org"}}
	keep := func(on, trial *auditcopy.Copy) {
		t.Helper()
		b, err := json.Marshal(auditcopy.State{On: on, Trial: trial})
		if err != nil {
			t.Fatal(err)
		}
		s.do(func(tx *bolt.Tx) error {
			if err := tx.Bucket(store.Meta).Put([]byte("audit-copy"), b); err != nil {
				return err
			}
			_, err := auditcopy.Read(tx)
			return err
		})
	}
	hours := func(n int) (said []uint8) {
		t.Helper()
		for range n {
			for _, g := range s.after(time.Hour) {
				if len(g.m.Events) != 1 || g.m.Events[0].Kind != notice.NoCopy {
					t.Fatalf("%+v", g)
				}
				said = append(said, g.m.Events[0].N)
			}
		}
		return said
	}
	well := auditcopy.Copy{Server: to.String(), Since: s.now.Unix()}
	fails := well
	keep(&well, nil)
	if got := hours(50); len(got) != 0 {
		t.Fatalf("a copy that arrives: %v", got)
	}
	fails.Failing, fails.Tries, fails.Why = s.now.Unix(), 3, logserver.Unreachable
	keep(&fails, nil)
	if got := hours(23); len(got) != 0 {
		t.Fatalf("within a day: %v", got)
	}
	if got := hours(24*20 - 23); !slices.Equal(got, []uint8{1, 8, 15}) {
		t.Fatalf("in twenty days: %v", got)
	}
	keep(&well, nil)
	if got := hours(50); len(got) != 0 {
		t.Fatalf("once it arrives again: %v", got)
	}
	// One that root named and that never came on fails as one that is on does.
	fails.Failing = s.now.Unix()
	keep(&well, &fails)
	if got := hours(30); !slices.Equal(got, []uint8{1}) {
		t.Fatalf("a new one that stops: %v", got)
	}
	// A notice says no more than 99 days, however long it was.
	fails.Failing = s.now.Add(-300 * 24 * time.Hour).Unix()
	keep(&fails, nil)
	if got := hours(2); !slices.Equal(got, []uint8{notice.MaxTimes}) {
		t.Fatalf("after 300 days: %v", got)
	}
	s.do(func(tx *bolt.Tx) error { return auditcopy.End(tx, s.now) })
	if got := hours(24 * 9); len(got) != 0 {
		t.Fatalf("with the copy off: %v", got)
	}
	// What cannot be read holds nothing up.
	s.do(func(tx *bolt.Tx) error { return tx.Bucket(store.Meta).Put([]byte("audit-copy"), []byte("nonsense")) })
	s.happens("device-add", audit.Done)
	tells(t, s.after(time.Minute), notice.Telegram, notice.Event{Kind: notice.Device, N: 1})
	none(t, "with a state that cannot be read", s.after(time.Hour))
}

// A newer Borte is told once it is known, and every seven days until the gate
// runs it; the next one is told anew. One that is no good news is not told.
func TestANewerBorteIsToldUntilTheGateRunsIt(t *testing.T) {
	s := newStand(t, notice.Telegram)
	knows := func(n newest.State) {
		t.Helper()
		n.By = updates.ReleaseKey
		b, err := json.Marshal(n)
		if err != nil {
			t.Fatal(err)
		}
		s.do(func(tx *bolt.Tx) error {
			if err := tx.Bucket(store.Meta).Put([]byte("updates"), b); err != nil {
				return err
			}
			_, err := newest.Read(tx)
			return err
		})
	}
	days := func(what string, n int, want ...int) {
		t.Helper()
		var said []int
		for h := range 24 * n {
			for _, g := range s.after(time.Hour) {
				if len(g.m.Events) != 1 || g.m.Events[0] != (notice.Event{Kind: notice.Newer, N: 1}) {
					t.Fatalf("%s: %+v", what, g)
				}
				said = append(said, h/24)
			}
		}
		if !slices.Equal(said, want) {
			t.Errorf("%s: told on the days %v, not %v", what, said, want)
		}
	}
	known := func(release string) newest.State {
		return newest.State{Looked: s.now.Unix(), Named: release, Newest: release, Since: s.now.Unix()}
	}
	knows(known("v0.1.0"))
	days("the newest runs here", 9)
	out := known("v0.2.0")
	knows(out)
	days("a newer one", 16, 0, 7, 14)
	s.start()
	days("after a restart", 4)
	out = known("v0.3.0")
	knows(out)
	days("the next one", 2, 0)
	out.Back = s.now.Unix()
	knows(out)
	days("taken back", 8)
	out.Back, out.Unsigned = 0, s.now.Unix()
	knows(out)
	days("a list denyfirst did not sign", 9)
	out.Unsigned, out.Failing = 0, s.now.Unix()
	knows(out)
	days("GitHub silent since", 1, 0)
	s.Running = "v0.3.0"
	days("the gate runs it", 9)
	s.Running = "development"
	days("built from source", 9)

	// First known at a time that is still to come, by a clock put back.
	s.Running = "v0.1.0"
	ahead := known("v0.4.0")
	ahead.Since = s.now.Add(20 * 24 * time.Hour).Unix()
	knows(ahead)
	days("from the future", 9, 0)
	// What cannot be read holds nothing up.
	s.do(func(tx *bolt.Tx) error { return tx.Bucket(store.Meta).Put([]byte("updates"), []byte("nonsense")) })
	s.happens("device-add", audit.Done)
	tells(t, s.after(time.Minute), notice.Telegram, notice.Event{Kind: notice.Device, N: 1})
	none(t, "with a state that cannot be read", s.after(time.Hour))
}

func TestABrokenAuditLogIsToldOnceAndHoldsNothingUp(t *testing.T) {
	s := newStand(t, notice.Telegram)
	s.happens("sign-in", audit.Done)
	s.after(0)
	s.happens("sign-in", audit.Done)
	s.do(func(tx *bolt.Tx) error { // the second record is damaged
		k, _ := tx.Bucket(store.Audit).Cursor().Last()
		return tx.Bucket(store.Audit).Put(bytes.Clone(k), []byte("not a record"))
	})
	s.happens("device-add", audit.Done) // and one comes behind it
	tells(t, s.after(time.Minute), notice.Telegram, notice.Event{Kind: notice.Device, N: 1}, notice.Event{Kind: notice.AuditBroken, N: 1})
	for range 30 {
		none(t, "again", s.after(time.Hour))
	}
}

// What is wrong when root turns a channel on is told then, and to that one
// alone when the other knows it.
func TestANewChannelHearsWhatIsWrongNow(t *testing.T) {
	s := newStand(t, notice.Telegram)
	s.certs = []Certificate{{notice.PagesOwnCert, s.now.Add(5 * 24 * time.Hour)}}
	s.after(time.Minute)
	tells(t, s.after(time.Minute), notice.Telegram, notice.Event{Kind: notice.PagesOwnCert, N: 5})
	s.now = s.now.Add(time.Second)
	s.do(func(tx *bolt.Tx) error { return TurnOn(tx, notice.Mail, called(notice.Mail), s.now) })
	none(t, "at once", s.after(0))
	tells(t, s.after(time.Minute), notice.Mail, notice.Event{Kind: notice.PagesOwnCert, N: 5})
}

func TestAGateWithoutNoticesTellsNobody(t *testing.T) {
	s := newStand(t)
	s.certs = []Certificate{{notice.PagesCert, s.now}}
	s.happens("device-add", audit.Done)
	for range 5 * 60 {
		none(t, "with notices off", s.after(time.Minute))
	}
	if st := s.state(); s.asked != 5 || !reflect.DeepEqual(st, State{}) || s.logs.Len() != 0 {
		t.Errorf("asked %d times, kept %+v, logs %s", s.asked, st, s.logs.String())
	}
}

// Root's command could not tell borted that it turned a channel on, so
// borted hears it from borte-notice.
func TestAChannelBortedWasNotToldOfIsFound(t *testing.T) {
	s := newStand(t, notice.Telegram)
	s.on, s.onErr = map[notice.Channel]string{notice.Telegram: "another name", notice.Mail: called(notice.Mail)}, nil
	s.after(time.Minute)
	st := s.state()
	if len(st.On) != 2 || st.On[0].To != called(notice.Telegram) || st.On[1].Channel != notice.Mail || st.On[1].To != called(notice.Mail) || st.On[1].Since != s.now.Unix() {
		t.Fatalf("%+v", st)
	}
	s.happens("device-add", audit.Done)
	if got := s.after(time.Minute); len(got) != 2 {
		t.Errorf("%+v", got)
	}
	s.on, s.onErr = nil, errors.New("no answer")
	s.after(time.Hour)
	if len(s.state().On) != 2 || !strings.Contains(s.logs.String(), "does not say which channels are on") {
		t.Errorf("%+v, %s", s.state(), s.logs.String())
	}
}

func TestRootTurnsAChannelOffAndOn(t *testing.T) {
	s := newStand(t, notice.Telegram)
	since := s.now.Unix()
	s.ends[notice.Telegram] = notice.SignInRefused
	s.happens("device-add", audit.Done)
	for range 20 {
		s.after(time.Hour)
	}
	// With a new token what waited goes out at once.
	delete(s.ends, notice.Telegram)
	s.now = s.now.Add(time.Minute)
	s.do(func(tx *bolt.Tx) error { return TurnOn(tx, notice.Telegram, "Another chat", s.now) })
	if c := s.state().On[0]; c.Failing != 0 || c.Tries != 0 || c.To != "Another chat" || c.Since != since {
		t.Errorf("%+v", c)
	}
	tells(t, s.after(0), notice.Telegram, notice.Event{Kind: notice.Device, N: 1})

	// Off, it forgets what waited, also while a notice is on its way.
	off := func() {
		s.do(func(tx *bolt.Tx) error {
			was, err := TurnOff(tx, notice.Telegram)
			if !was {
				t.Error("it was on")
			}
			return err
		})
	}
	s.happens("device-add", audit.Done)
	s.during = off
	if got := s.after(time.Minute); len(got) != 1 {
		t.Fatal(got)
	}
	s.during = nil
	if st := s.state(); len(st.On) != 0 {
		t.Fatalf("back on: %+v", st)
	}

	// Off and on again while one is on its way, it is a channel that has
	// told nothing yet, however that try ends.
	on := func() {
		s.do(func(tx *bolt.Tx) error { return TurnOn(tx, notice.Telegram, "Another chat", s.now) })
	}
	for _, r := range []notice.Result{notice.Sent, notice.SignInRefused} {
		on()
		s.happens("device-add", audit.Done)
		s.ends[notice.Telegram], s.during = r, func() { off(); on() }
		if got := s.after(time.Minute); len(got) != 1 {
			t.Fatal(got)
		}
		s.during = nil
		if c := s.state().On[0]; c.Arrived != 0 || c.Failing != 0 || c.Tries != 0 || c.Next != 0 {
			t.Errorf("a new channel after %v: %+v", r, c)
		}
		off()
	}
	delete(s.ends, notice.Telegram)
	s.happens("device-add", audit.Done)
	none(t, "once it is off", s.after(time.Hour))
	s.do(func(tx *bolt.Tx) error {
		if was, err := TurnOff(tx, notice.Telegram); was || err != nil {
			t.Errorf("turned off twice: %v, %v", was, err)
		}
		return nil
	})
}

func TestARestoredGateTellsNobodyYet(t *testing.T) {
	s := newStand(t, notice.Telegram, notice.Mail)
	s.happens("device-add", audit.Done)
	s.after(0)
	s.do(func(tx *bolt.Tx) error {
		was, err := Restored(tx)
		if !slices.Equal(was, []notice.Channel{notice.Telegram, notice.Mail}) {
			t.Errorf("were on: %v", was)
		}
		return err
	})
	none(t, "after a restore", s.after(time.Hour))
	s.do(func(tx *bolt.Tx) error {
		was, err := Restored(tx)
		if len(was) != 0 {
			t.Errorf("were on: %v", was)
		}
		return err
	})
}

// When the store does not take how a notice went, the same one does not go
// out again and again.
func TestANoticeThatCannotBeKeptGoesOutOnceAnHour(t *testing.T) {
	s := newStand(t, notice.Telegram)
	s.ends[notice.Telegram] = 200 // no result there is: the state is refused
	s.happens("device-add", audit.Done)
	if got := s.after(time.Minute); len(got) != 1 {
		t.Fatal(got)
	}
	for range 59 {
		none(t, "within the hour", s.after(time.Minute))
	}
	delete(s.ends, notice.Telegram)
	tells(t, s.after(time.Minute), notice.Telegram, notice.Event{Kind: notice.Device, N: 1})
}

// A clock that ran ahead and was put right holds nothing up for long.
func TestAClockPutBackHoldsNothingUp(t *testing.T) {
	s := newStand(t, notice.Telegram)
	s.ends[notice.Telegram] = notice.Unreachable
	s.now = t0.AddDate(3, 0, 0)
	s.happens("device-add", audit.Done)
	s.after(time.Minute)
	s.now = t0
	delete(s.ends, notice.Telegram)
	m := tells(t, s.after(time.Minute), notice.Telegram, notice.Event{Kind: notice.Device, N: 1})
	if m.Since.After(s.now) {
		t.Errorf("it happened at %v, and it is %v", m.Since, s.now)
	}
	// Also when it was put back by less than a try waits.
	s.now = s.now.Add(30 * time.Minute)
	s.happens("device-add", audit.Done)
	s.now = s.now.Add(-30 * time.Minute)
	none(t, "at once", s.after(0))
	tells(t, s.after(time.Minute), notice.Telegram, notice.Event{Kind: notice.Device, N: 1})
	// And a channel that came on in the future is not a new one each time.
	s.do(func(tx *bolt.Tx) error { return TurnOn(tx, notice.Mail, "it@example.org", s.now.AddDate(9, 0, 0)) })
	asked := s.asked
	for range 5 {
		s.after(time.Second)
	}
	if s.asked != asked {
		t.Errorf("the gate was looked at %d times in five seconds", s.asked-asked)
	}
}

func TestAStateOutOfShapeIsRefusedAndBegunAnew(t *testing.T) {
	good := `{"mark":3,"on":[{"channel":1,"to":"IT on call","since":5,"waiting":[{"kind":6,"n":2,"at":5,"kept":5}],"next":9,"last":[{"Kind":1,"N":1}]}]}`
	s := newStand(t)
	put := func(v string) error {
		s.do(func(tx *bolt.Tx) error { return tx.Bucket(store.Meta).Put(key, []byte(v)) })
		return s.Store.View(func(tx *bolt.Tx) error { _, err := Read(tx); return err })
	}
	if err := put(good); err != nil {
		t.Fatalf("a good one: %v", err)
	}
	for _, swap := range [][2]string{
		{`"mark":3`, `"mark":-3`}, {`"mark":3`, `"seen":3`}, {`"channel":1`, `"channel":3`}, {`"to":"IT on call"`, `"to":""`},
		{`"to":"IT on call"`, `"to":"IT\non call"`}, {`"since":5`, `"since":-5`}, {`"kind":6`, `"kind":10`}, {`"n":2`, `"n":0`}, {`"at":5`, `"at":-5`},
		{`"kept":5`, `"kept":-5`}, {`"next":9`, `"next":-9`}, {`"next":9`, `"next":9,"why":99`}, {`"next":9`, `"next":9,"tries":-1`},
		{`"next":9`, `"next":9,"failing":-1`}, {`"next":9`, `"next":9,"arrived":-1`}, {`"next":9`, `"next":9,"arrived_as":3`},
		{`{"kind":6,"n":2,"at":5,"kept":5}`, `{"kind":6,"n":2,"at":5,"kept":5},{"kind":6,"n":2,"at":5,"kept":5}`}, {`"Kind":1`, `"Kind":99`},
		{`"last":[{"Kind":1,"N":1}]}`, `"last":[{"Kind":1,"N":1}]},{"channel":1,"to":"Twice","since":5}`}, {`{"mark"`, `["mark"`},
	} {
		if bad := strings.Replace(good, swap[0], swap[1], 1); bad == good || !errors.Is(put(bad), ErrState) {
			t.Errorf("taken: %s", bad)
		}
	}
	// It is begun anew, and borte-notice says again what is on.
	s.happens("everyone-out", audit.Done)
	none(t, "from a state that cannot be read", s.after(time.Second))
	s.on, s.onErr = map[notice.Channel]string{notice.Mail: called(notice.Mail)}, nil
	none(t, "of what was before", s.after(time.Hour))
	s.happens("device-add", audit.Done)
	tells(t, s.after(time.Minute), notice.Mail, notice.Event{Kind: notice.Device, N: 1})
}

// Run tells what happens without being asked, and ends with its context.
func TestRunTellsWhatHappens(t *testing.T) {
	s := newStand(t, notice.Telegram)
	s.Now = time.Now
	s.do(func(tx *bolt.Tx) error { return TurnOn(tx, notice.Telegram, called(notice.Telegram), time.Now()) })
	came := make(chan struct{}, 1)
	s.during = func() { came <- struct{}{} }
	ctx, stop := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); s.Run(ctx) }()
	time.Sleep(200 * time.Millisecond) // it waits by now
	s.do(func(tx *bolt.Tx) error {     // something of five minutes ago is due at once
		_, err := audit.Append(tx, audit.Record{Time: time.Now().Add(-5 * time.Minute).Unix(), Actor: "root", Action: "device-found", Outcome: audit.Done, Say: "Found."})
		return err
	})
	select {
	case <-came:
	case <-time.After(20 * time.Second):
		t.Error("nothing was told")
	}
	stop()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Error("it runs on")
	}
}

// What the gate's page says of the end of the tries is when they end: the last
// of what waits is given up then, and nothing a second before.
func TestWhenTheLastOfWhatWaitsIsGivenUp(t *testing.T) {
	c := Channel{Channel: notice.Mail, To: "it@example.org", Waiting: []Waiting{
		{Kind: notice.Admin, N: 1, At: 1, Kept: 2000}, {Kind: notice.Device, N: 1, At: 1, Kept: 9000}, {Kind: notice.EveryoneOut, N: 1, At: 1, Kept: 3000}}}
	end := c.GivesUp()
	if want := time.Unix(9000, 0).Add(giveUp); !end.Equal(want) {
		t.Fatalf("%v, not %v", end, want)
	}
	if gone := c.ended(notice.Unreachable, end.Add(-time.Second)); gone != 2 || !c.GivesUp().Equal(end) {
		t.Errorf("a second before: %d gone, %+v", gone, c)
	}
	if gone := c.ended(notice.Unreachable, end); gone != 1 || len(c.Waiting) != 0 || !c.GivesUp().IsZero() {
		t.Errorf("at the end: %d gone, %+v", gone, c)
	}
}
