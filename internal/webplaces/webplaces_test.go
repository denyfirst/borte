package webplaces

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/appcert"
	"github.com/denyfirst/borte/internal/audit"
	"github.com/denyfirst/borte/internal/ceiling"
	"github.com/denyfirst/borte/internal/places"
	"github.com/denyfirst/borte/internal/proxywire"
	"github.com/denyfirst/borte/internal/store"
	"github.com/denyfirst/borte/internal/store/storetest"
)

var (
	held  = appcert.Cert{SHA256: [32]byte{0x3a, 0xf1}, For: "wiki.lab", By: "wiki.lab", Until: 1_900_000_000}
	other = appcert.Cert{SHA256: [32]byte{0x5e}, For: "wiki.lab", By: "wiki.lab", Until: 1_900_000_000}
)

// fakeProxy answers as borte-proxy does: it takes a table only when it is
// newer than the one it serves, and holds a wait until there is news.
type fakeProxy struct {
	mu     sync.Mutex
	served uint64
	table  []proxywire.Place
	stops  []proxywire.Stop
	woken  chan struct{}
	down   error         // when set, nothing is answered
	lie    func() uint64 // when set, every answer comes at once and says this table is served
	sent   []uint64      // each table's version, in order
	waits  int           // how many waits were asked
}

func (f *fakeProxy) set(change func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	change()
	if f.woken != nil {
		close(f.woken)
	}
	f.woken = nil
}

func (f *fakeProxy) Table(_ context.Context, v uint64, table []proxywire.Place) (served uint64, err error) {
	if v == 0 || !proxywire.ValidTable(table) {
		return 0, proxywire.ErrMalformed
	}
	f.set(func() {
		f.sent = append(f.sent, v)
		switch {
		case f.down != nil:
			err = f.down
		case f.lie != nil:
			served = f.lie()
		default:
			if v > f.served {
				f.served, f.table = v, slices.Clone(table)
			}
			served = f.served
		}
	})
	return served, err
}

func (f *fakeProxy) Wait(ctx context.Context, have uint64) (uint64, []proxywire.Stop, error) {
	f.mu.Lock()
	f.waits++
	f.mu.Unlock()
	for end := time.After(proxywire.WaitFor); ; {
		f.mu.Lock()
		if f.down != nil {
			defer f.mu.Unlock()
			return 0, nil, f.down
		}
		if f.lie != nil {
			defer f.mu.Unlock()
			return f.lie(), nil, nil
		}
		if f.served != have || len(f.stops) > 0 {
			defer f.mu.Unlock()
			stops := f.stops
			f.stops = nil
			return f.served, stops, nil
		}
		if f.woken == nil {
			f.woken = make(chan struct{})
		}
		woken := f.woken
		f.mu.Unlock()
		select {
		case <-woken:
		case <-end:
			return have, nil, nil
		case <-ctx.Done():
			return 0, nil, ctx.Err()
		}
	}
}

func (f *fakeProxy) now() (served uint64, table []proxywire.Place, sent []uint64, waits int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.served, slices.Clone(f.table), slices.Clone(f.sent), f.waits
}

// lab is a Keeper at work on a store of its own, in a synctest bubble.
type lab struct {
	t       *testing.T
	db      *store.Store
	proxy   *fakeProxy
	keeper  *Keeper
	mu      sync.Mutex
	wakes   int
	rounds  int
	stopped []string // what Stop was asked to keep: the ID and what the app showed
	refuse  error    // what Stop returns, when set
	logs    bytes.Buffer
}

// start opens a store in the bubble and runs a Keeper until the test ends.
// prepare changes the store before.
func start(t *testing.T, proxy *fakeProxy, prepare func(l *lab)) *lab {
	t.Helper()
	db, err := store.Open(storetest.Dir(t))
	if err != nil {
		t.Fatal(err)
	}
	l := &lab{t: t, db: db, proxy: proxy}
	if prepare != nil {
		prepare(l)
	}
	l.keeper = &Keeper{
		Store: db, Proxy: proxy, Log: slog.New(slog.NewTextHandler(&l.logs, nil)),
		Wake:     func() { l.mu.Lock(); l.wakes++; l.mu.Unlock() },
		Answered: func(context.Context) { l.mu.Lock(); l.rounds++; l.mu.Unlock() },
		Stop: func(id string, shown appcert.Cert) error {
			l.mu.Lock()
			l.stopped = append(l.stopped, id+" "+shown.ID())
			refuse := l.refuse
			l.mu.Unlock()
			if refuse != nil {
				return refuse
			}
			return db.Update(func(tx *bolt.Tx) error { _, _, err := places.Stop(tx, id, shown, time.Now()); return err })
		},
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); l.keeper.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		<-done
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	})
	synctest.Wait()
	return l
}

func (l *lab) add(name, label, app string, cert appcert.Cert) places.Place {
	l.t.Helper()
	c, err := ceiling.Parse([]byte("borte-ceiling v1\nallow 10.20.0.0/16 tcp 1-65535\n"))
	if err != nil {
		l.t.Fatal(err)
	}
	at, err := places.ParseApp(app)
	if err != nil {
		l.t.Fatal(err)
	}
	w := places.Web{Label: label, App: at}
	if at.TLS {
		w.Cert, w.Trusted = cert, 1_800_000_000
	}
	var p places.Place
	if err := l.db.Update(func(tx *bolt.Tx) error {
		p, err = places.AddWeb(tx, c, name, w, "i-doc", time.Now())
		return err
	}); err != nil {
		l.t.Fatal(err)
	}
	return p
}

func (l *lab) woken() int { l.mu.Lock(); defer l.mu.Unlock(); return l.wakes }

func (l *lab) asked() []string { l.mu.Lock(); defer l.mu.Unlock(); return slices.Clone(l.stopped) }

// settle lets borted answer whatever just changed: its pace, and no more.
func settle() {
	time.Sleep(pace)
	synctest.Wait()
}

// TestBorteProxyHasTheTableTheStoreKeeps: every change to the web places
// reaches borte-proxy, each place in every field, and nothing else does.
func TestBorteProxyHasTheTableTheStoreKeeps(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := start(t, &fakeProxy{}, nil)
		if served, table, sent, _ := l.proxy.now(); served != 1 || len(table) != 0 || len(sent) != 1 {
			t.Fatalf("at start: table %d of %v, sent %v; want an empty one", served, table, sent)
		}
		if l.woken() != 0 {
			t.Error("the certificate was looked at with no web place")
		}

		wiki := l.add("Wiki", "wiki", "https://10.20.5.10:8443", held)
		settle()
		want := []proxywire.Place{{Number: places.Number(wiki.ID), Label: "wiki", Name: "Wiki", Icon: "i-doc",
			App: netip.MustParseAddrPort("10.20.5.10:8443"), TLS: true, Cert: held}}
		if served, table, _, _ := l.proxy.now(); served != 2 || !slices.Equal(table, want) {
			t.Fatalf("after the first web place: table %d of %+v", served, table)
		}
		if l.woken() != 1 {
			t.Errorf("the first web place had the certificate looked at %d times, not once", l.woken())
		}

		git := l.add("Git", "git", "http://10.20.5.11", appcert.Cert{})
		settle()
		want = append(want, proxywire.Place{Number: places.Number(git.ID), Label: "git", Name: "Git", Icon: "i-doc",
			App: netip.MustParseAddrPort("10.20.5.11:80")})
		slices.SortFunc(want, func(a, b proxywire.Place) int { return cmp.Compare(a.Number, b.Number) })
		if served, table, _, _ := l.proxy.now(); served != 3 || !slices.Equal(table, want) {
			t.Fatalf("after the second: table %d of %+v", served, table)
		}
		if l.woken() != 1 {
			t.Error("a second web place had the certificate looked at again")
		}

		// A change that is no web place's, and time alone, send nothing.
		if err := l.db.Update(func(tx *bolt.Tx) error {
			_, err := audit.Append(tx, audit.Record{Time: time.Now().Unix(), Actor: "Borte", Action: "certificate", Outcome: audit.Done, Say: "Nothing of a web place."})
			return err
		}); err != nil {
			t.Fatal(err)
		}
		time.Sleep(10 * time.Minute)
		synctest.Wait()
		if _, _, sent, _ := l.proxy.now(); len(sent) != 3 {
			t.Errorf("with nothing new, tables %v were sent", sent)
		}
		l.mu.Lock()
		rounds := l.rounds
		l.mu.Unlock()
		if rounds < 20 {
			t.Errorf("borte-proxy's certificate was read %d times in ten minutes; want one each half minute", rounds)
		}

		// A stopped place goes as stopped, and a removed one goes.
		if err := l.db.Update(func(tx *bolt.Tx) error {
			if _, _, err := places.Stop(tx, wiki.ID, other, time.Now()); err != nil {
				return err
			}
			_, err := places.Remove(tx, git.ID)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		settle()
		want = slices.DeleteFunc(want, func(p proxywire.Place) bool { return p.Label == "git" })
		want[0].Stopped = true
		if served, table, _, _ := l.proxy.now(); served != 4 || !slices.Equal(table, want) {
			t.Fatalf("after a stop and a removal: table %d of %+v", served, table)
		}
		if err := l.db.Update(func(tx *bolt.Tx) error { _, err := places.Remove(tx, wiki.ID); return err }); err != nil {
			t.Fatal(err)
		}
		settle()
		if served, table, _, _ := l.proxy.now(); served != 5 || len(table) != 0 {
			t.Errorf("after the last web place went: table %d of %+v", served, table)
		}
	})
}

// TestEveryTableTheStoreKeepsIsOneBorteProxyTakes: however many web places
// there are, and whatever order they were added in.
func TestEveryTableTheStoreKeepsIsOneBorteProxyTakes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := start(t, &fakeProxy{}, func(l *lab) {
			for i := range places.MaxPlaces {
				l.add(fmt.Sprintf("App %d", i), fmt.Sprintf("app-%d", i), fmt.Sprintf("https://10.20.6.%d", i%250+1), held)
			}
		})
		if served, table, _, _ := l.proxy.now(); served != 1 || len(table) != places.MaxPlaces || !proxywire.ValidTable(table) {
			t.Errorf("of %d web places, borte-proxy has %d in table %d", places.MaxPlaces, len(table), served)
		}
	})
}

// TestARestartOnEitherSideSendsTheTableAgain: borte-proxy forgets its table
// when it restarts, and borted its numbers.
func TestARestartOnEitherSideSendsTheTableAgain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		// borted starts beside a borte-proxy that serves an older borted's
		// table 7, with a place that is gone.
		gone := proxywire.Place{Number: 9, Label: "old", Name: "Old", Icon: "i-doc", App: netip.MustParseAddrPort("10.20.5.9:80")}
		proxy := &fakeProxy{served: 7, table: []proxywire.Place{gone}}
		l := start(t, proxy, func(l *lab) { l.add("Wiki", "wiki", "http://10.20.5.10", appcert.Cert{}) })
		settle()
		settle()
		served, table, _, _ := proxy.now()
		if served <= 7 || len(table) != 1 || table[0].Label != "wiki" {
			t.Fatalf("beside an older table: table %d of %+v", served, table)
		}
		woken := l.woken()

		// borte-proxy restarts: it is silent for a while, then has none.
		proxy.set(func() { proxy.down = errors.New("connection reset") })
		time.Sleep(10 * time.Second)
		synctest.Wait()
		if l.woken() != woken+1 {
			t.Errorf("a silent borte-proxy had the certificate looked at %d times, not once", l.woken()-woken)
		}
		proxy.set(func() { proxy.down, proxy.served, proxy.table = nil, 0, nil })
		time.Sleep(retryMost)
		synctest.Wait()
		if after, table, _, _ := proxy.now(); after <= served || len(table) != 1 || table[0].Label != "wiki" {
			t.Fatalf("after borte-proxy restarted: table %d of %+v", after, table)
		}
		if l.woken() != woken+2 {
			t.Errorf("borte-proxy came back, and the certificate was looked at %d times, not twice", l.woken()-woken)
		}
	})
}

// TestAStopIsKeptAndSentBack: a place borte-proxy stopped is kept as
// stopped, with what its app showed, and the next table says so. One the
// store did not take is kept later; one for no place kept is none.
func TestAStopIsKeptAndSentBack(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := start(t, &fakeProxy{}, nil)
		wiki := l.add("Wiki", "wiki", "https://10.20.5.10", held)
		settle()
		l.proxy.set(func() {
			l.proxy.stops = []proxywire.Stop{{Number: places.Number(wiki.ID), Shown: other}, {Number: 1, Shown: other}}
		})
		settle()
		settle()
		if got := l.asked(); !slices.Equal(got, []string{wiki.ID + " " + other.ID()}) {
			t.Fatalf("kept %q", got)
		}
		if _, table, _, _ := l.proxy.now(); len(table) != 1 || !table[0].Stopped {
			t.Errorf("after the stop, borte-proxy has %+v", table)
		}

		// The store fails for a while: the stop is not lost.
		git := l.add("Git", "git", "https://10.20.5.11", held)
		settle()
		l.mu.Lock()
		l.refuse, l.stopped = errors.New("no space left on device"), nil
		l.mu.Unlock()
		l.proxy.set(func() { l.proxy.stops = []proxywire.Stop{{Number: places.Number(git.ID), Shown: other}} })
		time.Sleep(2 * time.Minute)
		synctest.Wait()
		if n := len(l.asked()); n < 3 || n > 6 {
			t.Errorf("a stop the store refused was tried %d times in two minutes; want one each half minute", n)
		}
		l.mu.Lock()
		l.refuse = nil
		l.mu.Unlock()
		time.Sleep(proxywire.WaitFor + 2*pace)
		synctest.Wait()
		if _, table, _, _ := l.proxy.now(); len(table) != 2 || !table[0].Stopped || !table[1].Stopped {
			t.Errorf("after the store took the stop, borte-proxy has %+v", table)
		}

		// A stop no certificate explains is said once, not tried for ever.
		l.mu.Lock()
		l.refuse, l.stopped = places.ErrCert, nil
		l.mu.Unlock()
		l.proxy.set(func() { l.proxy.stops = []proxywire.Stop{{Number: places.Number(git.ID), Shown: other}} })
		time.Sleep(5 * time.Minute)
		synctest.Wait()
		if n := len(l.asked()); n != 1 {
			t.Errorf("a stop that cannot be was tried %d times", n)
		}
	})
}

// TestABorteProxyThatLiesCannotKeepBortedBusy: whatever it answers, and
// however fast, borted asks it no more than once a second of each kind.
func TestABorteProxyThatLiesCannotKeepBortedBusy(t *testing.T) {
	n := uint64(0)
	for name, lie := range map[string]func() uint64{
		"another table each time": func() uint64 { n += 2; return n },
		"none, ever":              func() uint64 { return 0 },
		"the last there can be":   func() uint64 { return math.MaxUint64 },
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				l := start(t, &fakeProxy{lie: lie}, func(l *lab) { l.add("Wiki", "wiki", "http://10.20.5.10", appcert.Cert{}) })
				time.Sleep(time.Minute)
				synctest.Wait()
				if _, _, sent, waits := l.proxy.now(); len(sent) > 61 || waits > 61 || waits < 50 {
					t.Errorf("in a minute borted sent %d tables and asked %d times for news", len(sent), waits)
				}
			})
		})
	}
}

// TestASilentBorteProxyIsAskedLessOften: borted keeps asking one that does
// not answer, at most every half a minute in the end, and says so once.
func TestASilentBorteProxyIsAskedLessOften(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := start(t, &fakeProxy{down: errors.New("connection refused")}, nil)
		time.Sleep(10 * time.Minute)
		synctest.Wait()
		if _, _, sent, waits := l.proxy.now(); waits < 20 || waits > 26 || len(sent) < 20 || len(sent) > 26 {
			t.Errorf("in ten minutes borted sent %d tables and asked %d times for news; want about one of each in half a minute", len(sent), waits)
		}
		said := l.logs.String()
		if strings.Count(said, "borte-proxy does not answer") != 1 || strings.Count(said, "did not take the web places") != 1 {
			t.Errorf("borted said:\n%s", said)
		}

		// Once it answered, the next silence starts from the shortest wait.
		l.proxy.set(func() { l.proxy.down = nil })
		time.Sleep(retryMost + proxywire.WaitFor)
		synctest.Wait()
		_, _, sentBefore, waitsBefore := l.proxy.now()
		l.proxy.set(func() { l.proxy.down = errors.New("connection refused") })
		l.add("Wiki", "wiki", "http://10.20.5.10", appcert.Cert{})
		time.Sleep(8 * time.Second)
		synctest.Wait()
		if _, _, sent, waits := l.proxy.now(); len(sent)-len(sentBefore) < 3 || waits-waitsBefore < 3 {
			t.Errorf("eight seconds into the next silence, borted sent %d tables and asked %d times for news", len(sent)-len(sentBefore), waits-waitsBefore)
		}
	})
}
