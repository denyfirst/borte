package window

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/audit"
	"github.com/denyfirst/borte/internal/ceiling"
	"github.com/denyfirst/borte/internal/netwire"
	"github.com/denyfirst/borte/internal/people"
	"github.com/denyfirst/borte/internal/places"
	"github.com/denyfirst/borte/internal/store"
	"github.com/denyfirst/borte/internal/store/storetest"
)

var now = time.Date(2027, 3, 1, 9, 0, 0, 0, time.UTC)

const labCeiling = "borte-ceiling v1\nallow 10.20.0.0/16 tcp 22,443,445\n"

// netd stands in for borte-netd: it records each request and answers as
// answer says, OK by default.
type netd struct {
	mu     sync.Mutex
	asked  []netwire.Request
	answer func(netwire.Request) (netwire.Status, error)
}

func (n *netd) Ask(_ context.Context, req netwire.Request) (netwire.Reply, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.asked = append(n.asked, req)
	if n.answer != nil {
		status, err := n.answer(req)
		return netwire.Reply{Status: status}, err
	}
	return netwire.Reply{Status: netwire.OK}, nil
}

// took returns the requests asked since the last call, and forgets them.
func (n *netd) took() []netwire.Request {
	n.mu.Lock()
	defer n.mu.Unlock()
	out := n.asked
	n.asked = nil
	return out
}

// lab is Rauf with a laptop and a phone, Nigar with a phone, and a device
// no one holds. Rauf is in Finance, which keeps Files open and asks a code
// for Git, with a four-hour window, and in Ops, which asks a code for Web
// with a ten-hour one. Nigar is in Wiki, which keeps its one place open.
type lab struct {
	t                  *testing.T
	s                  *store.Store
	netd               *netd
	w                  *Windows
	log                *strings.Builder
	rauf, nigar        people.Person
	laptop, phone, her people.Device
	free               people.Device
	finance            people.Group
	leyla              Who
}

func newLab(t *testing.T) *lab {
	t.Helper()
	s, err := store.Open(storetest.Dir(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	c, err := ceiling.Parse([]byte(labCeiling))
	if err != nil {
		t.Fatal(err)
	}
	l := &lab{t: t, s: s, netd: &netd{}, log: &strings.Builder{}, leyla: Who{Name: "Leyla", From: netip.MustParseAddr("10.77.0.2")}}
	l.w = &Windows{Store: s, Ceiling: c, Netd: l.netd, Now: func() time.Time { return now }, Log: slog.New(slog.NewTextHandler(l.log, nil))}
	l.update(func(tx *bolt.Tx) error {
		ids := map[string]string{}
		for name, typed := range map[string]string{"Git": "10.20.1.0/24:22", "Web": "10.20.1.0/24:443", "Files": "10.20.2.5:445", "Wiki": "10.20.3.0/24:443"} {
			w, err := places.ParseWhere(typed)
			if err != nil {
				return err
			}
			p, err := places.Add(tx, c, name, w, places.Guess(w), now)
			if err != nil {
				return err
			}
			ids[name] = p.ID
		}
		if l.finance, err = people.AddGroup(tx, people.Opening{Name: "Finance", Places: []string{ids["Git"], ids["Files"]},
			AlwaysOpen: []string{ids["Files"]}, Window: 4 * time.Hour}, now); err != nil {
			return err
		}
		ops, err := people.AddGroup(tx, people.Opening{Name: "Ops", Places: []string{ids["Web"]}, AlwaysOpen: []string{}, Window: 10 * time.Hour}, now)
		if err != nil {
			return err
		}
		wiki, err := people.AddGroup(tx, people.Opening{Name: "Wiki", Places: []string{ids["Wiki"]}, AlwaysOpen: []string{ids["Wiki"]}, Window: time.Hour}, now)
		if err != nil {
			return err
		}
		if l.rauf, err = people.Add(tx, people.Details{Name: "Rauf", Groups: []string{l.finance.ID, ops.ID}}, now); err != nil {
			return err
		}
		if l.nigar, err = people.Add(tx, people.Details{Name: "Nigar", Groups: []string{wiki.ID}}, now); err != nil {
			return err
		}
		var seen []people.Seen
		for k := byte(1); k <= 4; k++ {
			seen = append(seen, people.Seen{Key: [32]byte{k, 1}, Addr: netip.AddrFrom4([4]byte{10, 77, 0, 10 + k})})
		}
		if _, _, _, err := people.Adopt(tx, seen, now); err != nil {
			return err
		}
		all, err := people.Devices(tx)
		if err != nil {
			return err
		}
		if _, l.laptop, err = people.Assign(tx, all[0].ID, l.rauf.ID, "Laptop"); err != nil {
			return err
		}
		if _, l.phone, err = people.Assign(tx, all[1].ID, l.rauf.ID, "Phone"); err != nil {
			return err
		}
		if _, l.her, err = people.Assign(tx, all[2].ID, l.nigar.ID, "Phone"); err != nil {
			return err
		}
		l.free = all[3]
		return nil
	})
	return l
}

func (l *lab) update(f func(tx *bolt.Tx) error) {
	l.t.Helper()
	if err := l.s.Update(f); err != nil {
		l.t.Fatal(err)
	}
}

// records returns the audit log, newest first.
func (l *lab) records() []audit.Record {
	l.t.Helper()
	var out []audit.Record
	if err := l.s.View(func(tx *bolt.Tx) error { var err error; out, err = audit.Newest(tx, 0, 100); return err }); err != nil {
		l.t.Fatal(err)
	}
	return out
}

// TestOpenUnlocksForTheShortestWindowAndRecordsIt: the window is Finance's
// four hours, the shortest among Rauf's groups that give him a place needing
// a code; it ends no later than his own end or his device's; borte-netd is
// asked with the device's key and address; the audit log says who unlocked
// which device, how, and until when.
func TestOpenUnlocksForTheShortestWindowAndRecordsIt(t *testing.T) {
	l := newLab(t)
	until, err := l.w.Open(context.Background(), l.laptop.ID, l.leyla, "signing in", nil)
	if err != nil || !until.Equal(now.Add(4*time.Hour)) {
		t.Fatalf("Open: %v, %v", until, err)
	}
	got := l.netd.took()
	want := netwire.Request{Verb: netwire.Unlock, Key: l.laptop.Key, Addr: l.laptop.Addr, Until: now.Add(4 * time.Hour).Unix()}
	if len(got) != 1 || got[0].Verb != want.Verb || got[0].Key != want.Key || got[0].Addr != want.Addr || got[0].Until != want.Until {
		t.Fatalf("asked %+v, want %+v", got, want)
	}
	r := l.records()
	if len(r) != 1 || r[0].Action != "unlock" || r[0].Actor != "Leyla" || r[0].Device != l.leyla.From || r[0].Outcome != audit.Done ||
		r[0].Say != "Leyla unlocked Laptop (10.77.0.11, Rauf's) by signing in, until 1 Mar 2027 13:00 UTC." {
		t.Fatalf("%+v", r)
	}

	// Rauf's access ends in an hour: the window ends with it.
	l.update(func(tx *bolt.Tx) error {
		_, _, err := people.Change(tx, l.rauf.ID, people.Details{Name: "Rauf", Groups: l.rauf.Groups, Until: now.Add(time.Hour).Unix()}, now)
		return err
	})
	if until, err := l.w.Open(context.Background(), l.phone.ID, l.leyla, "a code", nil); err != nil || !until.Equal(now.Add(time.Hour)) {
		t.Fatalf("Open with the person's end: %v, %v", until, err)
	}
	if got := l.netd.took(); len(got) != 1 || got[0].Until != now.Add(time.Hour).Unix() || got[0].Addr != l.phone.Addr {
		t.Fatalf("%+v", got)
	}
}

// TestOpenAsksNothingForADeviceWithNothingToUnlock: a device no one holds,
// one whose places are all open, and one Borte does not keep are refused
// before borte-netd is asked or anything is recorded.
func TestOpenAsksNothingForADeviceWithNothingToUnlock(t *testing.T) {
	l := newLab(t)
	for name, c := range map[string]struct {
		device string
		want   error
	}{
		"no one holds it":        {l.free.ID, ErrNothing},
		"every place is open":    {l.her.ID, ErrNothing},
		"Borte does not keep it": {strings.Repeat("c", 32), ErrNoDevice},
		"not an ID":              {"../laptop", ErrNoDevice},
	} {
		if _, err := l.w.Open(context.Background(), c.device, l.leyla, "a code", nil); !errors.Is(err, c.want) {
			t.Fatalf("%s: %v, want %v", name, err, c.want)
		}
	}
	if got := l.netd.took(); len(got) != 0 {
		t.Fatalf("borte-netd was asked %+v", got)
	}
	if r := l.records(); len(r) != 0 {
		t.Fatalf("recorded %+v", r)
	}
}

// TestOpenKeepsNothingBorteNetdRefused: a refusal, a device borte-netd no
// longer holds with that key, and no answer at all record nothing.
func TestOpenKeepsNothingBorteNetdRefused(t *testing.T) {
	l := newLab(t)
	down := errors.New("borte-netd is not answering")
	for _, c := range []struct {
		status netwire.Status
		err    error
		want   error
	}{
		{netwire.NotFound, nil, ErrNoDevice},
		{netwire.Invalid, nil, ErrNetd},
		{netwire.Refused, nil, ErrNetd},
		{netwire.Failed, nil, ErrNetd},
		{0, down, down},
	} {
		l.netd.answer = func(netwire.Request) (netwire.Status, error) { return c.status, c.err }
		if _, err := l.w.Open(context.Background(), l.laptop.ID, l.leyla, "a code", nil); !errors.Is(err, c.want) {
			t.Fatalf("status %d, %v: %v", c.status, c.err, err)
		}
		if got := l.netd.took(); len(got) != 1 || got[0].Verb != netwire.Unlock {
			t.Fatalf("status %d: asked %+v; want the unlock alone", c.status, got)
		}
	}
	if r := l.records(); len(r) != 0 {
		t.Fatalf("recorded %+v", r)
	}
}

// TestAnUnlockTheStoreCannotKeepIsLockedAgain: borte-netd took the unlock,
// but the audit log refused its record, so the device is locked again.
func TestAnUnlockTheStoreCannotKeepIsLockedAgain(t *testing.T) {
	l := newLab(t)
	if _, err := l.w.Open(context.Background(), l.laptop.ID, Who{Name: "", From: l.leyla.From}, "a code", nil); !errors.Is(err, audit.ErrRecord) {
		t.Fatal(err)
	}
	got := l.netd.took()
	if len(got) != 2 || got[0].Verb != netwire.Unlock || got[1].Verb != netwire.Lock || got[1].Addr != l.laptop.Addr {
		t.Fatalf("asked %+v; want the unlock, then a lock", got)
	}
	if r := l.records(); len(r) != 0 || !strings.Contains(l.log.String(), "locked again") {
		t.Fatalf("recorded %+v, logged %q", r, l.log.String())
	}
}

// TestLockEndsWindowsAndRecordsEach: one device, then every device a person
// holds and no one else's.
func TestLockEndsWindowsAndRecordsEach(t *testing.T) {
	l := newLab(t)
	if err := l.w.Lock(context.Background(), l.laptop.ID, l.leyla); err != nil {
		t.Fatal(err)
	}
	if got := l.netd.took(); len(got) != 1 || got[0].Verb != netwire.Lock || got[0].Addr != l.laptop.Addr {
		t.Fatalf("%+v", got)
	}
	if r := l.records(); len(r) != 1 || r[0].Action != "lock" || r[0].Say != "Leyla locked Laptop (10.77.0.11, Rauf's)." || r[0].Device != l.leyla.From {
		t.Fatalf("%+v", r)
	}
	if err := l.w.LockPerson(context.Background(), l.rauf.ID, l.leyla); err != nil {
		t.Fatal(err)
	}
	got := l.netd.took()
	if len(got) != 2 || got[0].Addr != l.laptop.Addr || got[1].Addr != l.phone.Addr {
		t.Fatalf("locking Rauf asked %+v", got)
	}
	// A device borte-netd no longer holds is not recorded as locked.
	l.netd.answer = func(netwire.Request) (netwire.Status, error) { return netwire.NotFound, nil }
	if err := l.w.Lock(context.Background(), l.her.ID, l.leyla); !errors.Is(err, ErrNoDevice) {
		t.Fatal(err)
	}
	if err := l.w.Lock(context.Background(), strings.Repeat("c", 32), l.leyla); !errors.Is(err, ErrNoDevice) {
		t.Fatal(err)
	}
	if r := l.records(); len(r) != 3 {
		t.Fatalf("%d records, want three locks", len(r))
	}
	// Locking a person passes over a device borte-netd no longer holds, and
	// still locks the next; any other failure stops there.
	l.netd.took()
	l.netd.answer = func(r netwire.Request) (netwire.Status, error) {
		if r.Addr == l.laptop.Addr {
			return netwire.NotFound, nil
		}
		return netwire.OK, nil
	}
	if err := l.w.LockPerson(context.Background(), l.rauf.ID, l.leyla); err != nil {
		t.Fatal(err)
	}
	if got := l.netd.took(); len(got) != 2 || got[1].Addr != l.phone.Addr {
		t.Fatalf("passing over the laptop asked %+v", got)
	}
	if r := l.records(); len(r) != 4 || r[0].Say != "Leyla locked Phone ("+l.phone.Addr.String()+", Rauf's)." {
		t.Fatalf("%+v", r[0])
	}
	l.netd.answer = func(r netwire.Request) (netwire.Status, error) {
		if r.Addr == l.laptop.Addr {
			return netwire.Failed, nil
		}
		return netwire.OK, nil
	}
	if err := l.w.LockPerson(context.Background(), l.rauf.ID, l.leyla); !errors.Is(err, ErrNetd) {
		t.Fatal(err)
	}
	if got := l.netd.took(); len(got) != 1 {
		t.Fatalf("a refusal did not stop locking Rauf: asked %+v", got)
	}
}

// heard is one window Taken heard of.
type heard struct {
	addr  netip.Addr
	key   [32]byte
	until int64
}

// TestTakenHearsOfEachWindowBorteNetdTookAndNoOther: Taken hears of an
// unlock and a lock once each is kept, with the device's address and key,
// and of nothing borte-netd refused or the store could not keep.
func TestTakenHearsOfEachWindowBorteNetdTookAndNoOther(t *testing.T) {
	l := newLab(t)
	var got []heard
	l.w.Taken = func(addr netip.Addr, key [32]byte, until int64) { got = append(got, heard{addr, key, until}) }
	expect := func(step string, want ...heard) {
		t.Helper()
		if len(got) != len(want) {
			t.Fatalf("%s: heard %+v, want %+v", step, got, want)
		}
		for i := range want {
			if got[i] != want[i] {
				t.Fatalf("%s: heard %+v, want %+v", step, got, want)
			}
		}
		got = nil
	}
	if _, err := l.w.Open(context.Background(), l.laptop.ID, l.leyla, "a code", nil); err != nil {
		t.Fatal(err)
	}
	expect("an unlock", heard{l.laptop.Addr, l.laptop.Key, now.Add(4 * time.Hour).Unix()})
	if _, err := l.w.Open(context.Background(), l.her.ID, l.leyla, "a code", nil); !errors.Is(err, ErrNothing) {
		t.Fatal(err)
	}
	if _, err := l.w.Open(context.Background(), l.phone.ID, Who{From: l.leyla.From}, "a code", nil); !errors.Is(err, audit.ErrRecord) {
		t.Fatal(err)
	}
	expect("nothing to unlock, and an unlock the store could not keep")
	if err := l.w.LockPerson(context.Background(), l.rauf.ID, l.leyla); err != nil {
		t.Fatal(err)
	}
	expect("locking Rauf", heard{l.laptop.Addr, l.laptop.Key, 0}, heard{l.phone.Addr, l.phone.Key, 0})
	l.netd.answer = func(netwire.Request) (netwire.Status, error) { return netwire.Failed, nil }
	if _, err := l.w.Open(context.Background(), l.laptop.ID, l.leyla, "a code", nil); !errors.Is(err, ErrNetd) {
		t.Fatal(err)
	}
	if err := l.w.Lock(context.Background(), l.laptop.ID, l.leyla); !errors.Is(err, ErrNetd) {
		t.Fatal(err)
	}
	expect("what borte-netd refused")
}

// TestAProofUnlocksOnlyWhenItHolds: a proof is asked only for a device with
// a place that needs a code, in the unlock's own transaction. One that does
// not hold unlocks nothing and asks borte-netd nothing, but what it wrote is
// kept; one that fails keeps nothing; one that holds unlocks.
func TestAProofUnlocksOnlyWhenItHolds(t *testing.T) {
	l := newLab(t)
	var asked []string
	proof := func(held bool, fail error) Proof {
		return func(tx *bolt.Tx, d people.Device) (bool, error) {
			asked = append(asked, d.ID)
			if _, err := audit.Append(tx, audit.Record{Time: now.Unix(), Actor: "Rauf", Device: d.Addr, Action: "unlock",
				Outcome: audit.Refused, Say: "A wrong code for Rauf."}); err != nil {
				return false, err
			}
			return held, fail
		}
	}
	if _, err := l.w.Open(context.Background(), l.her.ID, l.leyla, "typing their code", proof(true, nil)); !errors.Is(err, ErrNothing) || len(asked) != 0 {
		t.Fatalf("nothing to unlock: %v, proof asked for %v", err, asked)
	}
	if _, err := l.w.Open(context.Background(), l.laptop.ID, l.leyla, "typing their code", proof(false, nil)); !errors.Is(err, ErrRefused) {
		t.Fatal(err)
	}
	if got := l.netd.took(); len(got) != 0 || len(asked) != 1 || asked[0] != l.laptop.ID {
		t.Fatalf("a proof that did not hold asked %+v; the proof was asked for %v", got, asked)
	}
	if r := l.records(); len(r) != 1 || r[0].Outcome != audit.Refused {
		t.Fatalf("what the proof wrote was not kept: %+v", r)
	}
	failed := errors.New("the store could not read the code")
	if _, err := l.w.Open(context.Background(), l.laptop.ID, l.leyla, "typing their code", proof(true, failed)); !errors.Is(err, failed) {
		t.Fatal(err)
	}
	if got := l.netd.took(); len(got) != 0 || len(l.records()) != 1 {
		t.Fatalf("a failed proof asked %+v, or kept what it wrote", got)
	}
	until, err := l.w.Open(context.Background(), l.laptop.ID, l.leyla, "typing their code", proof(true, nil))
	if err != nil || !until.Equal(now.Add(4*time.Hour)) {
		t.Fatalf("a proof that held: %v, %v", until, err)
	}
	if got := l.netd.took(); len(got) != 1 || got[0].Verb != netwire.Unlock || got[0].Addr != l.laptop.Addr {
		t.Fatalf("asked %+v", got)
	}
	if r := l.records(); len(r) != 3 || r[0].Say != "Leyla unlocked Laptop (10.77.0.11, Rauf's) by typing their code, until 1 Mar 2027 13:00 UTC." {
		t.Fatalf("%+v", r)
	}
}
