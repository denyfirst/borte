package grants

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/admins"
	"github.com/denyfirst/borte/internal/audit"
	"github.com/denyfirst/borte/internal/ceiling"
	"github.com/denyfirst/borte/internal/factor"
	"github.com/denyfirst/borte/internal/netwire"
	"github.com/denyfirst/borte/internal/notice"
	"github.com/denyfirst/borte/internal/people"
	"github.com/denyfirst/borte/internal/places"
	"github.com/denyfirst/borte/internal/seal"
	"github.com/denyfirst/borte/internal/store"
	"github.com/denyfirst/borte/internal/store/storetest"
	"github.com/denyfirst/borte/internal/telling"
)

var now = time.Unix(1_800_000_000, 0)

const labCeiling = "borte-ceiling v1\nallow 10.20.0.0/16 tcp 22,80,443,445\nallow 10.20.0.0/16 udp 53\n"

// netd stands in for borte-netd's client: it records each request and
// answers as answer says, OK by default.
type netd struct {
	mu     sync.Mutex
	asked  []netwire.Request
	answer func(netwire.Request) (netwire.Status, error)
}

func (n *netd) Ask(_ context.Context, req netwire.Request) (netwire.Reply, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.answer != nil {
		status, err := n.answer(req)
		if err != nil {
			return netwire.Reply{}, err
		}
		n.asked = append(n.asked, req)
		return netwire.Reply{Status: status}, nil
	}
	n.asked = append(n.asked, req)
	return netwire.Reply{Status: netwire.OK}, nil
}

// locked says a grant's kind as took writes it.
func locked(r netwire.Request) string {
	if r.NeedsUnlock {
		return " needing a code"
	}
	return ""
}

// took says the requests asked since the last call, one per line, and
// forgets them.
func (n *netd) took() string {
	n.mu.Lock()
	defer n.mu.Unlock()
	out := make([]string, 0, len(n.asked))
	for _, r := range n.asked {
		w := places.Where{Proto: r.Proto, Network: r.Network, Ports: r.Ports}
		switch r.Verb {
		case netwire.Grant:
			out = append(out, fmt.Sprintf("grant %s %s until %d", r.Addr, w.Typed(), r.Until)+locked(r))
		case netwire.RevokeGrant:
			out = append(out, fmt.Sprintf("revoke %s %s", r.Addr, strings.TrimSuffix(w.Typed(), ":"))+locked(r))
		case netwire.AddWebPlace:
			out = append(out, fmt.Sprintf("web place %08x at %s", r.Place, r.Backend))
		case netwire.RemoveWebPlace:
			out = append(out, fmt.Sprintf("no web place %08x", r.Place))
		case netwire.GrantWebPlace:
			out = append(out, fmt.Sprintf("open %08x to %s until %d", r.Place, r.Addr, r.Until))
		case netwire.RevokeWebPlace:
			out = append(out, fmt.Sprintf("close %08x to %s", r.Place, r.Addr))
		default:
			out = append(out, fmt.Sprintf("verb %d", r.Verb))
		}
	}
	n.asked = nil
	return strings.Join(out, "\n")
}

type lab struct {
	t      *testing.T
	s      *store.Store
	netd   *netd
	sync   *Syncer
	log    *bytes.Buffer
	places map[string]string
	rauf   people.Person
	group  people.Group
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
	var log bytes.Buffer
	l := &lab{t: t, s: s, netd: &netd{}, log: &log, places: map[string]string{}}
	l.sync = &Syncer{Store: s, Ceiling: c, Netd: l.netd, Now: func() time.Time { return now }, Log: slog.New(slog.NewTextHandler(&log, nil))}
	l.update(func(tx *bolt.Tx) error {
		for name, typed := range map[string]string{"Git": "10.20.1.0/24:22", "Web": "10.20.1.0/24:443", "Files": "10.20.2.5:445", "DNS": "10.20.0.53:53/udp"} {
			w, err := places.ParseWhere(typed)
			if err != nil {
				return err
			}
			p, err := places.Add(tx, c, name, w, places.Guess(w), now)
			if err != nil {
				return err
			}
			l.places[name] = p.ID
		}
		if l.group, err = people.AddGroup(tx, people.Opening{Window: people.DefaultWindow, Name: "Engineering", Places: []string{l.places["Git"], l.places["Files"]},
			AlwaysOpen: []string{l.places["Git"], l.places["Files"]}}, now); err != nil {
			return err
		}
		l.rauf, err = people.Add(tx, people.Details{Name: "Rauf", Groups: []string{l.group.ID}}, now)
		return err
	})
	return l
}

func (l *lab) update(f func(tx *bolt.Tx) error) {
	l.t.Helper()
	if err := l.s.Update(f); err != nil {
		l.t.Fatal(err)
	}
}

// peer is a device borte-netd holds: key byte k at 10.77.0.k.
func peer(k byte) netwire.PeerInfo {
	var key [32]byte
	key[0], key[31] = k, 1
	return netwire.PeerInfo{Key: key, Addr: netip.AddrFrom4([4]byte{10, 77, 0, k})}
}

func (l *lab) devices() []people.Device {
	l.t.Helper()
	var out []people.Device
	if err := l.s.View(func(tx *bolt.Tx) error { var err error; out, err = people.Devices(tx); return err }); err != nil {
		l.t.Fatal(err)
	}
	return out
}

func (l *lab) records() []audit.Record {
	l.t.Helper()
	var out []audit.Record
	if err := l.s.View(func(tx *bolt.Tx) error { var err error; out, err = audit.Newest(tx, 0, 100); return err }); err != nil {
		l.t.Fatal(err)
	}
	return out
}

// give adopts the peers, if any, and assigns the first device to Rauf.
func (l *lab) give(peers ...netwire.PeerInfo) people.Device {
	l.t.Helper()
	if len(peers) > 0 {
		if err := l.sync.Adopt(peers, l.sync.Mark()); err != nil {
			l.t.Fatal(err)
		}
	}
	var d people.Device
	l.update(func(tx *bolt.Tx) error {
		var err error
		_, d, err = people.Assign(tx, l.devices()[0].ID, l.rauf.ID, "Laptop")
		return err
	})
	return d
}

func (l *lab) syncs(want int) {
	l.t.Helper()
	waiting, err := l.sync.Sync(context.Background())
	if err != nil || waiting != want {
		l.t.Fatalf("waiting %d, want %d: %v", waiting, want, err)
	}
}

func TestAdoptRecordsEachDeviceFoundOrGone(t *testing.T) {
	l := newLab(t)
	if err := l.sync.Adopt([]netwire.PeerInfo{peer(2), peer(1)}, l.sync.Mark()); err != nil {
		t.Fatal(err)
	}
	rs := l.records()
	if len(rs) != 2 {
		t.Fatalf("%d records", len(rs))
	}
	for i, addr := range []string{"10.77.0.2", "10.77.0.1"} {
		r := rs[i]
		if r.Actor != "Borte" || r.Action != "device-found" || r.Outcome != audit.Done || r.Time != now.Unix() || r.Device.IsValid() ||
			r.Say != "Borte found the device "+addr+" in borte-netd. It reaches nothing until an admin gives it a person." {
			t.Fatalf("%+v", r)
		}
		if k, ok := telling.KindOf(r); !ok || k != notice.Device {
			t.Errorf("a device root added goes out as %d, %v", k, ok)
		}
	}
	// The same devices again write nothing at all.
	if err := l.sync.Adopt([]netwire.PeerInfo{peer(1), peer(2)}, l.sync.Mark()); err != nil || len(l.records()) != 2 {
		t.Fatalf("%d records: %v", len(l.records()), err)
	}
	l.update(func(tx *bolt.Tx) error {
		_, _, err := people.Assign(tx, l.devices()[0].ID, l.rauf.ID, "Laptop")
		return err
	})
	// Root revoked both: each one gone is said, by name where it has one.
	if err := l.sync.Adopt(nil, l.sync.Mark()); err != nil {
		t.Fatal(err)
	}
	rs = l.records()
	if len(rs) != 4 || rs[0].Action != "device-gone" || rs[1].Action != "device-gone" || len(l.devices()) != 0 {
		t.Fatalf("%+v", rs)
	}
	says := rs[1].Say + "\n" + rs[0].Say
	if says != "The device Laptop (10.77.0.1, Rauf's) is no longer in borte-netd: root revoked it, or its enrolment ended.\n"+
		"The device 10.77.0.2, not yet assigned, is no longer in borte-netd: root revoked it, or its enrolment ended." {
		t.Fatal(says)
	}
	if c := l.s.View(func(tx *bolt.Tx) error {
		if c := audit.Verify(tx); !c.Whole {
			return errors.New(c.Why)
		}
		return nil
	}); c != nil {
		t.Fatal(c)
	}
}

func TestAdoptRefusesAReadBorteNetdCannotHaveGiven(t *testing.T) {
	l := newLab(t)
	twice := peer(2)
	twice.Key = peer(1).Key
	if err := l.sync.Adopt([]netwire.PeerInfo{peer(1), twice}, l.sync.Mark()); !errors.Is(err, people.ErrInput) {
		t.Fatal(err)
	}
	if len(l.devices()) != 0 || len(l.records()) != 0 {
		t.Fatal("a refused read wrote something")
	}
}

func TestAdoptPastMaxDevicesKeepsWhatFitsAndSaysSo(t *testing.T) {
	l := newLab(t)
	peers := make([]netwire.PeerInfo, 0, people.MaxDevices+1)
	for i := range people.MaxDevices + 1 {
		var key [32]byte
		key[0], key[1], key[31] = byte(i>>8), byte(i), 1
		peers = append(peers, netwire.PeerInfo{Key: key, Addr: netip.AddrFrom4([4]byte{10, 77, byte(i >> 8), byte(i)})})
	}
	if err := l.sync.Adopt(peers, l.sync.Mark()); err != nil {
		t.Fatal(err)
	}
	if len(l.devices()) != people.MaxDevices || !strings.Contains(l.log.String(), "borte-netd holds more devices than Borte keeps") {
		t.Fatalf("%d kept; log %q", len(l.devices()), l.log.String())
	}
}

func TestSyncSendsEachDeviceItsGrantsAndTakesBackTheRest(t *testing.T) {
	l := newLab(t)
	// Not yet assigned: nothing to send.
	if err := l.sync.Adopt([]netwire.PeerInfo{peer(1), peer(2)}, l.sync.Mark()); err != nil {
		t.Fatal(err)
	}
	l.syncs(0)
	if got := l.netd.took(); got != "" {
		t.Fatal(got)
	}
	d := l.give()
	l.syncs(0)
	if got := l.netd.took(); got != "grant 10.77.0.1 10.20.1.0/24:22 until 0\ngrant 10.77.0.1 10.20.2.5:445 until 0" {
		t.Fatal(got)
	}
	// What borte-netd took is kept, so the next sync sends nothing.
	l.syncs(0)
	if got := l.netd.took(); got != "" {
		t.Fatal(got)
	}
	// The group opens Web instead of Files, behind a code, and Rauf's access
	// gets an end: Files is taken back first, then Git is sent again with the
	// end, and Web on the same network apart, needing a code.
	end := now.Unix() + 3600
	l.update(func(tx *bolt.Tx) error {
		if _, _, _, err := people.ChangeGroup(tx, l.group.ID, people.Opening{Window: people.DefaultWindow, Name: "Engineering", Places: []string{l.places["Git"], l.places["Web"]},
			AlwaysOpen: []string{l.places["Git"]}, People: []string{l.rauf.ID}}); err != nil {
			return err
		}
		_, _, err := people.Change(tx, l.rauf.ID, people.Details{Name: "Rauf", Groups: []string{l.group.ID}, Until: end}, now)
		return err
	})
	var waiting int
	if err := l.s.View(func(tx *bolt.Tx) error { var err error; waiting, err = Waiting(tx, l.sync.Ceiling, now); return err }); err != nil || waiting != 1 {
		t.Fatalf("%d waiting: %v", waiting, err)
	}
	l.syncs(0)
	if got := l.netd.took(); got != fmt.Sprintf("revoke 10.77.0.1 10.20.2.5\ngrant 10.77.0.1 10.20.1.0/24:22 until %d\ngrant 10.77.0.1 10.20.1.0/24:443 until %d needing a code", end, end) {
		t.Fatal(got)
	}
	// Keeping Web open too takes back the grant behind a code and sends the
	// network whole, open.
	l.update(func(tx *bolt.Tx) error {
		_, _, _, err := people.ChangeGroup(tx, l.group.ID, people.Opening{Window: people.DefaultWindow, Name: "Engineering", Places: []string{l.places["Git"], l.places["Web"]},
			AlwaysOpen: []string{l.places["Git"], l.places["Web"]}, People: []string{l.rauf.ID}})
		return err
	})
	l.syncs(0)
	if got := l.netd.took(); got != fmt.Sprintf("revoke 10.77.0.1 10.20.1.0/24 needing a code\ngrant 10.77.0.1 10.20.1.0/24:22,443 until %d", end) {
		t.Fatal(got)
	}
	// Removing Rauf takes back all his device reached, of either kind.
	l.update(func(tx *bolt.Tx) error {
		_, _, _, err := people.ChangeGroup(tx, l.group.ID, people.Opening{Window: people.DefaultWindow, Name: "Engineering", Places: []string{l.places["Git"], l.places["Web"]},
			AlwaysOpen: []string{l.places["Git"]}, People: []string{l.rauf.ID}})
		return err
	})
	l.syncs(0)
	l.netd.took()
	l.update(func(tx *bolt.Tx) error { _, err := people.Remove(tx, l.rauf.ID); return err })
	l.syncs(0)
	if got := l.netd.took(); got != "revoke 10.77.0.1 10.20.1.0/24\nrevoke 10.77.0.1 10.20.1.0/24 needing a code" {
		t.Fatal(got)
	}
	var sent map[string]people.Holding
	_ = l.s.View(func(tx *bolt.Tx) error { var err error; sent, err = people.Sent(tx); return err })
	if h, ok := sent[d.ID]; !ok || !h.Empty() {
		t.Fatalf("%v", sent)
	}
}

func TestSyncTriesAgainWhatBorteNetdRefused(t *testing.T) {
	l := newLab(t)
	l.give(peer(1))
	// borte-netd refuses Files, as it would once root narrowed the ceiling
	// without restarting borted.
	l.netd.answer = func(r netwire.Request) (netwire.Status, error) {
		if r.Network.Addr() == netip.MustParseAddr("10.20.2.5") {
			return netwire.Refused, nil
		}
		return netwire.OK, nil
	}
	l.syncs(1)
	if got := l.netd.took(); got != "grant 10.77.0.1 10.20.1.0/24:22 until 0\ngrant 10.77.0.1 10.20.2.5:445 until 0" {
		t.Fatal(got)
	}
	if !strings.Contains(l.log.String(), "borte-netd did not take a grant") {
		t.Fatal(l.log.String())
	}
	// Only what it refused is sent again.
	l.netd.answer = nil
	l.syncs(0)
	if got := l.netd.took(); got != "grant 10.77.0.1 10.20.2.5:445 until 0" {
		t.Fatal(got)
	}
}

func TestSyncCountsAGrantBorteNetdNoLongerHoldsAsTakenBack(t *testing.T) {
	l := newLab(t)
	l.give(peer(1))
	l.syncs(0)
	l.netd.took()
	l.update(func(tx *bolt.Tx) error {
		_, _, _, err := people.ChangeGroup(tx, l.group.ID, people.Opening{Window: people.DefaultWindow, Name: "Engineering", Places: []string{l.places["Git"]}, AlwaysOpen: []string{l.places["Git"]},
			People: []string{l.rauf.ID}})
		return err
	})
	// borte-netd swept it already: NotFound is as good as taken back.
	l.netd.answer = func(r netwire.Request) (netwire.Status, error) { return netwire.NotFound, nil }
	l.syncs(0)
	if got := l.netd.took(); got != "revoke 10.77.0.1 10.20.2.5" {
		t.Fatal(got)
	}
	l.syncs(0)
	if got := l.netd.took(); got != "" {
		t.Fatal(got)
	}
	// A refused take-back waits, and is asked again.
	l.update(func(tx *bolt.Tx) error {
		_, _, err := people.Change(tx, l.rauf.ID, people.Details{Name: "Rauf"}, now)
		return err
	})
	l.netd.answer = func(r netwire.Request) (netwire.Status, error) { return netwire.Refused, nil }
	l.syncs(1)
	l.netd.answer = nil
	l.syncs(0)
	if got := l.netd.took(); got != "revoke 10.77.0.1 10.20.1.0/24\nrevoke 10.77.0.1 10.20.1.0/24" {
		t.Fatal(got)
	}
	if !strings.Contains(l.log.String(), "borte-netd did not take a grant back") {
		t.Fatal(l.log.String())
	}
}

func TestSyncStopsWhereBorteNetdStopsAnswering(t *testing.T) {
	l := newLab(t)
	l.give(peer(1), peer(2))
	l.update(func(tx *bolt.Tx) error {
		_, _, err := people.Assign(tx, l.devices()[1].ID, l.rauf.ID, "Phone")
		return err
	})
	// borte-netd answers the first grant, then goes away.
	asked := 0
	gone := errors.New("borte-netd did not answer")
	l.netd.answer = func(netwire.Request) (netwire.Status, error) {
		asked++
		if asked > 1 {
			return 0, gone
		}
		return netwire.OK, nil
	}
	waiting, err := l.sync.Sync(context.Background())
	if !errors.Is(err, gone) || waiting != 2 {
		t.Fatalf("%d waiting: %v", waiting, err)
	}
	// What it took before it stopped is kept; the rest is sent once it is
	// back, and nothing twice.
	if got := l.netd.took(); got != "grant 10.77.0.1 10.20.1.0/24:22 until 0" {
		t.Fatal(got)
	}
	l.netd.answer = nil
	l.syncs(0)
	if got := l.netd.took(); got != "grant 10.77.0.1 10.20.2.5:445 until 0\ngrant 10.77.0.2 10.20.1.0/24:22 until 0\ngrant 10.77.0.2 10.20.2.5:445 until 0" {
		t.Fatal(got)
	}
}

func TestSyncsAtOnceSendEachGrantOnce(t *testing.T) {
	l := newLab(t)
	l.give(peer(1))
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := l.sync.Sync(context.Background()); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if got := l.netd.took(); got != "grant 10.77.0.1 10.20.1.0/24:22 until 0\ngrant 10.77.0.1 10.20.2.5:445 until 0" {
		t.Fatal(got)
	}
}

func TestSyncSendsNothingWhenTheStoreIsDamaged(t *testing.T) {
	l := newLab(t)
	l.give(peer(1))
	l.update(func(tx *bolt.Tx) error {
		return tx.Bucket(store.Grants).Put([]byte(strings.Repeat("c", 32)), []byte(`{"grants":[]}`))
	})
	if _, err := l.sync.Sync(context.Background()); !errors.Is(err, people.ErrSentRecord) {
		t.Fatal(err)
	}
	if got := l.netd.took(); got != "" {
		t.Fatal(got)
	}
}

func TestAdoptLeavesAReadMarkedBeforeAPageChangedADevice(t *testing.T) {
	l := newLab(t)
	// A read began, then a page enrolled a device: the read is stale.
	mark := l.sync.Mark()
	if err := l.sync.Devices(func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	if err := l.sync.Adopt([]netwire.PeerInfo{peer(1)}, mark); err != nil || len(l.devices()) != 0 || len(l.records()) != 0 {
		t.Fatalf("a stale read was adopted: %d devices, %v", len(l.devices()), err)
	}
	// A change that failed counts too: what borte-netd holds may have moved.
	mark = l.sync.Mark()
	failed := errors.New("borte-netd did not answer")
	if err := l.sync.Devices(func() error { return failed }); !errors.Is(err, failed) || l.sync.Mark() == mark {
		t.Fatalf("%v, mark %d then %d", err, mark, l.sync.Mark())
	}
	if err := l.sync.Adopt([]netwire.PeerInfo{peer(1)}, mark); err != nil || len(l.devices()) != 0 {
		t.Fatalf("%d devices: %v", len(l.devices()), err)
	}
	// The next read, marked after, is adopted.
	if err := l.sync.Adopt([]netwire.PeerInfo{peer(1)}, l.sync.Mark()); err != nil || len(l.devices()) != 1 {
		t.Fatalf("%d devices: %v", len(l.devices()), err)
	}
}

func TestAdoptWaitsForAPagesChange(t *testing.T) {
	l := newLab(t)
	inside, release := make(chan struct{}), make(chan struct{})
	go func() {
		_ = l.sync.Devices(func() error { close(inside); <-release; return nil })
	}()
	<-inside
	mark := l.sync.Mark()
	done := make(chan error, 1)
	go func() { done <- l.sync.Adopt([]netwire.PeerInfo{peer(1)}, mark) }()
	select {
	case <-done:
		t.Fatal("a read was adopted while a page changed a device")
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	// The change ended after the read began, so the read is left.
	if err := <-done; err != nil || len(l.devices()) != 0 {
		t.Fatalf("%d devices: %v", len(l.devices()), err)
	}
}

func TestAdoptRecordsAnEndBorteNetdHolds(t *testing.T) {
	l := newLab(t)
	first, second := peer(1), peer(2)
	first.Until = now.Unix() + 7200
	if err := l.sync.Adopt([]netwire.PeerInfo{first, second}, l.sync.Mark()); err != nil {
		t.Fatal(err)
	}
	if d := l.devices(); d[0].Until != now.Unix()+7200 || d[1].Until != 0 || len(l.records()) != 2 {
		t.Fatalf("%+v", d)
	}
	l.give()
	// Root took the laptop's end away and gave the other device one.
	first.Until, second.Until = 0, now.Unix()+86400
	if err := l.sync.Adopt([]netwire.PeerInfo{first, second}, l.sync.Mark()); err != nil {
		t.Fatal(err)
	}
	rs := l.records()
	if len(rs) != 4 || rs[0].Action != "device-end" || rs[1].Action != "device-end" || rs[0].Actor != "Borte" || rs[0].Outcome != audit.Done {
		t.Fatalf("%+v", rs)
	}
	says := rs[1].Say + "\n" + rs[0].Say
	if says != "The device Laptop (10.77.0.1, Rauf's) has no end of its own in borte-netd, so Borte keeps none.\n"+
		"The device 10.77.0.2, not yet assigned, ends at 16 Jan 2027 08:00 UTC in borte-netd, so Borte keeps that end." {
		t.Fatal(says)
	}
	if d := l.devices(); d[0].Until != 0 || d[1].Until != now.Unix()+86400 || d[0].Name != "Laptop" {
		t.Fatalf("%+v", d)
	}
	// The same ends again write nothing.
	if err := l.sync.Adopt([]netwire.PeerInfo{first, second}, l.sync.Mark()); err != nil || len(l.records()) != 4 {
		t.Fatalf("%d records: %v", len(l.records()), err)
	}
}

// A device found in borte-netd that is an admin's admin device is said to
// be theirs, by its address and key alike: it reaches the admin pages from
// the start, which "reaches nothing" would deny.
func TestADeviceFoundSaysWhoseAdminDeviceItIs(t *testing.T) {
	l := newLab(t)
	keys, err := seal.New(bytes.Repeat([]byte{7}, seal.KeySize))
	if err != nil {
		t.Fatal(err)
	}
	other := peer(3).Key
	other[1] = 9
	l.update(func(tx *bolt.Tx) error {
		for _, a := range []struct {
			name string
			at   netwire.PeerInfo
		}{{"Nərmin", peer(1)}, {"Aysel", netwire.PeerInfo{Addr: peer(3).Addr, Key: other}}} {
			seed, err := factor.NewSeed()
			if err != nil {
				return err
			}
			if _, _, err := admins.Add(tx, keys, admins.New{Name: a.name, Device: a.at.Addr, DeviceKey: a.at.Key, Seed: seed, Code: factor.Code(seed, now)}, now); err != nil {
				return err
			}
		}
		return nil
	})
	if err := l.sync.Adopt([]netwire.PeerInfo{peer(1), peer(2), peer(3)}, l.sync.Mark()); err != nil {
		t.Fatal(err)
	}
	var says []string
	for _, r := range l.records() {
		if r.Action != "device-found" || r.Actor != "Borte" || r.Outcome != audit.Done || r.Device.IsValid() {
			t.Fatalf("%+v", r)
		}
		says = append(says, r.Say)
	}
	slices.Sort(says)
	// 10.77.0.3 is at Aysel's address with another key: it is not hers.
	if got := strings.Join(says, "\n"); got != "Borte found the device 10.77.0.1 (Nərmin's admin device) in borte-netd. "+
		"It reaches the admin pages, and no place until an admin gives it a person.\n"+
		"Borte found the device 10.77.0.2 in borte-netd. It reaches nothing until an admin gives it a person.\n"+
		"Borte found the device 10.77.0.3 in borte-netd. It reaches nothing until an admin gives it a person." {
		t.Fatal(got)
	}
}

// A device gone from borte-netd that is an admin's admin device is said to
// be theirs, by its address and key alike.
func TestADeviceGoneSaysWhoseAdminDeviceItWas(t *testing.T) {
	l := newLab(t)
	if err := l.sync.Adopt([]netwire.PeerInfo{peer(1), peer(2), peer(3)}, l.sync.Mark()); err != nil {
		t.Fatal(err)
	}
	keys, err := seal.New(bytes.Repeat([]byte{7}, seal.KeySize))
	if err != nil {
		t.Fatal(err)
	}
	other := peer(3).Key
	other[1] = 9
	l.update(func(tx *bolt.Tx) error {
		for _, a := range []struct {
			name string
			at   netwire.PeerInfo
		}{{"Nərmin", peer(1)}, {"Kamal", peer(2)}, {"Aysel", netwire.PeerInfo{Addr: peer(3).Addr, Key: other}}} {
			seed, err := factor.NewSeed()
			if err != nil {
				return err
			}
			if _, _, err := admins.Add(tx, keys, admins.New{Name: a.name, Device: a.at.Addr, DeviceKey: a.at.Key, Seed: seed, Code: factor.Code(seed, now)}, now); err != nil {
				return err
			}
		}
		for _, d := range l.devices() {
			if d.Addr == peer(2).Addr {
				_, _, err := people.Assign(tx, d.ID, l.rauf.ID, "Laptop")
				return err
			}
		}
		return errors.New("no device at 10.77.0.2")
	})
	if err := l.sync.Adopt(nil, l.sync.Mark()); err != nil {
		t.Fatal(err)
	}
	var says []string
	for _, r := range l.records() {
		if r.Action == "device-gone" {
			says = append(says, r.Say)
		}
	}
	slices.Sort(says)
	if got := strings.Join(says, "\n"); got != "The device 10.77.0.1 (Nərmin's admin device) is no longer in borte-netd: root revoked it, or its enrolment ended.\n"+
		"The device 10.77.0.3, not yet assigned, is no longer in borte-netd: root revoked it, or its enrolment ended.\n"+
		"The device Laptop (10.77.0.2, Rauf's, Kamal's admin device) is no longer in borte-netd: root revoked it, or its enrolment ended." {
		t.Fatal(got)
	}
}

// Each read keeps the devices' latest handshakes with them, in the same
// transaction as the adoption, so a device's last contact outlives a
// restart of borte-netd or of the host, which start the kernel's count
// again. A read with nothing else new keeps a handshake once it is due; a
// stale read keeps nothing.
func TestAdoptKeepsEachDevicesLatestHandshake(t *testing.T) {
	l := newLab(t)
	read := func(mark uint64, hs ...int64) {
		t.Helper()
		var peers []netwire.PeerInfo
		for i, h := range hs {
			p := peer(byte(i + 1))
			p.Handshake = h
			peers = append(peers, p)
		}
		if err := l.sync.Adopt(peers, mark); err != nil {
			t.Fatal(err)
		}
	}
	kept := func() []int64 {
		var out []int64
		for _, d := range l.devices() {
			out = append(out, d.Seen)
		}
		return out
	}
	t0 := now.Unix() - 600
	read(l.sync.Mark(), t0, 0)
	if got := kept(); !slices.Equal(got, []int64{t0, 0}) || len(l.records()) != 2 {
		t.Fatalf("found with handshakes: %v, %d records", got, len(l.records()))
	}
	// Nothing else is new: a handshake inside SeenStep waits, one past it
	// is kept, and no record is written for it.
	read(l.sync.Mark(), t0+60, 0)
	if got := kept(); !slices.Equal(got, []int64{t0, 0}) {
		t.Fatalf("inside SeenStep: %v", got)
	}
	later := t0 + int64(people.SeenStep/time.Second)
	read(l.sync.Mark(), later, now.Unix())
	if got := kept(); !slices.Equal(got, []int64{later, now.Unix()}) || len(l.records()) != 2 {
		t.Fatalf("due: %v, %d records", got, len(l.records()))
	}
	// borte-netd restarted: the kernel reports none. What was kept stays.
	read(l.sync.Mark(), 0, 0)
	if got := kept(); !slices.Equal(got, []int64{later, now.Unix()}) {
		t.Fatalf("after a restart: %v", got)
	}
	// A read marked before a page's change keeps nothing, handshakes too.
	mark := l.sync.Mark()
	if err := l.sync.Devices(func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	read(mark, now.Unix(), now.Unix())
	if got := kept(); !slices.Equal(got, []int64{later, now.Unix()}) {
		t.Fatalf("a stale read kept a handshake: %v", got)
	}
}
