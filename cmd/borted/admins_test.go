package main

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/ceiling"
	"github.com/denyfirst/borte/internal/grants"
	"github.com/denyfirst/borte/internal/netwire"
	"github.com/denyfirst/borte/internal/people"
	"github.com/denyfirst/borte/internal/places"
	"github.com/denyfirst/borte/internal/session"
	"github.com/denyfirst/borte/internal/store"
	"github.com/denyfirst/borte/internal/store/storetest"
)

// askFunc is borte-netd as a function.
type askFunc func(context.Context, netwire.Request) (netwire.Reply, error)

func (f askFunc) Ask(ctx context.Context, req netwire.Request) (netwire.Reply, error) {
	return f(ctx, req)
}

// devicesAt returns n devices from first on, every one in admin among
// them an admin device.
func devicesAt(first string, n int, admin ...string) []netwire.PeerInfo {
	out := make([]netwire.PeerInfo, n)
	a := netip.MustParseAddr(first)
	for i := range out {
		out[i].Addr = a
		for _, m := range admin {
			out[i].Admin = out[i].Admin || a == netip.MustParseAddr(m)
		}
		a = a.Next()
	}
	return out
}

// paged answers Peers as borte-netd does, a page at a time after the
// request's After, and keeps each After it was asked.
func paged(devices []netwire.PeerInfo, afters *[]netip.Addr) askFunc {
	return func(_ context.Context, req netwire.Request) (netwire.Reply, error) {
		if req.Verb != netwire.Peers {
			return netwire.Reply{}, errors.New("asked something other than Peers")
		}
		if afters != nil {
			*afters = append(*afters, req.After)
		}
		i := 0
		for i < len(devices) && req.After.IsValid() && devices[i].Addr.Compare(req.After) <= 0 {
			i++
		}
		end := min(i+netwire.PeersPerReply, len(devices))
		return netwire.Reply{Status: netwire.OK, Peers: devices[i:end], More: end < len(devices)}, nil
	}
}

func TestAdminSetIsReadWholeAcrossPages(t *testing.T) {
	var a adminDevices
	if a.has(netip.MustParseAddr("10.77.0.12")) {
		t.Fatal("a device is an admin device before anything was read")
	}
	var afters []netip.Addr
	devices, admin, err := a.read(context.Background(), paged(devicesAt("10.77.0.10", 20, "10.77.0.29", "10.77.0.12", "10.77.0.20"), &afters))
	if err != nil || devices != 20 || admin != 3 {
		t.Fatalf("read %d devices, %d admin devices: %v", devices, admin, err)
	}
	want := []netip.Addr{{}, netip.MustParseAddr("10.77.0.17"), netip.MustParseAddr("10.77.0.25")}
	if len(afters) != len(want) || afters[0] != want[0] || afters[1] != want[1] || afters[2] != want[2] {
		t.Fatalf("pages asked after %v", afters)
	}
	for addr, isAdmin := range map[string]bool{
		"10.77.0.12": true, "10.77.0.20": true, "10.77.0.29": true,
		"10.77.0.10": false, "10.77.0.11": false, "10.77.0.13": false, "10.77.0.30": false, "10.77.0.1": false,
	} {
		if a.has(netip.MustParseAddr(addr)) != isAdmin {
			t.Errorf("%s: admin device %v", addr, !isAdmin)
		}
	}

	// A device taken out of the set is out at the next read.
	if _, _, err := a.read(context.Background(), paged(devicesAt("10.77.0.10", 20, "10.77.0.29"), nil)); err != nil {
		t.Fatal(err)
	}
	if a.has(netip.MustParseAddr("10.77.0.12")) || !a.has(netip.MustParseAddr("10.77.0.29")) {
		t.Fatal("the set did not follow borte-netd")
	}
	// No device at all.
	if devices, admin, err := a.read(context.Background(), paged(nil, nil)); err != nil || devices != 0 || admin != 0 ||
		a.has(netip.MustParseAddr("10.77.0.29")) {
		t.Fatalf("an empty gate: %d, %d, %v", devices, admin, err)
	}
}

// A read that does not reach the last page changes nothing: the resolver
// keeps the last whole set.
func TestAdminSetKeepsTheLastWholeSetWhenAReadFails(t *testing.T) {
	devices := devicesAt("10.77.0.10", 20, "10.77.0.12")
	var a adminDevices
	if _, _, err := a.read(context.Background(), paged(devices, nil)); err != nil {
		t.Fatal(err)
	}
	broken := devicesAt("10.77.0.10", 20, "10.77.0.13")
	good := paged(broken, nil)
	failOnSecond := func(reply func(req netwire.Request) (netwire.Reply, error)) askFunc {
		return func(ctx context.Context, req netwire.Request) (netwire.Reply, error) {
			if !req.After.IsValid() {
				return good(ctx, req)
			}
			return reply(req)
		}
	}
	endless := netip.MustParseAddr("10.0.0.1")
	for name, netd := range map[string]askFunc{
		"no answer": failOnSecond(func(netwire.Request) (netwire.Reply, error) {
			return netwire.Reply{}, errors.New("borte-netd went away")
		}),
		"a refusal": failOnSecond(func(netwire.Request) (netwire.Reply, error) {
			return netwire.Reply{Status: netwire.Refused}, nil
		}),
		"a page that goes back": failOnSecond(func(netwire.Request) (netwire.Reply, error) {
			return netwire.Reply{Status: netwire.OK, Peers: broken[:8], More: true}, nil
		}),
		"a page that stands still": failOnSecond(func(req netwire.Request) (netwire.Reply, error) {
			return netwire.Reply{Status: netwire.OK, Peers: []netwire.PeerInfo{{Addr: req.After}}}, nil
		}),
		"an empty page with more after it": failOnSecond(func(netwire.Request) (netwire.Reply, error) {
			return netwire.Reply{Status: netwire.OK, More: true}, nil
		}),
		"pages without end": func(_ context.Context, _ netwire.Request) (netwire.Reply, error) {
			page := make([]netwire.PeerInfo, netwire.PeersPerReply)
			for i := range page {
				endless = endless.Next()
				page[i] = netwire.PeerInfo{Addr: endless, Admin: true}
			}
			return netwire.Reply{Status: netwire.OK, Peers: page, More: true}, nil
		},
	} {
		asks := 0
		counted := func(ctx context.Context, req netwire.Request) (netwire.Reply, error) {
			asks++
			return netd(ctx, req)
		}
		if _, _, err := a.read(context.Background(), askFunc(counted)); err == nil {
			t.Errorf("%s: the read was taken", name)
		}
		// A bad page ends the read at once; pages without end, at the
		// bound.
		if want := map[bool]int{true: maxPeerPages, false: 2}[name == "pages without end"]; asks != want {
			t.Errorf("%s: %d pages asked; want %d", name, asks, want)
		}
		if !a.has(netip.MustParseAddr("10.77.0.12")) || a.has(netip.MustParseAddr("10.77.0.13")) {
			t.Errorf("%s: a read that failed changed the set", name)
		}
	}
	// 65,536 devices, from 10.0.0.2 to 10.1.0.1.
	if endless != netip.MustParseAddr("10.1.0.1") {
		t.Fatalf("the endless pages stopped at %s", endless)
	}
}

// syncBuffer is a log both keep and the test read.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// keep reads the set again and again, and says only when borte-netd starts
// or stops answering.
func TestAdminSetIsKeptAndOnlyChangesAreSaid(t *testing.T) {
	devices := devicesAt("10.77.0.10", 3, "10.77.0.11")
	var mu sync.Mutex
	reads, failing := 0, map[int]bool{0: true, 1: true, 4: true, 5: true, 6: true}
	netd := func(ctx context.Context, req netwire.Request) (netwire.Reply, error) {
		mu.Lock()
		n := reads
		reads++
		mu.Unlock()
		if failing[n] {
			return netwire.Reply{}, errors.New("borte-netd went away")
		}
		return paged(devices, nil)(ctx, req)
	}
	var logs syncBuffer
	var a adminDevices
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		a.keep(ctx, askFunc(netd), time.Millisecond, slog.New(slog.NewTextHandler(&logs, nil)))
		close(done)
	}()
	n := 0
	for deadline := time.Now().Add(10 * time.Second); n <= 10 && time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		mu.Lock()
		n = reads
		mu.Unlock()
	}
	cancel()
	if n <= 10 {
		t.Fatalf("only %d reads in ten seconds", n)
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("keep did not stop with its context")
	}
	text := logs.String()
	if got := strings.Count(text, "borte-netd answers"); got != 2 {
		t.Errorf("said it answers %d times:\n%s", got, text)
	}
	if got := strings.Count(text, "borte-netd does not answer"); got != 2 {
		t.Errorf("said it does not answer %d times:\n%s", got, text)
	}
	if !a.has(netip.MustParseAddr("10.77.0.11")) {
		t.Error("the set was never taken")
	}
}

// A whole read of the set ends the admin pages' sessions of devices no
// longer in it, by address and key; a read that fails ends none.
func TestAWholeReadEndsTheSessionsOfDevicesThatLeftTheSet(t *testing.T) {
	sessions := &session.Store{}
	a := adminDevices{sessions: sessions}
	devices := devicesAt("10.77.0.10", 3, "10.77.0.10", "10.77.0.11")
	devices[0].Key, devices[1].Key = [32]byte{1}, [32]byte{2}
	start := func(addr string, key byte) {
		t.Helper()
		if _, _, err := sessions.Start("admin-"+addr, netip.MustParseAddr(addr), [32]byte{key}, time.Now(), true); err != nil {
			t.Fatal(err)
		}
	}
	start("10.77.0.10", 1)
	start("10.77.0.11", 2)
	start("10.77.0.11", 9) // a key the address no longer holds
	if _, _, err := a.read(context.Background(), paged(devices, nil)); err != nil {
		t.Fatal(err)
	}
	if sessions.Count() != 2 || !sessions.Open("admin-10.77.0.11", time.Now()) {
		t.Fatalf("%d sessions after the first read", sessions.Count())
	}
	// 10.77.0.11 leaves the set; a read that fails first ends nothing.
	devices[1].Admin = false
	failing := askFunc(func(context.Context, netwire.Request) (netwire.Reply, error) {
		return netwire.Reply{}, errors.New("silent")
	})
	if _, _, err := a.read(context.Background(), failing); err == nil || sessions.Count() != 2 {
		t.Fatalf("a failed read: %v, %d sessions", err, sessions.Count())
	}
	if _, _, err := a.read(context.Background(), paged(devices, nil)); err != nil {
		t.Fatal(err)
	}
	if sessions.Count() != 1 || !sessions.Open("admin-10.77.0.10", time.Now()) {
		t.Fatalf("%d sessions after 10.77.0.11 left", sessions.Count())
	}
}

// keyed gives each device a key of its own, as borte-netd holds them.
func keyed(devices []netwire.PeerInfo) []netwire.PeerInfo {
	for i := range devices {
		devices[i].Key[0], devices[i].Key[1], devices[i].Key[31] = byte(i>>8), byte(i), 9
	}
	return devices
}

// Only a whole read hands borte-netd's devices on, and every one of them.
func TestOnlyAWholeReadHandsTheDevicesOn(t *testing.T) {
	devices := keyed(devicesAt("10.77.0.10", 20, "10.77.0.11"))
	var mu sync.Mutex
	// Every other read fails on its second page; whole counts those that
	// reached their last.
	reads, whole := 0, 0
	// began is the mark as the latest read began.
	var marked, began uint64
	netd := func(ctx context.Context, req netwire.Request) (netwire.Reply, error) {
		mu.Lock()
		defer mu.Unlock()
		if !req.After.IsValid() {
			reads++
			began = marked
		} else if reads%2 == 1 {
			return netwire.Reply{}, errors.New("borte-netd went away")
		}
		reply, err := paged(devices, nil)(ctx, req)
		if err == nil && !reply.More {
			whole++
		}
		return reply, err
	}
	var handed [][]netwire.PeerInfo
	var marks, begun []uint64
	// Each read hands seen the mark taken before it began.
	a := adminDevices{mark: func() uint64 { mu.Lock(); defer mu.Unlock(); marked++; return marked }, seen: func(_ context.Context, peers []netwire.PeerInfo, mark uint64) {
		mu.Lock()
		handed = append(handed, peers)
		marks, begun = append(marks, mark), append(begun, began)
		mu.Unlock()
	}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		a.keep(ctx, askFunc(netd), time.Millisecond, slog.New(slog.DiscardHandler))
		close(done)
	}()
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		mu.Lock()
		n := len(handed)
		mu.Unlock()
		if n >= 3 {
			break
		}
	}
	cancel()
	<-done
	mu.Lock()
	defer mu.Unlock()
	// The last whole read may end with the context, before it is handed on.
	if len(handed) < 3 || len(handed) > whole || len(handed) < whole-1 || reads < 2*len(handed) {
		t.Fatalf("%d reads, %d whole, %d handed on", reads, whole, len(handed))
	}
	for _, peers := range handed {
		if len(peers) != len(devices) || peers[0].Addr != devices[0].Addr || peers[19].Key != devices[19].Key {
			t.Fatalf("a read handed on %d devices", len(peers))
		}
	}
	// Each read took its own mark before it began, and handed it on.
	for i, m := range marks {
		if m == 0 || m != begun[i] || i > 0 && m <= marks[i-1] {
			t.Fatalf("marks handed on: %v", marks)
		}
	}
}

func TestKeepGrantsAdoptsTheDevicesAndSendsWhatTheyLack(t *testing.T) {
	db, err := store.Open(storetest.Dir(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ceil, err := ceiling.Parse([]byte("borte-ceiling v1\nallow 10.20.0.0/16 tcp 22\n"))
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var asked []netwire.Request
	var answer error
	netd := askFunc(func(_ context.Context, req netwire.Request) (netwire.Reply, error) {
		mu.Lock()
		defer mu.Unlock()
		if answer != nil {
			return netwire.Reply{}, answer
		}
		asked = append(asked, req)
		return netwire.Reply{Status: netwire.OK}, nil
	})
	now := time.Unix(1_800_000_000, 0)
	var logs syncBuffer
	log := slog.New(slog.NewTextHandler(&logs, nil))
	s := &grants.Syncer{Store: db, Ceiling: ceil, Netd: netd, Now: func() time.Time { return now }, Log: log}
	devices := keyed(devicesAt("10.77.0.40", 2))
	keepGrants(context.Background(), s, devices, s.Mark(), log)
	var kept []people.Device
	_ = db.View(func(tx *bolt.Tx) error { kept, err = people.Devices(tx); return err })
	if err != nil || len(kept) != 2 || len(asked) != 0 {
		t.Fatalf("%d kept, %d asked: %v", len(kept), len(asked), err)
	}
	// Rauf gets the first device and a group that opens a place: the next
	// read sends its grant.
	if err := db.Update(func(tx *bolt.Tx) error {
		w, err := places.ParseWhere("10.20.1.0/24:22")
		if err != nil {
			return err
		}
		pl, err := places.Add(tx, ceil, "Git", w, places.Guess(w), now)
		if err != nil {
			return err
		}
		g, err := people.AddGroup(tx, people.Opening{Window: people.DefaultWindow, Name: "Engineering", Places: []string{pl.ID}}, now)
		if err != nil {
			return err
		}
		p, err := people.Add(tx, people.Details{Name: "Rauf", Groups: []string{g.ID}}, now)
		if err != nil {
			return err
		}
		_, _, err = people.Assign(tx, kept[0].ID, p.ID, "Laptop")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	answer = errors.New("borte-netd went away")
	keepGrants(context.Background(), s, devices, s.Mark(), log)
	if !strings.Contains(logs.String(), "borte-netd did not take the grants Borte sent; it tries again") {
		t.Fatal(logs.String())
	}
	answer = nil
	keepGrants(context.Background(), s, devices, s.Mark(), log)
	if len(asked) != 1 || asked[0].Verb != netwire.Grant || asked[0].Addr != devices[0].Addr {
		t.Fatalf("%+v", asked)
	}
	// A read borte-netd could not have given changes nothing.
	keepGrants(context.Background(), s, append(devices, devices[0]), s.Mark(), log)
	if !strings.Contains(logs.String(), "keeping borte-netd's devices") {
		t.Fatal(logs.String())
	}
	_ = db.View(func(tx *bolt.Tx) error { kept, err = people.Devices(tx); return err })
	if len(kept) != 2 || kept[0].Name != "Laptop" {
		t.Fatalf("%+v", kept)
	}
	// A read marked before a page changed a device is left for the next.
	three := keyed(devicesAt("10.77.0.40", 3))
	mark := s.Mark()
	if err := s.Devices(func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	keepGrants(context.Background(), s, three, mark, log)
	_ = db.View(func(tx *bolt.Tx) error { kept, err = people.Devices(tx); return err })
	if len(kept) != 2 {
		t.Fatalf("a stale read was adopted: %d devices", len(kept))
	}
	keepGrants(context.Background(), s, three, s.Mark(), log)
	_ = db.View(func(tx *bolt.Tx) error { kept, err = people.Devices(tx); return err })
	if len(kept) != 3 {
		t.Fatalf("%d devices", len(kept))
	}
}

// A device the admin pages revoked leaves the set at once, by its address
// and key. A read that began before the drop leaves it out though
// borte-netd gave it; one that began after follows borte-netd again.
func TestARevokedDeviceLeavesTheSetAtOnce(t *testing.T) {
	held := keyed(devicesAt("10.77.0.10", 4, "10.77.0.11", "10.77.0.12"))
	at11, at12 := held[1], held[2]
	// revoke does what the pages do: borte-netd lets the device go, then
	// the set drops it.
	var a adminDevices
	revoke := func(d netwire.PeerInfo) {
		held = slices.DeleteFunc(slices.Clone(held), func(p netwire.PeerInfo) bool { return p.Key == d.Key })
		a.drop(d.Addr, d.Key)
	}
	if _, _, err := a.read(context.Background(), paged(held, nil)); err != nil {
		t.Fatal(err)
	}
	// Another key at its address takes nothing out.
	handedOut := a.peers()
	a.drop(at11.Addr, [32]byte{9})
	if !a.holds(at11.Addr, at11.Key) || !a.has(at11.Addr) || !slices.Equal(a.peers(), held) {
		t.Fatal("a drop of another key took the device out")
	}
	revoke(at11)
	if a.holds(at11.Addr, at11.Key) || a.has(at11.Addr) || !a.holds(at12.Addr, at12.Key) {
		t.Fatal("the revoked device is still in the set, or the other one left")
	}
	if len(handedOut) != 4 || handedOut[1] != at11 {
		t.Fatal("the drop changed a list already handed out")
	}
	if !slices.Equal(a.peers(), held) {
		t.Fatalf("the devices after the drop: %+v", a.peers())
	}

	// Two reads borte-netd answers with what it held as they began, just
	// before the pages revoke 10.77.0.12; they end one after the other.
	before := slices.Clone(held)
	var reads []chan struct{}
	var ended []chan error
	for range 2 {
		began, answer, done := make(chan struct{}), make(chan struct{}), make(chan error, 1)
		go func() {
			_, _, err := a.read(context.Background(), askFunc(func(ctx context.Context, req netwire.Request) (netwire.Reply, error) {
				close(began)
				<-answer
				return paged(before, nil)(ctx, req)
			}))
			done <- err
		}()
		<-began
		reads, ended = append(reads, answer), append(ended, done)
	}
	revoke(at12)
	for i := range reads {
		close(reads[i])
		if err := <-ended[i]; err != nil {
			t.Fatal(err)
		}
		if a.has(at12.Addr) || a.has(at11.Addr) || !slices.Equal(a.peers(), held) {
			t.Fatalf("read %d, which began before the drop, put the device back", i+1)
		}
	}
	// A read that began after it follows borte-netd: what it holds is in.
	// Were it to hold the device again, the drop would not hide it.
	again := append(slices.Clone(held), at12)
	slices.SortFunc(again, func(p, q netwire.PeerInfo) int { return p.Addr.Compare(q.Addr) })
	if _, _, err := a.read(context.Background(), paged(again, nil)); err != nil {
		t.Fatal(err)
	}
	if !a.holds(at12.Addr, at12.Key) || len(a.dropped) != 0 {
		t.Fatalf("a read after the drop: in the set %v, %d drops kept", a.has(at12.Addr), len(a.dropped))
	}
}

// begun starts a read that borte-netd answers with what it held as the read
// began, and returns what lets it end.
func begun(t *testing.T, a *adminDevices, held []netwire.PeerInfo) (end func()) {
	t.Helper()
	held = slices.Clone(held)
	began, answer, done := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	go func() {
		_, _, err := a.read(context.Background(), askFunc(func(ctx context.Context, req netwire.Request) (netwire.Reply, error) {
			close(began)
			<-answer
			return paged(held, nil)(ctx, req)
		}))
		done <- err
	}()
	<-began
	return func() {
		t.Helper()
		close(answer)
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
}

// What the admin pages change while borted's first read is under way is
// kept by that read.
func TestAChangeDuringTheFirstReadIsKept(t *testing.T) {
	all := keyed(devicesAt("10.77.0.10", 4, "10.77.0.10", "10.77.0.11"))
	held, gone, added := []netwire.PeerInfo{all[0], all[1], all[3]}, all[1], all[2]
	var a adminDevices
	end := begun(t, &a, held)
	a.drop(gone.Addr, gone.Key)
	a.add(added.Addr, added.Key)
	if a.peers() != nil || a.has(gone.Addr) || a.enrolled(added.Addr, added.Key) {
		t.Fatal("a list before the first read")
	}
	end()
	if want := []netwire.PeerInfo{all[0], added, all[3]}; !slices.Equal(a.peers(), want) || a.has(gone.Addr) || !a.has(all[0].Addr) {
		t.Fatalf("after the first read: %+v", a.peers())
	}
}

// A device the admin pages enrolled is among the devices at once, in its
// place by address and in no list already handed out, and never in the
// admin-device set. A read that began before it was added keeps it, though
// borte-netd did not give it; one that began after follows borte-netd.
func TestAnAddedDeviceIsHeldAtOnceAndAnEarlierReadKeepsIt(t *testing.T) {
	all := keyed(devicesAt("10.77.0.10", 6, "10.77.0.10"))
	first, held, last := all[1], []netwire.PeerInfo{all[0], all[2], all[4]}, all[5]
	var a adminDevices
	are := func(when string, want ...netwire.PeerInfo) {
		t.Helper()
		if !slices.Equal(a.peers(), want) {
			t.Fatalf("%s: %+v", when, a.peers())
		}
		if a.has(first.Addr) || a.has(all[3].Addr) || a.has(last.Addr) || !a.has(all[0].Addr) {
			t.Fatalf("%s: a device the pages added is in the admin-device set, or its own left", when)
		}
	}
	if _, _, err := a.read(context.Background(), paged(held, nil)); err != nil {
		t.Fatal(err)
	}
	end, second := begun(t, &a, held), begun(t, &a, held)
	handedOut := a.peers()
	a.add(last.Addr, last.Key)
	a.add(first.Addr, first.Key)
	a.add(held[1].Addr, [32]byte{7}) // an address borte-netd has another device at
	if !slices.Equal(handedOut, held) {
		t.Fatal("adding a device changed a list already handed out")
	}
	want := []netwire.PeerInfo{all[0], first, all[2], all[4], last}
	are("at once", want...)
	end()
	are("after a read that began before", want...)
	// One of them is unlocked, and another revoked: the read that ends now
	// began before all of it.
	a.window(last.Addr, last.Key, 6000)
	a.drop(first.Addr, first.Key)
	second()
	unlocked := last
	unlocked.Unlocked = 6000
	are("after the unlock, the revocation and an earlier read", all[0], all[2], all[4], unlocked)

	// Revoked and enrolled again at the same address, it is held, locked.
	end = begun(t, &a, held)
	a.window(last.Addr, last.Key, 7000)
	a.drop(last.Addr, last.Key)
	a.add(last.Addr, last.Key)
	are("enrolled again", all[0], all[2], all[4], last)
	end()
	are("enrolled again, after an earlier read", all[0], all[2], all[4], last)
	if !a.enrolled(last.Addr, last.Key) {
		t.Fatal("a device enrolled again is not enrolled")
	}
	// A read that began after them all follows borte-netd, and forgets them.
	if _, _, err := a.read(context.Background(), paged(held, nil)); err != nil {
		t.Fatal(err)
	}
	are("a later read", held...)
	if len(a.added) != 0 || len(a.dropped) != 0 || len(a.noted) != 0 {
		t.Fatalf("kept after a later read: %d added, %d dropped, %d windows", len(a.added), len(a.dropped), len(a.noted))
	}
}

// Root's socket reads the set after its changes while keep may be reading
// too: an earlier read that ends later does not undo a later one.
func TestAnEarlierReadDoesNotUndoALaterOne(t *testing.T) {
	sessions := &session.Store{}
	a := adminDevices{sessions: sessions}
	before := keyed(devicesAt("10.77.0.10", 3, "10.77.0.11"))
	after := keyed(devicesAt("10.77.0.10", 3))
	if _, _, err := sessions.Start("admin", before[1].Addr, before[1].Key, time.Now(), true); err != nil {
		t.Fatal(err)
	}
	began, answer := make(chan struct{}), make(chan struct{})
	slow := askFunc(func(ctx context.Context, req netwire.Request) (netwire.Reply, error) {
		close(began)
		<-answer
		return paged(before, nil)(ctx, req)
	})
	done := make(chan error, 1)
	go func() {
		_, _, err := a.read(context.Background(), slow)
		done <- err
	}()
	<-began
	// 10.77.0.11 left the set meanwhile, and a later read says so first.
	if _, _, err := a.read(context.Background(), paged(after, nil)); err != nil {
		t.Fatal(err)
	}
	if a.has(after[1].Addr) || sessions.Count() != 0 {
		t.Fatalf("the later read: in the set %v, %d sessions", a.has(after[1].Addr), sessions.Count())
	}
	close(answer)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if a.has(before[1].Addr) || len(a.peers()) != 3 || a.peers()[1].Admin {
		t.Fatal("an earlier read that ended later undid the later one")
	}
}

// A device is enrolled, admin device or not, if borte-netd held it at the
// last whole read, by its address and key, and the pages did not revoke it
// since: root is told whether a removed admin's device stays enrolled.
func TestTheSetSaysWhichDevicesStayEnrolled(t *testing.T) {
	held := keyed(devicesAt("10.77.0.10", 4, "10.77.0.11"))
	plain, admin, other := held[0], held[1], held[2]
	var a adminDevices
	if a.enrolled(plain.Addr, plain.Key) {
		t.Fatal("enrolled before any read")
	}
	if _, _, err := a.read(context.Background(), paged(held, nil)); err != nil {
		t.Fatal(err)
	}
	if !a.enrolled(plain.Addr, plain.Key) || !a.enrolled(admin.Addr, admin.Key) {
		t.Fatal("a device borte-netd holds is not enrolled")
	}
	if a.enrolled(plain.Addr, admin.Key) || a.enrolled(netip.MustParseAddr("10.77.0.20"), plain.Key) {
		t.Fatal("a device known by its address or by its key alone is enrolled")
	}
	// A drop of another key at an address leaves its device enrolled.
	a.drop(other.Addr, [32]byte{9})
	if !a.enrolled(other.Addr, other.Key) {
		t.Fatal("a drop of another key ended the device's enrolment")
	}
	// The pages revoke the admin device: the read the set came from still
	// holds it, but it is no longer enrolled.
	a.drop(admin.Addr, admin.Key)
	if a.enrolled(admin.Addr, admin.Key) || !a.enrolled(plain.Addr, plain.Key) {
		t.Fatal("a drop did not end the admin device's enrolment alone")
	}
	// A later read that no longer holds the first two.
	if _, _, err := a.read(context.Background(), paged(slices.Clone(held[2:]), nil)); err != nil {
		t.Fatal(err)
	}
	if a.enrolled(plain.Addr, plain.Key) || a.enrolled(admin.Addr, admin.Key) || !a.enrolled(other.Addr, other.Key) {
		t.Fatal("a later read is not followed")
	}
}

// A window borte-netd took is said at once, on the device that holds that
// key at its address alone, without changing a list already handed out. A
// read that began before it keeps it; one that began after it follows
// borte-netd.
func TestAWindowIsSaidAtOnceAndAnEarlierReadKeepsIt(t *testing.T) {
	held := keyed(devicesAt("10.77.0.10", 3))
	phone := held[1]
	var a adminDevices
	a.window(phone.Addr, phone.Key, 5000) // before any read: nothing to change
	if _, _, err := a.read(context.Background(), paged(held, nil)); err != nil {
		t.Fatal(err)
	}
	windows := func() []int64 {
		var out []int64
		for _, p := range a.peers() {
			out = append(out, p.Unlocked)
		}
		return out
	}
	handedOut := a.peers()
	a.window(phone.Addr, phone.Key, 6000)
	a.window(held[2].Addr, [32]byte{9}, 7000) // another key at that address
	if got := windows(); !slices.Equal(got, []int64{0, 6000, 0}) {
		t.Fatalf("after the unlock: %v", got)
	}
	if handedOut[1].Unlocked != 0 {
		t.Fatal("the unlock changed a list already handed out")
	}

	// A read borte-netd answers as it began, before the lock below.
	began, answer, done := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	go func() {
		_, _, err := a.read(context.Background(), askFunc(func(ctx context.Context, req netwire.Request) (netwire.Reply, error) {
			close(began)
			<-answer
			return paged(held, nil)(ctx, req)
		}))
		done <- err
	}()
	<-began
	a.window(phone.Addr, phone.Key, 0)
	close(answer)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if got := windows(); !slices.Equal(got, []int64{0, 0, 0}) {
		t.Fatalf("a read that began before the lock: %v", got)
	}
	// A read that began after both follows borte-netd, and forgets them.
	again := slices.Clone(held)
	again[1].Unlocked = 8000
	if _, _, err := a.read(context.Background(), paged(again, nil)); err != nil {
		t.Fatal(err)
	}
	if got := windows(); !slices.Equal(got, []int64{0, 8000, 0}) || len(a.noted) != 0 {
		t.Fatalf("a later read: %v, %d windows kept", got, len(a.noted))
	}
}
