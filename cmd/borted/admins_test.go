package main

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/denyfirst/borte/internal/netwire"
	"github.com/denyfirst/borte/internal/session"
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
		if _, _, err := sessions.Start("admin-"+addr, netip.MustParseAddr(addr), [32]byte{key}, time.Now()); err != nil {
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
