package netd

import (
	"net/netip"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/denyfirst/borte/internal/netwire"
)

func enrolAt(t *testing.T, e *Engine, n byte, addr string, until int64) netip.Addr {
	t.Helper()
	a := netip.MustParseAddr(addr)
	if r := do(e, netwire.Request{Verb: netwire.AddPeer, Key: keyN(n), Addr: a, Until: until, WithPSK: true}); r.Status != netwire.OK {
		t.Fatalf("enrolling %v: %+v", a, r)
	}
	return a
}

// Only an enrolled device joins the admin-device set: an address no device
// holds is not found, and one no device may have is invalid. Asking twice
// changes nothing the second time.
func TestAdminsAreEnrolledDevicesOnly(t *testing.T) {
	e, a, clk := newTestEngine(t)
	for addr, want := range map[string]netwire.Status{
		"10.77.0.9":   netwire.NotFound, // in the block, but no device holds it
		"10.77.0.2":   netwire.Invalid,  // the admin page's own address
		"10.77.0.0":   netwire.Invalid,  // the block's first address
		"10.20.1.5":   netwire.Invalid,  // outside the tunnel
		"10.77.0.255": netwire.Invalid,  // the block's broadcast address
	} {
		for _, verb := range []netwire.Verb{netwire.AddAdmin, netwire.RemoveAdmin} {
			if r := do(e, netwire.Request{Verb: verb, Addr: netip.MustParseAddr(addr)}); r.Status != want {
				t.Errorf("verb %d for %s: %d, want %d", verb, addr, r.Status, want)
			}
		}
	}
	if len(a.applied) != 0 {
		t.Fatalf("a refused admission reached the kernel: %+v", a.applied)
	}

	until := clk.at(30 * 24 * time.Hour)
	dev := enrolAt(t, e, 1, "10.77.0.5", until)
	if r := do(e, netwire.Request{Verb: netwire.AddAdmin, Addr: dev}); r.Status != netwire.OK {
		t.Fatalf("AddAdmin: %+v", r)
	}
	if got, want := a.last(), []Change{{Op: OpAdmit, Addr: dev, Until: until}}; !reflect.DeepEqual(got, want) {
		t.Fatalf("AddAdmin made %+v, want %+v", got, want)
	}
	n := len(a.applied)
	if r := do(e, netwire.Request{Verb: netwire.AddAdmin, Addr: dev}); r.Status != netwire.OK || len(a.applied) != n {
		t.Fatalf("a second AddAdmin: %+v, %d kernel batches", r, len(a.applied)-n)
	}
	if r := do(e, netwire.Request{Verb: netwire.RemoveAdmin, Addr: dev}); r.Status != netwire.OK {
		t.Fatalf("RemoveAdmin: %+v", r)
	}
	if got, want := a.last(), []Change{{Op: OpUnadmit, Addr: dev}}; !reflect.DeepEqual(got, want) {
		t.Fatalf("RemoveAdmin made %+v, want %+v", got, want)
	}
	n = len(a.applied)
	if r := do(e, netwire.Request{Verb: netwire.RemoveAdmin, Addr: dev}); r.Status != netwire.OK || len(a.applied) != n {
		t.Fatalf("a second RemoveAdmin: %+v, %d kernel batches", r, len(a.applied)-n)
	}
}

// A refused kernel change leaves the device as it was.
func TestAnAdmissionTheKernelRefusesIsNotKept(t *testing.T) {
	e, a, _ := newTestEngine(t)
	dev := enrolAt(t, e, 1, "10.77.0.5", 0)
	a.fail = true
	if r := do(e, netwire.Request{Verb: netwire.AddAdmin, Addr: dev}); r.Status != netwire.Failed {
		t.Fatalf("AddAdmin with the kernel refusing: %+v", r)
	}
	if e.s.peers[keyN(1)].admin {
		t.Fatal("the engine kept an admission the kernel refused")
	}
}

// Every way a device leaves takes it out of the admin-device set:
// revocation, expiry and "Everyone out". A new device at the same address
// after quarantine is not an admin.
func TestLeavingTakesADeviceOutOfTheAdminSet(t *testing.T) {
	unadmits := func(changes []Change, dev netip.Addr) bool {
		for _, c := range changes {
			if c.Op == OpUnadmit && c.Addr == dev {
				return true
			}
		}
		return false
	}
	for name, leave := range map[string]func(*Engine, *clock) []Change{
		"revoked": func(e *Engine, _ *clock) []Change {
			do(e, netwire.Request{Verb: netwire.RemovePeer, Key: keyN(1)})
			return nil
		},
		"expired": func(e *Engine, clk *clock) []Change {
			clk.add(2 * time.Hour)
			if err := e.Sweep(); err != nil {
				panic(err)
			}
			return nil
		},
		"everyone out": func(e *Engine, _ *clock) []Change {
			do(e, netwire.Request{Verb: netwire.RotateServerKey})
			return nil
		},
	} {
		e, a, clk := newTestEngine(t)
		dev := enrolAt(t, e, 1, "10.77.0.5", clk.at(time.Hour))
		do(e, netwire.Request{Verb: netwire.AddAdmin, Addr: dev})
		leave(e, clk)
		if !unadmits(a.last(), dev) {
			t.Errorf("%s: the device stayed in the admin-device set: %+v", name, a.last())
		}
		if _, still := e.s.byAddr[dev]; still {
			t.Errorf("%s: the device is still enrolled", name)
		}
	}

	e, _, clk := newTestEngine(t)
	dev := enrolAt(t, e, 1, "10.77.0.5", 0)
	do(e, netwire.Request{Verb: netwire.AddAdmin, Addr: dev})
	do(e, netwire.Request{Verb: netwire.RemovePeer, Key: keyN(1)})
	clk.add(QuarantineFor + time.Minute)
	if err := e.Sweep(); err != nil {
		t.Fatal(err)
	}
	enrolAt(t, e, 2, "10.77.0.5", 0)
	if e.s.peers[keyN(2)].admin {
		t.Fatal("a new device at an old admin's address is an admin")
	}
}

// The kernel ends an admin device's membership when its enrolment ends, so
// a new end, earlier or later, moves the membership's end too.
func TestANewEndMovesTheAdminMembership(t *testing.T) {
	e, a, clk := newTestEngine(t)
	dev := enrolAt(t, e, 1, "10.77.0.5", clk.at(time.Hour))
	do(e, netwire.Request{Verb: netwire.AddAdmin, Addr: dev})
	for _, until := range []int64{clk.at(10 * time.Minute), clk.at(48 * time.Hour), 0} {
		if r := do(e, netwire.Request{Verb: netwire.SetExpiry, Key: keyN(1), Until: until}); r.Status != netwire.OK {
			t.Fatalf("SetExpiry: %+v", r)
		}
		want := []Change{{Op: OpUnadmit, Addr: dev}, {Op: OpAdmit, Addr: dev, Until: until}}
		if got := a.last(); !reflect.DeepEqual(got, want) {
			t.Fatalf("SetExpiry to %d made %+v, want %+v", until, got, want)
		}
	}
	// A device that is not an admin gets no admission from a new end.
	other := enrolAt(t, e, 2, "10.77.0.6", 0)
	n := len(a.applied)
	do(e, netwire.Request{Verb: netwire.SetExpiry, Key: keyN(2), Until: clk.at(time.Hour)})
	for _, batch := range a.applied[n:] {
		for _, c := range batch {
			if c.Addr == other && (c.Op == OpAdmit || c.Op == OpUnadmit) {
				t.Fatalf("a new end touched the admin set for a plain device: %+v", c)
			}
		}
	}
}

// An admin device is an admin again after a restart, in the kernel too.
func TestAdminDevicesSurviveARestart(t *testing.T) {
	e, _, clk := newTestEngine(t)
	until := clk.at(24 * time.Hour)
	dev := enrolAt(t, e, 1, "10.77.0.5", until)
	enrolAt(t, e, 2, "10.77.0.6", 0)
	do(e, netwire.Request{Verb: netwire.AddAdmin, Addr: dev})
	saved, err := EncodeSnapshot(e.s.snapshot())
	if err != nil {
		t.Fatal(err)
	}
	snap, err := DecodeSnapshot(saved)
	if err != nil {
		t.Fatal(err)
	}
	e2, a2, _ := newTestEngine(t)
	if err := e2.Restore(snap); err != nil {
		t.Fatal(err)
	}
	var admits []Change
	for _, c := range a2.last() {
		if c.Op == OpAdmit || c.Op == OpUnadmit {
			admits = append(admits, c)
		}
	}
	if want := []Change{{Op: OpAdmit, Addr: dev, Until: until}}; !reflect.DeepEqual(admits, want) {
		t.Fatalf("a restart admitted %+v, want %+v", admits, want)
	}
	if !e2.s.peers[keyN(1)].admin || e2.s.peers[keyN(2)].admin {
		t.Fatal("a restart changed who is an admin")
	}
}

// Peers answers pages of at most PeersPerReply devices in address order,
// each with WireGuard's counters, and never a preshared key. Asking changes
// nothing, and every page is one the wire accepts.
func TestPeersAnswersEveryDeviceInPages(t *testing.T) {
	e, a, clk := newTestEngine(t)
	var all []netip.Addr
	for i := range 19 {
		all = append(all, enrolAt(t, e, byte(i+1), netip.AddrFrom4([4]byte{10, 77, 0, byte(200 - 7*i)}).String(), 0))
	}
	do(e, netwire.Request{Verb: netwire.AddAdmin, Addr: all[3]})
	handshake := clk.t.Add(-2 * time.Minute).Unix()
	a.stats = map[[32]byte]PeerStats{
		keyN(4): {Handshake: handshake, Received: 1 << 33, Sent: 4096, Endpoint: netip.MustParseAddrPort("[::ffff:203.0.113.77]:51820")},
		keyN(5): {Handshake: -5, Endpoint: netip.MustParseAddrPort("0.0.0.0:51820")},
	}
	n := len(a.applied)

	var seen []netip.Addr
	req := netwire.Request{Verb: netwire.Peers}
	for pages := 1; ; pages++ {
		r := do(e, req)
		if r.Status != netwire.OK || r.PSK != [32]byte{} || r.ServerKey != [32]byte{} {
			t.Fatalf("page %d: %+v", pages, r)
		}
		if _, err := netwire.EncodeReply(req, r); err != nil {
			t.Fatalf("page %d is one the wire refuses: %v", pages, err)
		}
		for _, p := range r.Peers {
			seen = append(seen, p.Addr)
			switch p.Key {
			case keyN(4):
				if !p.Admin || p.Handshake != handshake || p.Received != 1<<33 || p.Sent != 4096 ||
					p.Endpoint != netip.MustParseAddrPort("203.0.113.77:51820") {
					t.Errorf("the admin device's page entry: %+v", p)
				}
			case keyN(5):
				if p.Handshake != 0 || p.Endpoint != (netip.AddrPort{}) {
					t.Errorf("a nonsense handshake or endpoint was passed on: %+v", p)
				}
			default:
				if p.Admin {
					t.Errorf("%v is not an admin: %+v", p.Addr, p)
				}
			}
		}
		if !r.More {
			if pages != 3 {
				t.Fatalf("%d pages for 19 devices, want 3", pages)
			}
			break
		}
		req.After = r.Peers[len(r.Peers)-1].Addr
	}
	want := append([]netip.Addr(nil), all...)
	slices.SortFunc(want, netip.Addr.Compare)
	if !reflect.DeepEqual(seen, want) {
		t.Fatalf("the pages held %v, want %v", seen, want)
	}
	if len(a.applied) != n {
		t.Fatal("Peers changed the kernel")
	}

	// Exactly a full page says there is no more; an unknown start still
	// pages from the next address; a failing read is Failed.
	e2, a2, _ := newTestEngine(t)
	for i := range netwire.PeersPerReply {
		enrolAt(t, e2, byte(i+1), netip.AddrFrom4([4]byte{10, 77, 0, byte(20 + i)}).String(), 0)
	}
	if r := do(e2, netwire.Request{Verb: netwire.Peers}); len(r.Peers) != netwire.PeersPerReply || r.More {
		t.Fatalf("a full last page: %d devices, more %v", len(r.Peers), r.More)
	}
	if r := do(e2, netwire.Request{Verb: netwire.Peers, After: netip.MustParseAddr("10.77.0.24")}); len(r.Peers) != 3 || r.Peers[0].Addr != netip.MustParseAddr("10.77.0.25") {
		t.Fatalf("a page after an unknown address: %+v", r.Peers)
	}
	if r := do(e2, netwire.Request{Verb: netwire.Peers, After: netip.MustParseAddr("10.77.0.27")}); r.Status != netwire.OK || r.Peers != nil || r.More {
		t.Fatalf("a page after the last device: %+v", r)
	}
	a2.fail = true
	if r := do(e2, netwire.Request{Verb: netwire.Peers}); !reflect.DeepEqual(r, netwire.Reply{Status: netwire.Failed}) {
		t.Fatalf("a failing read: %+v", r)
	}
}

// Peers says when each device's unlock window ends while it is open, so the
// pages can say so: a new window replaces the old, a lock ends it, and a
// window past its end reads as locked before the sweep takes it away.
func TestPeersSayWhenEachWindowEnds(t *testing.T) {
	e, _, clk := newTestEngine(t)
	hour := enrolAt(t, e, 1, "10.77.0.10", 0)
	short := enrolAt(t, e, 2, "10.77.0.11", 0)
	never := enrolAt(t, e, 3, "10.77.0.12", 0)
	unlock := func(addr netip.Addr, n byte, d time.Duration) {
		t.Helper()
		if r := do(e, netwire.Request{Verb: netwire.Unlock, Key: keyN(n), Addr: addr, Until: clk.at(d)}); r.Status != netwire.OK {
			t.Fatalf("unlocking %v: %+v", addr, r)
		}
	}
	windows := func() map[netip.Addr]int64 {
		t.Helper()
		req := netwire.Request{Verb: netwire.Peers}
		r := do(e, req)
		if _, err := netwire.EncodeReply(req, r); err != nil || r.Status != netwire.OK || r.More {
			t.Fatalf("Peers: %+v, %v", r, err)
		}
		out := map[netip.Addr]int64{}
		for _, p := range r.Peers {
			out[p.Addr] = p.Unlocked
		}
		return out
	}
	unlock(hour, 1, 10*time.Hour)
	unlock(hour, 1, time.Hour) // a new window replaces the old one
	unlock(short, 2, 10*time.Minute)
	if got, want := windows(), map[netip.Addr]int64{hour: clk.at(time.Hour), short: clk.at(10 * time.Minute), never: 0}; !reflect.DeepEqual(got, want) {
		t.Fatalf("the windows: %v, want %v", got, want)
	}
	if r := do(e, netwire.Request{Verb: netwire.Lock, Addr: hour}); r.Status != netwire.OK {
		t.Fatalf("locking: %+v", r)
	}
	clk.add(10 * time.Minute) // the short window ends now, not yet swept
	if got, want := windows(), map[netip.Addr]int64{hour: 0, short: 0, never: 0}; !reflect.DeepEqual(got, want) {
		t.Fatalf("after a lock and an end: %v, want %v", got, want)
	}
}
