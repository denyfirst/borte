package netd

import (
	"context"
	"errors"
	"net/netip"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/denyfirst/borte/internal/ceiling"
	"github.com/denyfirst/borte/internal/netwire"
)

const testCeiling = `borte-ceiling v1
allow 10.20.0.0/16 tcp 22,443
allow 10.20.5.10/32 tcp 8080
allow 10.20.0.0/16 udp 53
`

var (
	serverKey = [32]byte{0x5e, 1}
	newKey    = [32]byte{0x5e, 2}
	tunnel    = Tunnel{Block: netip.MustParsePrefix("10.77.0.0/24"), Gateway: []netip.Addr{netip.MustParseAddr("10.77.0.1"), netip.MustParseAddr("10.77.0.2"), netip.MustParseAddr("10.77.0.3")}}
	start     = time.Date(2027, 1, 4, 9, 0, 0, 0, time.UTC)
)

type fakeApplier struct {
	applied   [][]Change
	fail      bool // everything fails
	applyFail bool // only Apply fails
	statsFail bool // only Stats fails
	rotated   int
	cleared   int // calls of RemovePeers
	stats     map[[32]byte]PeerStats
}

func (a *fakeApplier) Apply(changes []Change) error {
	if a.fail || a.applyFail {
		return errors.New("kernel says no")
	}
	a.applied = append(a.applied, changes)
	return nil
}

func (a *fakeApplier) RemovePeers() error {
	if a.fail {
		return errors.New("kernel says no")
	}
	a.cleared++
	return nil
}

func (a *fakeApplier) RotateServerKey() ([32]byte, error) {
	if a.fail {
		return [32]byte{}, errors.New("kernel says no")
	}
	a.rotated++
	return newKey, nil
}

func (a *fakeApplier) Stats() (map[[32]byte]PeerStats, error) {
	if a.fail || a.statsFail {
		return nil, errors.New("kernel says no")
	}
	return a.stats, nil
}

func (a *fakeApplier) last() []Change {
	if len(a.applied) == 0 {
		return nil
	}
	return a.applied[len(a.applied)-1]
}

type clock struct{ t time.Time }

func (c *clock) now() time.Time           { return c.t }
func (c *clock) add(d time.Duration)      { c.t = c.t.Add(d) }
func (c *clock) at(d time.Duration) int64 { return c.t.Add(d).Unix() }

func newTestEngine(t *testing.T) (*Engine, *fakeApplier, *clock) {
	t.Helper()
	c, err := ceiling.Parse([]byte(testCeiling))
	if err != nil {
		t.Fatal(err)
	}
	a, clk := &fakeApplier{}, &clock{start}
	e, err := NewEngine(c, tunnel, serverKey, a, clk.now, nil)
	if err != nil {
		t.Fatal(err)
	}
	return e, a, clk
}

func do(e *Engine, r netwire.Request) netwire.Reply {
	return e.Handle(context.Background(), r.Verb.Socket(), r)
}

func keyN(n byte) [32]byte { return [32]byte{0xd0, n} }

func ssh(addr netip.Addr) netwire.Request {
	return netwire.Request{Verb: netwire.Grant, Addr: addr, Proto: ceiling.TCP, Network: netip.MustParsePrefix("10.20.1.0/24"),
		Ports: []ceiling.PortRange{{First: 22, Last: 22}}, NeedsUnlock: true}
}

func TestEngineEnrolsAndRevokesInFourSteps(t *testing.T) {
	e, a, clk := newTestEngine(t)
	dev := netip.MustParseAddr("10.77.0.10")
	r := do(e, netwire.Request{Verb: netwire.AddPeer, Key: keyN(1), Addr: dev, WithPSK: true})
	if r.Status != netwire.OK || r.ServerKey != serverKey || r.PSK == [32]byte{} {
		t.Fatalf("AddPeer: %+v", r)
	}
	if got := a.last(); len(got) != 1 || got[0].Op != OpAddPeer || !got[0].HasPSK || got[0].PSK != r.PSK || got[0].Addr != dev {
		t.Fatalf("AddPeer changes: %+v", got)
	}
	// A second device gets a different preshared key.
	if r2 := do(e, netwire.Request{Verb: netwire.AddPeer, Key: keyN(2), Addr: netip.MustParseAddr("10.77.0.11"), WithPSK: true}); r2.PSK == r.PSK {
		t.Fatal("two devices got the same preshared key")
	}
	if r := do(e, ssh(dev)); r.Status != netwire.OK {
		t.Fatalf("Grant: %+v", r)
	}
	if r := do(e, netwire.Request{Verb: netwire.Unlock, Key: keyN(1), Addr: dev, Until: clk.at(10 * time.Hour)}); r.Status != netwire.OK {
		t.Fatalf("Unlock: %+v", r)
	}

	if r := do(e, netwire.Request{Verb: netwire.RemovePeer, Key: keyN(1)}); r.Status != netwire.OK {
		t.Fatalf("RemovePeer: %+v", r)
	}
	var ops []Op
	for _, c := range a.last() {
		ops = append(ops, c.Op)
		if c.Addr != dev {
			t.Fatalf("revocation touched another device: %+v", c)
		}
	}
	if want := []Op{OpRemovePeer, OpDisallow, OpLock, OpDropConnections}; !reflect.DeepEqual(ops, want) {
		t.Fatalf("revocation steps %v, want %v", ops, want)
	}

	// The address is in quarantine for a day, then free again.
	again := netwire.Request{Verb: netwire.AddPeer, Key: keyN(3), Addr: dev}
	if r := do(e, again); r.Status != netwire.Invalid {
		t.Fatalf("a quarantined address was reused: %+v", r)
	}
	clk.add(QuarantineFor + time.Second)
	if r := do(e, again); r.Status != netwire.OK {
		t.Fatalf("after quarantine: %+v", r)
	}
	// The revoked key and its grants are gone.
	if r := do(e, netwire.Request{Verb: netwire.RemovePeer, Key: keyN(1)}); r.Status != netwire.NotFound {
		t.Fatalf("a revoked key was still known: %+v", r)
	}
}

func TestEngineRefusesGrantsOutsideTheCeiling(t *testing.T) {
	e, a, _ := newTestEngine(t)
	dev := netip.MustParseAddr("10.77.0.10")
	do(e, netwire.Request{Verb: netwire.AddPeer, Key: keyN(1), Addr: dev})
	applied := len(a.applied)
	for name, r := range map[string]netwire.Request{
		"a wider network":        {Verb: netwire.Grant, Addr: dev, Proto: ceiling.TCP, Network: netip.MustParsePrefix("10.20.0.0/15"), Ports: []ceiling.PortRange{{First: 22, Last: 22}}},
		"another port":           {Verb: netwire.Grant, Addr: dev, Proto: ceiling.TCP, Network: netip.MustParsePrefix("10.20.1.0/24"), Ports: []ceiling.PortRange{{First: 23, Last: 23}}},
		"another protocol":       {Verb: netwire.Grant, Addr: dev, Proto: ceiling.UDP, Network: netip.MustParsePrefix("10.20.1.0/24"), Ports: []ceiling.PortRange{{First: 22, Last: 22}}},
		"the tunnel itself":      {Verb: netwire.Grant, Addr: dev, Proto: ceiling.TCP, Network: netip.MustParsePrefix("10.77.0.0/24"), Ports: []ceiling.PortRange{{First: 22, Last: 22}}},
		"a backend outside":      {Verb: netwire.AddWebPlace, Place: 1, Backend: netip.MustParseAddrPort("10.20.5.11:8080")},
		"a backend port outside": {Verb: netwire.AddWebPlace, Place: 1, Backend: netip.MustParseAddrPort("10.20.5.10:8081")},
	} {
		if r := do(e, r); r.Status != netwire.Refused {
			t.Errorf("%s: %+v, want Refused", name, r)
		}
	}
	if len(a.applied) != applied {
		t.Fatal("a refused request reached the kernel")
	}
	if r := do(e, ssh(netip.MustParseAddr("10.77.0.99"))); r.Status != netwire.NotFound {
		t.Fatalf("a grant for an unknown device: %+v", r)
	}
	// Inside, it works, and a repeated grant replaces the old one.
	if r := do(e, ssh(dev)); r.Status != netwire.OK {
		t.Fatalf("a grant inside: %+v", r)
	}
	if r := do(e, ssh(dev)); r.Status != netwire.OK || len(a.last()) != 2 || a.last()[0].Op != OpDisallow || a.last()[1].Op != OpAllow {
		t.Fatalf("a repeated grant: %+v, %+v", r, a.last())
	}
}

func TestEngineRefusesAddressesOutsideTheTunnel(t *testing.T) {
	e, _, _ := newTestEngine(t)
	do(e, netwire.Request{Verb: netwire.AddPeer, Key: keyN(1), Addr: netip.MustParseAddr("10.77.0.10")})
	for name, r := range map[string]netwire.Request{
		"outside the block":                  {Verb: netwire.AddPeer, Key: keyN(2), Addr: netip.MustParseAddr("10.20.0.10")},
		"the pages' address":                 {Verb: netwire.AddPeer, Key: keyN(2), Addr: netip.MustParseAddr("10.77.0.1")},
		"the places' address":                {Verb: netwire.AddPeer, Key: keyN(2), Addr: netip.MustParseAddr("10.77.0.3")},
		"the block's first":                  {Verb: netwire.AddPeer, Key: keyN(2), Addr: netip.MustParseAddr("10.77.0.0")},
		"the broadcast":                      {Verb: netwire.AddPeer, Key: keyN(2), Addr: netip.MustParseAddr("10.77.0.255")},
		"an address in use":                  {Verb: netwire.AddPeer, Key: keyN(2), Addr: netip.MustParseAddr("10.77.0.10")},
		"a key in use":                       {Verb: netwire.AddPeer, Key: keyN(1), Addr: netip.MustParseAddr("10.77.0.12")},
		"an IPv6 network for an IPv4 device": {Verb: netwire.Grant, Addr: netip.MustParseAddr("10.77.0.10"), Proto: ceiling.TCP, Network: netip.MustParsePrefix("fd20:1::/64"), Ports: []ceiling.PortRange{{First: 22, Last: 22}}},
		"a backend in the tunnel":            {Verb: netwire.AddWebPlace, Place: 1, Backend: netip.MustParseAddrPort("10.77.0.10:8080")},
	} {
		if r := do(e, r); r.Status != netwire.Invalid {
			t.Errorf("%s: %+v, want Invalid", name, r)
		}
	}
	if r := do(e, netwire.Request{Verb: netwire.AddPeer, Key: keyN(2), Addr: netip.MustParseAddr("10.77.0.254")}); r.Status != netwire.OK {
		t.Fatalf("the last usable address: %+v", r)
	}
}

func TestEngineRefusesPastAndOverlongTimes(t *testing.T) {
	e, a, clk := newTestEngine(t)
	dev := netip.MustParseAddr("10.77.0.10")
	if r := do(e, netwire.Request{Verb: netwire.AddPeer, Key: keyN(9), Addr: netip.MustParseAddr("10.77.0.9"), Until: clk.at(-time.Second)}); r.Status != netwire.Invalid {
		t.Fatalf("an enrolment that already ended: %+v", r)
	}
	do(e, netwire.Request{Verb: netwire.AddPeer, Key: keyN(1), Addr: dev, Until: clk.at(8 * time.Hour)})
	grant := ssh(dev)
	grant.Until = clk.at(0)
	for name, r := range map[string]netwire.Request{
		"an unlock that already ended":    {Verb: netwire.Unlock, Key: keyN(1), Addr: dev, Until: clk.at(-time.Second)},
		"an unlock ending now":            {Verb: netwire.Unlock, Key: keyN(1), Addr: dev, Until: clk.at(0)},
		"an unlock past the device's end": {Verb: netwire.Unlock, Key: keyN(1), Addr: dev, Until: clk.at(9 * time.Hour)},
		"a grant ending now":              grant,
		"an expiry in the past":           {Verb: netwire.SetExpiry, Key: keyN(1), Until: clk.at(-time.Hour)},
	} {
		if r := do(e, r); r.Status != netwire.Invalid {
			t.Errorf("%s: %+v, want Invalid", name, r)
		}
	}
	do(e, netwire.Request{Verb: netwire.SetExpiry, Key: keyN(1), Until: 0})
	if r := do(e, netwire.Request{Verb: netwire.Unlock, Key: keyN(1), Addr: dev, Until: clk.at(MaxUnlock + time.Second)}); r.Status != netwire.Invalid {
		t.Fatalf("an unlock longer than MaxUnlock: %+v", r)
	}
	if r := do(e, netwire.Request{Verb: netwire.Unlock, Key: keyN(1), Addr: dev, Until: clk.at(MaxUnlock)}); r.Status != netwire.OK {
		t.Fatalf("an unlock of exactly MaxUnlock: %+v", r)
	}
	// A shorter enrolment shortens the open window with it.
	if r := do(e, netwire.Request{Verb: netwire.SetExpiry, Key: keyN(1), Until: clk.at(2 * time.Hour)}); r.Status != netwire.OK ||
		len(a.last()) != 2 || a.last()[0].Op != OpLock || a.last()[1].Op != OpUnlock || a.last()[1].Until != clk.at(2*time.Hour) || e.s.unlocked[dev] != clk.at(2*time.Hour) {
		t.Fatalf("a shorter enrolment left the unlock window: %+v, %+v", r, a.last())
	}
	// A second window replaces the first: the old element goes, then the new one.
	if r := do(e, netwire.Request{Verb: netwire.Unlock, Key: keyN(1), Addr: dev, Until: clk.at(time.Hour)}); r.Status != netwire.OK ||
		len(a.last()) != 2 || a.last()[0].Op != OpLock || a.last()[1].Op != OpUnlock || a.last()[1].Until != clk.at(time.Hour) {
		t.Fatalf("a second unlock: %+v, %+v", r, a.last())
	}
}

func TestMayAnswersOnlyForUnlockedGrantedDevices(t *testing.T) {
	e, _, clk := newTestEngine(t)
	dev := netip.MustParseAddr("10.77.0.10")
	may := netwire.Request{Verb: netwire.May, Addr: dev, Place: 7}
	ask := func() netwire.Reply { return do(e, may) }
	do(e, netwire.Request{Verb: netwire.AddPeer, Key: keyN(1), Addr: dev})
	if r := do(e, netwire.Request{Verb: netwire.AddWebPlace, Place: 7, Backend: netip.MustParseAddrPort("10.20.5.10:8080")}); r.Status != netwire.OK {
		t.Fatalf("AddWebPlace: %+v", r)
	}
	if r := ask(); r.Status != netwire.Refused {
		t.Fatalf("no grant yet, so nothing to unlock: %+v", r)
	}
	do(e, netwire.Request{Verb: netwire.GrantWebPlace, Addr: dev, Place: 7, Until: clk.at(5 * time.Hour)})
	if r := ask(); r.Status != netwire.Locked {
		t.Fatalf("granted but locked: %+v", r)
	}
	do(e, netwire.Request{Verb: netwire.Unlock, Key: keyN(1), Addr: dev, Until: clk.at(10 * time.Hour)})
	if r := ask(); r.Status != netwire.OK || r.Until != clk.at(5*time.Hour) {
		t.Fatalf("granted and unlocked: %+v, want until the grant ends", r)
	}
	// An unknown place looks exactly like a refused one.
	if r := do(e, netwire.Request{Verb: netwire.May, Addr: dev, Place: 8}); !reflect.DeepEqual(r, netwire.Reply{Status: netwire.Refused}) {
		t.Fatalf("an unknown place: %+v", r)
	}
	if r := do(e, netwire.Request{Verb: netwire.May, Addr: netip.MustParseAddr("10.77.0.99"), Place: 7}); !reflect.DeepEqual(r, netwire.Reply{Status: netwire.Refused}) {
		t.Fatalf("an unknown device: %+v", r)
	}
	// Ends: the grant's end, a lock, revocation.
	clk.add(5 * time.Hour)
	if r := ask(); r.Status != netwire.Refused {
		t.Fatalf("after the grant ended: %+v", r)
	}
	do(e, netwire.Request{Verb: netwire.GrantWebPlace, Addr: dev, Place: 7})
	if r := ask(); r.Status != netwire.OK || r.Until != clk.at(5*time.Hour) {
		t.Fatalf("an open-ended grant ends with the unlock: %+v", r)
	}
	do(e, netwire.Request{Verb: netwire.Lock, Addr: dev})
	if r := ask(); r.Status != netwire.Locked {
		t.Fatalf("after Lock: %+v", r)
	}
	do(e, netwire.Request{Verb: netwire.Unlock, Key: keyN(1), Addr: dev, Until: clk.at(time.Hour)})
	do(e, netwire.Request{Verb: netwire.RemovePeer, Key: keyN(1)})
	if r := ask(); r.Status != netwire.Refused {
		t.Fatalf("after revocation: %+v", r)
	}
	// A May sent as if on the main socket is never answered from there.
	if r := e.Handle(context.Background(), netwire.MainSocket, may); r.Status != netwire.Invalid {
		t.Fatalf("the question on the main socket: %+v", r)
	}
}

// A locked device hears the same answer for every place: its own, another
// device's, or none at all, so the proxy's locked page tells nothing of which
// places exist. Only a device still enrolled is told it is locked; any other
// address is refused, as no code would open anything for it.
func TestMaySaysLockedTheSameForEveryPlace(t *testing.T) {
	e, _, clk := newTestEngine(t)
	dev, other := netip.MustParseAddr("10.77.0.10"), netip.MustParseAddr("10.77.0.11")
	do(e, netwire.Request{Verb: netwire.AddPeer, Key: keyN(1), Addr: dev, Until: clk.at(3 * time.Hour)})
	do(e, netwire.Request{Verb: netwire.AddPeer, Key: keyN(2), Addr: other})
	for place, backend := range map[uint32]string{7: "10.20.5.10:8080", 8: "10.20.1.5:443"} {
		if r := do(e, netwire.Request{Verb: netwire.AddWebPlace, Place: place, Backend: netip.MustParseAddrPort(backend)}); r.Status != netwire.OK {
			t.Fatalf("AddWebPlace %d: %+v", place, r)
		}
	}
	do(e, netwire.Request{Verb: netwire.GrantWebPlace, Addr: dev, Place: 7})
	do(e, netwire.Request{Verb: netwire.GrantWebPlace, Addr: other, Place: 8})
	do(e, netwire.Request{Verb: netwire.Unlock, Key: keyN(2), Addr: other, Until: clk.at(time.Hour)})
	places := []uint32{7, 8, 9, 1 << 31, ^uint32(0)} // its own, another's, unknown, far ones
	answers := func(addr netip.Addr) []netwire.Reply {
		var rs []netwire.Reply
		for _, p := range places {
			rs = append(rs, do(e, netwire.Request{Verb: netwire.May, Addr: addr, Place: p}))
		}
		return rs
	}
	every := func(s netwire.Status) []netwire.Reply {
		return slices.Repeat([]netwire.Reply{{Status: s}}, len(places))
	}
	if got := answers(dev); !reflect.DeepEqual(got, every(netwire.Locked)) {
		t.Fatalf("a locked device: %+v", got)
	}
	// Unlocked, it hears yes for its own place and the same no for the rest.
	do(e, netwire.Request{Verb: netwire.Unlock, Key: keyN(1), Addr: dev, Until: clk.at(time.Hour)})
	got := answers(dev)
	if !reflect.DeepEqual(got[0], netwire.Reply{Status: netwire.OK, Until: clk.at(time.Hour)}) || !reflect.DeepEqual(got[1:], every(netwire.Refused)[1:]) {
		t.Fatalf("an unlocked device: %+v", got)
	}
	// The window ends at its last second, and the device is locked again.
	clk.add(time.Hour)
	if got := answers(dev); !reflect.DeepEqual(got, every(netwire.Locked)) {
		t.Fatalf("at the window's end: %+v", got)
	}
	// An address no device holds is refused, never told it is locked.
	if got := answers(netip.MustParseAddr("10.77.0.99")); !reflect.DeepEqual(got, every(netwire.Refused)) {
		t.Fatalf("an unknown device: %+v", got)
	}
	// So is a device whose enrolment has ended, before the sweep removes it.
	clk.add(2 * time.Hour)
	if got := answers(dev); !reflect.DeepEqual(got, every(netwire.Refused)) {
		t.Fatalf("a device whose enrolment ended: %+v", got)
	}
	// Locked travels as May's own answer, with no end time.
	may := netwire.Request{Verb: netwire.May, Addr: dev, Place: 7}
	if b, err := netwire.EncodeReply(may, netwire.Reply{Status: netwire.Locked}); err != nil || len(b) != 3 {
		t.Fatalf("locked travels as %x, %v", b, err)
	}
}

// A code opens nothing for a device that holds nothing needing one. So it is
// not sent to unlock itself: it hears the same no for every place.
func TestADeviceWithNothingToUnlockIsNotToldItIsLocked(t *testing.T) {
	e, _, clk := newTestEngine(t)
	dev, other := netip.MustParseAddr("10.77.0.10"), netip.MustParseAddr("10.77.0.11")
	do(e, netwire.Request{Verb: netwire.AddPeer, Key: keyN(1), Addr: dev})
	do(e, netwire.Request{Verb: netwire.AddPeer, Key: keyN(2), Addr: other})
	do(e, netwire.Request{Verb: netwire.AddWebPlace, Place: 7, Backend: netip.MustParseAddrPort("10.20.5.10:8080")})
	hears := func(when string, want netwire.Status) {
		t.Helper()
		for _, place := range []uint32{7, 8, ^uint32(0)} {
			if r := do(e, netwire.Request{Verb: netwire.May, Addr: dev, Place: place}); !reflect.DeepEqual(r, netwire.Reply{Status: want}) {
				t.Errorf("%s, place %d: %+v; want %v", when, place, r, want)
			}
		}
	}
	hears("nothing granted", netwire.Refused)
	do(e, netwire.Request{Verb: netwire.GrantWebPlace, Addr: other, Place: 7})
	do(e, ssh(other))
	hears("another device's grants", netwire.Refused)
	open := ssh(dev)
	open.NeedsUnlock = false
	do(e, open)
	hears("a network always open", netwire.Refused)
	// Each kind of grant that needs a code is something to unlock, until its
	// last second.
	needs := ssh(dev)
	needs.Until = clk.at(time.Hour)
	do(e, needs)
	hears("a network that needs a code", netwire.Locked)
	clk.add(time.Hour)
	hears("which has ended", netwire.Refused)
	do(e, netwire.Request{Verb: netwire.GrantWebPlace, Addr: dev, Place: 7, Until: clk.at(time.Hour)})
	hears("a web place", netwire.Locked)
	clk.add(time.Hour)
	hears("which has ended", netwire.Refused)
}

func TestEngineKeepsStateWhenTheKernelRefuses(t *testing.T) {
	e, a, _ := newTestEngine(t)
	dev := netip.MustParseAddr("10.77.0.10")
	a.fail = true
	if r := do(e, netwire.Request{Verb: netwire.AddPeer, Key: keyN(1), Addr: dev, WithPSK: true}); r.Status != netwire.Failed || r.PSK != [32]byte{} {
		t.Fatalf("AddPeer the kernel refused: %+v", r)
	}
	a.fail = false
	if r := do(e, ssh(dev)); r.Status != netwire.NotFound {
		t.Fatalf("a failed enrolment was kept: %+v", r)
	}
	do(e, netwire.Request{Verb: netwire.AddPeer, Key: keyN(1), Addr: dev})
	do(e, ssh(dev))
	a.fail = true
	if r := do(e, netwire.Request{Verb: netwire.RemovePeer, Key: keyN(1)}); r.Status != netwire.Failed {
		t.Fatalf("a revocation the kernel refused: %+v", r)
	}
	a.fail = false
	if r := do(e, netwire.Request{Verb: netwire.RevokeGrant, Addr: dev, Proto: ceiling.TCP, Network: netip.MustParsePrefix("10.20.1.0/24"), NeedsUnlock: true}); r.Status != netwire.OK {
		t.Fatalf("the grant was lost with the failed revocation: %+v", r)
	}
	if r := do(e, netwire.Request{Verb: netwire.RotateServerKey}); r.Status != netwire.OK || r.ServerKey != newKey {
		t.Fatalf("rotation: %+v", r)
	}
}

func TestSweepEndsExpiredAccess(t *testing.T) {
	e, a, clk := newTestEngine(t)
	short, long := netip.MustParseAddr("10.77.0.10"), netip.MustParseAddr("10.77.0.11")
	do(e, netwire.Request{Verb: netwire.AddPeer, Key: keyN(1), Addr: short, Until: clk.at(time.Hour)})
	do(e, netwire.Request{Verb: netwire.AddPeer, Key: keyN(2), Addr: long})
	g := ssh(long)
	g.Until = clk.at(2 * time.Hour)
	do(e, g)
	do(e, netwire.Request{Verb: netwire.Unlock, Key: keyN(2), Addr: long, Until: clk.at(3 * time.Hour)})
	applied := len(a.applied)
	if err := e.Sweep(); err != nil || len(a.applied) != applied {
		t.Fatalf("nothing has expired yet: %v, %d changes", err, len(a.applied)-applied)
	}
	clk.add(time.Hour)
	if err := e.Sweep(); err != nil || a.last()[0].Op != OpRemovePeer || a.last()[0].Key != keyN(1) {
		t.Fatalf("an expired device was not revoked: %v, %+v", err, a.last())
	}
	clk.add(time.Hour)
	if err := e.Sweep(); err != nil || len(a.last()) != 1 || a.last()[0].Op != OpDisallow {
		t.Fatalf("an expired grant was not removed: %v, %+v", err, a.last())
	}
	clk.add(time.Hour)
	if err := e.Sweep(); err != nil || len(a.last()) != 1 || a.last()[0].Op != OpLock {
		t.Fatalf("an expired unlock was not closed: %v, %+v", err, a.last())
	}
}

func TestRotateServerKeySendsEveryoneOut(t *testing.T) {
	e, a, _ := newTestEngine(t)
	for i := range byte(3) {
		do(e, netwire.Request{Verb: netwire.AddPeer, Key: keyN(i + 1), Addr: netip.AddrFrom4([4]byte{10, 77, 0, 10 + i})})
	}
	r := do(e, netwire.Request{Verb: netwire.RotateServerKey})
	if r.Status != netwire.OK || r.ServerKey != newKey || a.rotated != 1 {
		t.Fatalf("rotation: %+v", r)
	}
	removed := 0
	for _, c := range a.last() {
		if c.Op == OpRemovePeer {
			removed++
		}
	}
	if removed != 3 {
		t.Fatalf("%d of 3 devices sent out", removed)
	}
	// New enrolments get the new key; the old addresses wait out quarantine.
	if r := do(e, netwire.Request{Verb: netwire.AddPeer, Key: keyN(9), Addr: netip.MustParseAddr("10.77.0.20")}); r.ServerKey != newKey {
		t.Fatalf("after rotation: %+v", r)
	}
	if r := do(e, netwire.Request{Verb: netwire.AddPeer, Key: keyN(8), Addr: netip.MustParseAddr("10.77.0.10")}); r.Status != netwire.Invalid {
		t.Fatalf("an address from before rotation was reused at once: %+v", r)
	}
}

func TestNewEngineRefusesATunnelTheCeilingCouldReach(t *testing.T) {
	c, _ := ceiling.Parse([]byte(testCeiling))
	a, clk := &fakeApplier{}, &clock{start}
	for name, tun := range map[string]Tunnel{
		"inside the ceiling":       {Block: netip.MustParsePrefix("10.20.9.0/24"), Gateway: []netip.Addr{netip.MustParseAddr("10.20.9.1")}},
		"a public block":           {Block: netip.MustParsePrefix("8.8.8.0/24"), Gateway: []netip.Addr{netip.MustParseAddr("8.8.8.1")}},
		"a block spilling out":     {Block: netip.MustParsePrefix("10.0.0.0/7"), Gateway: []netip.Addr{netip.MustParseAddr("10.0.0.1")}},
		"Alibaba's metadata block": {Block: netip.MustParsePrefix("100.100.100.0/24"), Gateway: []netip.Addr{netip.MustParseAddr("100.100.100.1")}},
		"a gateway outside":        {Block: tunnel.Block, Gateway: []netip.Addr{netip.MustParseAddr("10.78.0.1")}},
		"no gateway address":       {Block: tunnel.Block},
		"a block of one address":   {Block: netip.MustParsePrefix("10.77.0.5/32"), Gateway: []netip.Addr{netip.MustParseAddr("10.77.0.5")}},
		"host bits":                {Block: netip.PrefixFrom(netip.MustParseAddr("10.77.0.5"), 24), Gateway: tunnel.Gateway},
	} {
		if _, err := NewEngine(c, tun, serverKey, a, clk.now, nil); !errors.Is(err, ErrEngine) {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := NewEngine(c, tunnel, [32]byte{}, a, clk.now, nil); !errors.Is(err, ErrEngine) {
		t.Fatal("a zero server key was accepted")
	}
	for _, ok := range []Tunnel{tunnel,
		{Block: netip.MustParsePrefix("100.64.7.0/24"), Gateway: []netip.Addr{netip.MustParseAddr("100.64.7.1")}},
		{Block: netip.MustParsePrefix("fd77:1::/64"), Gateway: []netip.Addr{netip.MustParseAddr("fd77:1::1")}},
	} {
		if _, err := NewEngine(c, ok, serverKey, a, clk.now, nil); err != nil {
			t.Errorf("%v: %v", ok.Block, err)
		}
	}
}

// TestOpenAndLockedGrantsOnOneNetworkStayApart: a device may reach some
// ports of a network always and others only while it is unlocked (ADR
// 0010). Each kind is held, replaced, taken back, swept and revoked on its
// own, and goes to its own kernel set.
func TestOpenAndLockedGrantsOnOneNetworkStayApart(t *testing.T) {
	e, a, clk := newTestEngine(t)
	dev := netip.MustParseAddr("10.77.0.10")
	do(e, netwire.Request{Verb: netwire.AddPeer, Key: keyN(1), Addr: dev})
	network := netip.MustParsePrefix("10.20.1.0/24")
	open := netwire.Request{Verb: netwire.Grant, Addr: dev, Proto: ceiling.TCP, Network: network,
		Ports: []ceiling.PortRange{{First: 443, Last: 443}}, Until: clk.at(time.Hour)}
	locked := ssh(dev) // 22 on the same network, needing an unlock, with no end
	grant := func(g netwire.Request) {
		t.Helper()
		if r := do(e, g); r.Status != netwire.OK {
			t.Fatalf("Grant %+v: %+v", g, r)
		}
	}
	for _, g := range []netwire.Request{open, locked} {
		grant(g)
		if got := a.last(); len(got) != 1 || got[0].Op != OpAllow || got[0].NeedsUnlock != g.NeedsUnlock || !reflect.DeepEqual(got[0].Ports, g.Ports) {
			t.Fatalf("one grant replaced the other: %+v", got)
		}
	}
	if len(e.s.grants) != 2 {
		t.Fatalf("%d grants held, want both", len(e.s.grants))
	}

	// Replacing the locked grant leaves the open one, even where a port is
	// in both: the kernel lets it through as open.
	locked.Ports = []ceiling.PortRange{{First: 22, Last: 22}, {First: 443, Last: 443}}
	grant(locked)
	if got := a.last(); len(got) != 2 || got[0].Op != OpDisallow || !got[0].NeedsUnlock || got[0].Ports[0].First != 22 || len(got[0].Ports) != 1 ||
		got[1].Op != OpAllow || !got[1].NeedsUnlock || len(got[1].Ports) != 2 {
		t.Fatalf("replacing the locked grant: %+v", got)
	}

	// Taking back is by kind: neither is found under the other's.
	revoke := func(needsUnlock bool) netwire.Reply {
		return do(e, netwire.Request{Verb: netwire.RevokeGrant, Addr: dev, Proto: ceiling.TCP, Network: network, NeedsUnlock: needsUnlock})
	}
	if r := revoke(true); r.Status != netwire.OK {
		t.Fatalf("taking back the locked grant: %+v", r)
	}
	if got := a.last(); len(got) != 1 || got[0].Op != OpDisallow || !got[0].NeedsUnlock || len(got[0].Ports) != 2 {
		t.Fatalf("taking back the locked grant: %+v", got)
	}
	if r := revoke(true); r.Status != netwire.NotFound {
		t.Fatalf("the locked grant was taken back twice: %+v", r)
	}
	if _, held := e.s.grants[grantKey{dev, ceiling.TCP, network, false}]; !held || len(e.s.grants) != 1 {
		t.Fatalf("taking back the locked grant took the open one too: %v", e.s.grants)
	}

	// The sweep ends the open grant at its end and leaves the locked one.
	grant(locked)
	clk.add(2 * time.Hour)
	if err := e.Sweep(); err != nil {
		t.Fatal(err)
	}
	if got := a.last(); len(got) != 1 || got[0].Op != OpDisallow || got[0].NeedsUnlock {
		t.Fatalf("the sweep: %+v", got)
	}
	if r := revoke(false); r.Status != netwire.NotFound {
		t.Fatalf("the open grant outlived its end: %+v", r)
	}

	// Removing the device takes back both kinds.
	open.Until = 0
	grant(open)
	if r := do(e, netwire.Request{Verb: netwire.RemovePeer, Key: keyN(1)}); r.Status != netwire.OK {
		t.Fatalf("RemovePeer: %+v", r)
	}
	kinds := map[bool]int{}
	for _, c := range a.last() {
		if c.Op == OpDisallow {
			kinds[c.NeedsUnlock]++
		}
	}
	if kinds[false] != 1 || kinds[true] != 1 || len(e.s.grants) != 0 {
		t.Fatalf("removing the device took back %v (open, locked), %d grants left", kinds, len(e.s.grants))
	}
}

// TestUnlockNamesTheDeviceByItsKey: borted names the device it unlocks by
// its key as well as its address, so a window asked for a device opens
// nothing for another at that address, or for one that holds another
// address (ADR 0010).
func TestUnlockNamesTheDeviceByItsKey(t *testing.T) {
	e, a, clk := newTestEngine(t)
	dev, other := netip.MustParseAddr("10.77.0.10"), netip.MustParseAddr("10.77.0.11")
	do(e, netwire.Request{Verb: netwire.AddPeer, Key: keyN(1), Addr: dev})
	do(e, netwire.Request{Verb: netwire.AddPeer, Key: keyN(2), Addr: other})
	applied := len(a.applied)
	for name, key := range map[string][32]byte{"another device's key": keyN(2), "an unknown key": keyN(9), "no key": {}} {
		if r := do(e, netwire.Request{Verb: netwire.Unlock, Key: key, Addr: dev, Until: clk.at(time.Hour)}); r.Status != netwire.NotFound {
			t.Fatalf("%s: %+v", name, r)
		}
	}
	if _, open := e.s.unlocked[dev]; open || len(a.applied) != applied {
		t.Fatal("a refused unlock opened a window or reached the kernel")
	}
	if r := do(e, netwire.Request{Verb: netwire.Unlock, Key: keyN(1), Addr: dev, Until: clk.at(time.Hour)}); r.Status != netwire.OK {
		t.Fatalf("the device's own key: %+v", r)
	}
	if got := a.last(); len(got) != 1 || got[0].Op != OpUnlock || got[0].Addr != dev {
		t.Fatalf("unlocking: %+v", got)
	}
	if _, open := e.s.unlocked[other]; open {
		t.Fatal("unlocking one device opened another")
	}
}
