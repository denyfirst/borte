package netd

import (
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/denyfirst/borte/internal/ceiling"
	"github.com/denyfirst/borte/internal/netwire"
)

// Small pools the fuzzer picks from, mixing what is allowed with what is
// not: device addresses in and out of the tunnel, networks in and out of
// the ceiling, backends in and out of it.
var (
	fuzzAddrs = []netip.Addr{
		netip.MustParseAddr("10.77.0.10"), netip.MustParseAddr("10.77.0.11"), netip.MustParseAddr("10.77.0.12"),
		netip.MustParseAddr("10.77.0.0"), netip.MustParseAddr("10.77.0.1"), netip.MustParseAddr("10.77.0.3"),
		netip.MustParseAddr("10.77.0.255"), netip.MustParseAddr("10.20.1.5"),
	}
	fuzzNetworks = []netip.Prefix{
		netip.MustParsePrefix("10.20.1.0/24"), netip.MustParsePrefix("10.20.0.0/16"), netip.MustParsePrefix("10.20.0.0/15"),
		netip.MustParsePrefix("10.77.0.0/24"), netip.MustParsePrefix("10.20.5.10/32"), netip.MustParsePrefix("192.168.1.0/24"),
	}
	fuzzPorts = [][]ceiling.PortRange{
		{{First: 22, Last: 22}}, {{First: 23, Last: 23}}, {{First: 8080, Last: 8080}},
		{{First: 1, Last: 65535}}, {{First: 22, Last: 22}, {First: 443, Last: 443}}, {{First: 53, Last: 53}},
	}
	fuzzBackends = []netip.AddrPort{
		netip.MustParseAddrPort("10.20.5.10:8080"), netip.MustParseAddrPort("10.20.5.10:8081"),
		netip.MustParseAddrPort("10.20.1.5:22"), netip.MustParseAddrPort("10.77.0.10:8080"),
	}
	fuzzVerbs = []netwire.Verb{
		netwire.AddPeer, netwire.RemovePeer, netwire.SetExpiry, netwire.Grant, netwire.RevokeGrant, netwire.Unlock,
		netwire.Lock, netwire.RotateServerKey, netwire.AddWebPlace, netwire.RemoveWebPlace, netwire.GrantWebPlace,
		netwire.RevokeWebPlace, netwire.May,
	}
	// Ops 0xe0 to 0xef, below the sweep's, ask these, so the saved seeds keep
	// their meaning.
	fuzzAdminVerbs = []netwire.Verb{netwire.AddAdmin, netwire.RemoveAdmin, netwire.Peers, netwire.Look}
)

func pick[T any](pool []T, b byte) T { return pool[int(b)%len(pool)] }

// locked is whether a grant from x needs an unlock: as before for x below 8,
// so the saved seeds keep their meaning, and the other way for half the
// rest, so one device holds open and locked grants on one network.
func locked(x byte) bool { return (x%2 == 0) != (x&8 != 0) }

// fuzzRequest builds one request from four script bytes.
func fuzzRequest(op, x, y, z byte, now time.Time) netwire.Request {
	until := int64(0)
	if y%4 != 0 {
		until = now.Add(time.Duration(int(y)-40) * 15 * time.Minute).Unix() // sometimes past, often future
	}
	r := netwire.Request{Verb: pick(fuzzVerbs, op)}
	if op >= 0xe0 {
		r.Verb = pick(fuzzAdminVerbs, op)
	}
	switch r.Verb {
	case netwire.AddPeer:
		r.Key, r.Addr, r.Until, r.WithPSK = keyN(x%4), pick(fuzzAddrs, z), until, y%2 == 1
	case netwire.RemovePeer:
		r.Key = keyN(x % 4)
	case netwire.SetExpiry:
		r.Key, r.Until = keyN(x%4), until
	case netwire.Grant:
		r.Addr, r.Proto, r.Network, r.Ports, r.Until, r.NeedsUnlock = pick(fuzzAddrs, x), []ceiling.Proto{ceiling.TCP, ceiling.UDP}[z%2], pick(fuzzNetworks, z/2), pick(fuzzPorts, y), until, locked(x)
	case netwire.RevokeGrant:
		r.Addr, r.Proto, r.Network, r.NeedsUnlock = pick(fuzzAddrs, x), []ceiling.Proto{ceiling.TCP, ceiling.UDP}[z%2], pick(fuzzNetworks, z/2), locked(x)
	case netwire.Unlock:
		r.Key, r.Addr, r.Until = keyN(z%4), pick(fuzzAddrs, x), now.Add(time.Duration(y)*10*time.Minute).Unix()
	case netwire.Lock:
		r.Addr = pick(fuzzAddrs, x)
	case netwire.AddWebPlace:
		r.Place, r.Backend = uint32(x%3)+1, pick(fuzzBackends, z)
	case netwire.RemoveWebPlace:
		r.Place = uint32(x%3) + 1
	case netwire.GrantWebPlace:
		r.Addr, r.Place, r.Until = pick(fuzzAddrs, z), uint32(x%3)+1, until
	case netwire.AddAdmin, netwire.RemoveAdmin:
		r.Addr = pick(fuzzAddrs, x)
	case netwire.Peers:
		if y%2 == 1 {
			r.After = pick(fuzzAddrs, x)
		}
	case netwire.Look:
		r.Backend = pick(fuzzBackends, z)
	case netwire.RevokeWebPlace, netwire.May:
		r.Addr, r.Place = pick(fuzzAddrs, z), uint32(x%3)+1
	}
	return r
}

// FuzzEngineHoldsTheCeiling runs scripts of requests, clock steps and sweeps
// and checks after every step that nothing reached the kernel outside the
// ceiling or the tunnel, that the state is consistent, and that the proxy is
// never told "yes" for a locked device, and is told a device is locked for
// every place alike or for none.
func FuzzEngineHoldsTheCeiling(f *testing.F) {
	holdsWhatNeedsACode := func(e *Engine, addr netip.Addr, now int64) (held bool) {
		for k, until := range e.s.web {
			held = held || k.addr == addr && (until == 0 || until > now)
		}
		for k, g := range e.s.grants {
			held = held || k.needsUnlock && k.addr == addr && (g.until == 0 || g.until > now)
		}
		return held
	}
	f.Add([]byte{0, 1, 5, 0, 3, 0, 1, 0, 5, 0, 8, 0, 12, 0, 1, 0})
	f.Add([]byte{0, 1, 1, 0, 8, 0, 0, 0, 10, 0, 3, 0, 5, 0, 30, 0, 12, 0, 0, 0, 15, 20, 0, 0, 12, 0, 0, 0})
	f.Add([]byte{0, 2, 2, 1, 3, 1, 0, 2, 7, 0, 0, 0, 0, 3, 3, 2, 1, 3, 0, 0})
	f.Fuzz(func(t *testing.T, script []byte) {
		e, a, clk := newTestEngine(t)
		checked := 0
		// kernel is what the allow sets hold, by the changes the engine sent.
		kernel := map[grantKey][]ceiling.PortRange{}
		for len(script) >= 4 {
			op, x, y, z := script[0], script[1], script[2], script[3]
			script = script[4:]
			if op >= 0xf0 { // advance the clock and sweep
				clk.add(time.Duration(x) * 10 * time.Minute)
				if err := e.Sweep(); err != nil {
					t.Fatal(err)
				}
			} else {
				req := fuzzRequest(op, x, y, z, clk.t)
				if _, err := netwire.Encode(req); err != nil {
					continue // the socket server would have refused it before the engine
				}
				before := len(a.applied)
				r := do(e, req)
				if req.Verb == netwire.Look && len(e.looks) > MaxLooks {
					t.Fatalf("%d looks open at once", len(e.looks))
				}
				if req.Verb == netwire.Peers {
					if len(a.applied) != before {
						t.Fatalf("Peers changed the kernel: %+v", req)
					}
					if _, err := netwire.EncodeReply(req, r); err != nil {
						t.Fatalf("Peers answered a page the wire refuses: %+v", r)
					}
					for _, p := range r.Peers {
						open := e.s.unlocked[p.Addr]
						if open <= clk.t.Unix() {
							open = 0
						}
						if p.Unlocked != open {
							t.Fatalf("Peers said %v's window ends at %d, the engine %d", p.Addr, p.Unlocked, open)
						}
					}
				}
				if req.Verb == netwire.Unlock && r.Status == netwire.OK && e.s.byAddr[req.Addr] != req.Key {
					t.Fatalf("a window opened for an address another key holds: %+v", req)
				}
				if req.Verb == netwire.May && r.Status == netwire.OK && e.s.unlocked[req.Addr] <= clk.t.Unix() {
					t.Fatalf("the proxy was told yes for a locked device: %+v", req)
				}
				if req.Verb == netwire.May {
					if _, err := netwire.EncodeReply(req, r); err != nil {
						t.Fatalf("the proxy was answered what the wire refuses: %+v", r)
					}
					if r.Status == netwire.Locked && e.s.unlocked[req.Addr] > clk.t.Unix() {
						t.Fatalf("the proxy was told an unlocked device is locked: %+v", req)
					}
					if r.Status == netwire.Locked && !holdsWhatNeedsACode(e, req.Addr, clk.t.Unix()) {
						t.Fatalf("the proxy was told a device with nothing to unlock is locked: %+v", req)
					}
					for place := uint32(1); place <= 4; place++ {
						if o := do(e, netwire.Request{Verb: netwire.May, Addr: req.Addr, Place: place}); (o.Status == netwire.Locked) != (r.Status == netwire.Locked) {
							t.Fatalf("locked for place %d but not for %d, or the other way: %+v, %+v", req.Place, place, r, o)
						}
					}
				}
				if r.Status == netwire.OK && req.Verb == netwire.AddPeer && req.WithPSK == (r.PSK == [32]byte{}) {
					t.Fatalf("a preshared key where none was asked, or none where one was: %+v", r)
				}
			}
			for _, changes := range a.applied[checked:] {
				for _, c := range changes {
					checkChange(t, e, c)
					keepKernel(t, kernel, c)
				}
			}
			checked = len(a.applied)
			checkState(t, e, clk.t.Unix())
			if len(kernel) != len(e.s.grants) {
				t.Fatalf("the kernel holds %d grants, the engine %d", len(kernel), len(e.s.grants))
			}
			for k, g := range e.s.grants {
				if !slices.Equal(kernel[k], g.ports) {
					t.Fatalf("the kernel holds %v for %+v, the engine %v", kernel[k], k, g.ports)
				}
			}
		}
		// Whatever the script left, once swept, survives a save and a
		// restart exactly: the file loses nothing and adds nothing.
		if err := e.Sweep(); err != nil {
			t.Fatal(err)
		}
		saved, err := EncodeSnapshot(e.s.snapshot())
		if err != nil {
			t.Fatal(err)
		}
		snap, err := DecodeSnapshot(saved)
		if err != nil {
			t.Fatalf("a saved state does not decode: %v", err)
		}
		fresh, err := NewEngine(e.ceiling, e.tunnel, serverKey, &fakeApplier{}, clk.now, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := fresh.Restore(snap); err != nil {
			t.Fatalf("a saved state does not restore: %v", err)
		}
		again, _ := EncodeSnapshot(fresh.s.snapshot())
		if string(again) != string(saved) {
			t.Fatalf("a restart changed the state:\n%s\nwant\n%s", again, saved)
		}
	})
}

// keepKernel applies one allow or disallow to a model of the kernel's two
// allow sets: a grant is added only where it is not, and removed only as it
// was added, in the set its kind names.
func keepKernel(t *testing.T, kernel map[grantKey][]ceiling.PortRange, c Change) {
	t.Helper()
	k := grantKey{c.Addr, c.Proto, c.Network, c.NeedsUnlock}
	switch c.Op {
	case OpAllow:
		if _, held := kernel[k]; held {
			t.Fatalf("an allow over one the kernel holds: %+v", c)
		}
		kernel[k] = slices.Clone(c.Ports)
	case OpDisallow:
		if ports, held := kernel[k]; !held || !slices.Equal(ports, c.Ports) {
			t.Fatalf("a disallow of what the kernel does not hold: %+v, it holds %v", c, ports)
		}
		delete(kernel, k)
	}
}

func checkChange(t *testing.T, e *Engine, c Change) {
	t.Helper()
	switch c.Op {
	case OpAllow:
		if !e.ceiling.Covers(c.Proto, c.Network, c.Ports) {
			t.Fatalf("an allow outside the ceiling reached the kernel: %+v", c)
		}
		fallthrough
	case OpAddPeer, OpUnlock:
		if !e.deviceAddr(c.Addr) {
			t.Fatalf("a change for an address no device may have: %+v", c)
		}
	case OpAdmit:
		key, enrolled := e.s.byAddr[c.Addr]
		if p := e.s.peers[key]; !enrolled || !p.admin || p.until != c.Until {
			t.Fatalf("an admission for no admin device, or to another end: %+v", c)
		}
	case OpAllowBackend:
		if !e.ceiling.Allows(ceiling.TCP, c.Backend) || e.tunnel.Block.Contains(c.Backend.Addr()) {
			t.Fatalf("a backend outside the ceiling reached the kernel: %+v", c)
		}
	case OpAllowLook:
		if !e.ceiling.Allows(ceiling.TCP, c.Backend) || e.tunnel.Block.Contains(c.Backend.Addr()) {
			t.Fatalf("a look outside the ceiling reached the kernel: %+v", c)
		}
		if now := e.now().Unix(); c.Until <= now || c.Until > now+int64(LookFor/time.Second) {
			t.Fatalf("a look open past LookFor, or not at all: %+v", c)
		}
	case OpEndRefused:
		t.Fatalf("a request, not a restore, sent OpEndRefused: %+v", c)
	}
	if c.HasPSK == (c.PSK == [32]byte{}) {
		t.Fatalf("a change's preshared key and its flag disagree: %+v", c)
	}
}

func checkState(t *testing.T, e *Engine, now int64) {
	t.Helper()
	s := e.s
	if len(s.peers) != len(s.byAddr) {
		t.Fatalf("%d peers but %d addresses", len(s.peers), len(s.byAddr))
	}
	for key, p := range s.peers {
		if s.byAddr[p.addr] != key || !e.deviceAddr(p.addr) {
			t.Fatalf("peer %x at %v is inconsistent", key[:2], p.addr)
		}
		if until, held := s.quarantine[p.addr]; held && until > now {
			t.Fatalf("a device uses a quarantined address: %v", p.addr)
		}
	}
	for k := range s.grants {
		if _, ok := s.byAddr[k.addr]; !ok {
			t.Fatalf("a grant outlived its device: %+v", k)
		}
	}
	for a := range s.unlocked {
		if _, ok := s.byAddr[a]; !ok {
			t.Fatalf("an unlock outlived its device: %v", a)
		}
	}
	for k := range s.web {
		if _, ok := s.byAddr[k.addr]; !ok {
			t.Fatalf("a web grant outlived its device: %+v", k)
		}
		if _, ok := s.places[k.place]; !ok {
			t.Fatalf("a web grant outlived its place: %+v", k)
		}
	}
}
