package netd

import (
	"cmp"
	"context"
	"crypto/rand"
	"errors"
	"log/slog"
	"maps"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/denyfirst/borte/internal/ceiling"
	"github.com/denyfirst/borte/internal/netwire"
)

// Engine decides what each request means and keeps borte-netd's desired
// state. It checks every request against the tunnel block, the ceiling and
// what is enrolled, turns an accepted one into kernel changes, and commits
// the new state only after the Applier has made those changes. A refused or
// failed request leaves the state as it was.
type Engine struct {
	mu        sync.Mutex
	ceiling   *ceiling.Ceiling
	tunnel    Tunnel
	apply     Applier
	now       func() time.Time
	log       *slog.Logger
	serverKey [32]byte
	store     Store
	s         state
	// looks is when each app address opened for a look closes. It is not
	// saved: the kernel closes each one by itself, and a restart makes a
	// fresh table with none open.
	looks map[netip.AddrPort]int64
}

// Store keeps the engine's state across restarts. Save is called with the
// new state before the kernel is changed, and with the old state again if
// the kernel refuses, so a crash at any point restarts into a state the
// kernel either reached or is about to reach, and a revocation is never
// undone by a restart.
type Store interface {
	Save(Snapshot) error
}

// SetStore makes the engine save its state to s from now on.
func (e *Engine) SetStore(s Store) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.store = s
}

// Tunnel is the tunnel's own address space.
type Tunnel struct {
	Block   netip.Prefix // devices' addresses come from here
	Gateway []netip.Addr // the gateway's own addresses in Block: pages, admin, places
}

// Applier makes kernel changes, WireGuard peers and nftables sets, and reads
// what WireGuard knows of each peer's traffic. A
// failure must leave the kernel as it was, or as close as the kernel
// allows; the Engine then keeps its old state and answers Failed.
type Applier interface {
	Apply(changes []Change) error
	RotateServerKey() ([32]byte, error)
	Stats() (map[[32]byte]PeerStats, error)
	// RemovePeers removes every WireGuard peer, for a start that cannot
	// restore the saved state.
	RemovePeers() error
}

// PeerStats is what WireGuard knows of a peer's traffic. It holds no key.
type PeerStats struct {
	Handshake int64          // the latest handshake, Unix seconds; 0 for never
	Received  uint64         // bytes from the peer
	Sent      uint64         // bytes to it
	Endpoint  netip.AddrPort // where its packets last came from; zero if none yet
}

// Op is one kind of kernel change.
type Op uint8

const (
	OpAddPeer         Op = iota + 1 // add a WireGuard peer, with its preshared key if HasPSK
	OpRemovePeer                    // remove it
	OpAllow                         // add a grant's elements to the allow sets, with a kernel timeout
	OpDisallow                      // remove them
	OpUnlock                        // add the device to the unlocked set until Until
	OpLock                          // remove it
	OpAllowBackend                  // let borte-proxy's UID connect to a web place's backend
	OpDisallowBackend               // stop it
	OpDropConnections               // delete the device's conntrack entries
	OpAdmit                         // add the device to the admin-device set, until its enrolment ends
	OpUnadmit                       // remove it
	OpAllowLook                     // let borte-proxy's UID connect to an app's address until Until, for one look
	OpEndRefused                    // from here on, answer refused TCP with a reset: every grant is in place
)

// Change is one kernel change. Only the fields its Op needs are set.
type Change struct {
	Op          Op
	Key         [32]byte
	Addr        netip.Addr
	PSK         [32]byte
	HasPSK      bool
	Proto       ceiling.Proto
	Network     netip.Prefix
	Ports       []ceiling.PortRange
	Until       int64
	NeedsUnlock bool
	Backend     netip.AddrPort
}

// Limits on time.
const (
	// QuarantineFor keeps a revoked device's address unused, so nothing
	// still in flight or in a log can be taken for a new device.
	QuarantineFor = 24 * time.Hour
	// MaxUnlock bounds one unlock window, whatever borted asks.
	MaxUnlock = 24 * time.Hour
	// LookFor is how long an app's address stays open to borte-proxy for
	// one look at its certificate. A look takes at most appcert.Wait.
	LookFor = 10 * time.Second
)

// MaxLooks is the most app addresses open for a look at once. The admin
// pages look one at a time, and again before an admin trusts what they saw.
const MaxLooks = 4

// ErrEngine is returned for a tunnel, ceiling or key NewEngine refuses.
var ErrEngine = errors.New("invalid netd engine configuration")

type peer struct {
	addr   netip.Addr
	until  int64
	psk    [32]byte // kept to restore the peer after a restart; never answered
	hasPSK bool
	admin  bool // in the admin-device set, which reaches the admin page
}

// grantKey is what one grant is held under. A grant that needs an unlock is
// kept apart from an open one on the same network, so a device can reach
// some ports there always and others only while it is unlocked (ADR 0010).
type grantKey struct {
	addr        netip.Addr
	proto       ceiling.Proto
	network     netip.Prefix
	needsUnlock bool
}

type grant struct {
	ports []ceiling.PortRange
	until int64
}

type webKey struct {
	addr  netip.Addr
	place uint32
}

type state struct {
	peers      map[[32]byte]peer
	byAddr     map[netip.Addr][32]byte
	quarantine map[netip.Addr]int64
	grants     map[grantKey]grant
	unlocked   map[netip.Addr]int64
	places     map[uint32]netip.AddrPort
	web        map[webKey]int64
}

func newState() state {
	return state{
		peers: map[[32]byte]peer{}, byAddr: map[netip.Addr][32]byte{}, quarantine: map[netip.Addr]int64{},
		grants: map[grantKey]grant{}, unlocked: map[netip.Addr]int64{}, places: map[uint32]netip.AddrPort{}, web: map[webKey]int64{},
	}
}

func (s state) clone() state {
	return state{
		peers: maps.Clone(s.peers), byAddr: maps.Clone(s.byAddr), quarantine: maps.Clone(s.quarantine),
		grants: maps.Clone(s.grants), unlocked: maps.Clone(s.unlocked), places: maps.Clone(s.places), web: maps.Clone(s.web),
	}
}

// needsUnlock reports whether the device at addr holds anything only an
// unlock opens: a web place, or a network whose grant needs one.
func (s state) needsUnlock(addr netip.Addr, now int64) bool {
	for k, until := range s.web {
		if k.addr == addr && future(until, now) {
			return true
		}
	}
	for k, g := range s.grants {
		if k.addr == addr && k.needsUnlock && future(g.until, now) {
			return true
		}
	}
	return false
}

// NewEngine checks that the tunnel and the ceiling cannot meet: the tunnel
// block may not overlap any ceiling rule, so a grant can never point one
// device at another or at the gateway's own addresses.
func NewEngine(c *ceiling.Ceiling, t Tunnel, serverKey [32]byte, a Applier, now func() time.Time, log *slog.Logger) (*Engine, error) {
	b := t.Block
	if c == nil || a == nil || now == nil || serverKey == [32]byte{} || len(t.Gateway) == 0 ||
		!b.IsValid() || b.Masked() != b || b.Addr().Is4In6() || b.Bits() > b.Addr().BitLen()-2 ||
		!privateBlock(b) || ceiling.Refused(b) || c.Overlaps(b) {
		return nil, ErrEngine
	}
	for _, g := range t.Gateway {
		if !b.Contains(g) || g == b.Addr() {
			return nil, ErrEngine
		}
	}
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	t.Gateway = slices.Clone(t.Gateway)
	return &Engine{ceiling: c, tunnel: t, apply: a, now: now, log: log, serverKey: serverKey, s: newState(), looks: map[netip.AddrPort]int64{}}, nil
}

// privateBlock reports whether the whole block lies in one private or
// shared (carrier-grade NAT) range: its first and last address both do, and
// an aligned block cannot span two of them.
func privateBlock(b netip.Prefix) bool {
	cgnat := netip.MustParsePrefix("100.64.0.0/10")
	inside := func(a netip.Addr) bool { return a.IsPrivate() || cgnat.Contains(a) }
	return inside(b.Addr()) && inside(lastAddr(b))
}

// lastAddr is the block's last address: every host bit set.
func lastAddr(b netip.Prefix) netip.Addr {
	raw := b.Addr().AsSlice()
	for i := range raw {
		hostBits := min(max(8*(i+1)-b.Bits(), 0), 8)
		raw[i] |= byte(1<<hostBits - 1)
	}
	a, _ := netip.AddrFromSlice(raw)
	return a
}

// deviceAddr reports whether a is an address a device may have: inside the
// block, not one of the gateway's, not the block's first address and, for
// IPv4, not its broadcast address.
func (e *Engine) deviceAddr(a netip.Addr) bool {
	b := e.tunnel.Block
	return b.Contains(a) && a != b.Addr() && !slices.Contains(e.tunnel.Gateway, a) &&
		!(a.Is4() && a == lastAddr(b))
}

// backendInUse reports whether a web place other than except uses backend.
func backendInUse(places map[uint32]netip.AddrPort, backend netip.AddrPort, except uint32) bool {
	for p, b := range places {
		if p != except && b == backend {
			return true
		}
	}
	return false
}

// Handle implements Handler.
func (e *Engine) Handle(_ context.Context, socket netwire.Socket, req netwire.Request) netwire.Reply {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.now().Unix()
	if socket == netwire.QuestionSocket {
		return e.may(req, now)
	}
	switch req.Verb {
	case netwire.RotateServerKey:
		return e.rotate(now)
	case netwire.Peers:
		return e.peers(req, now)
	case netwire.Look:
		return e.look(req, now)
	}
	tx := e.s.clone()
	reply, changes := e.decide(&tx, req, now)
	if reply.Status != netwire.OK {
		return reply
	}
	if err := e.commit(tx, changes); err != nil {
		e.log.Error("netd: a change was not made", "verb", int(req.Verb))
		return netwire.Reply{Status: netwire.Failed}
	}
	return reply
}

// commit saves tx, makes the kernel changes, and then takes tx as the
// state. A kernel refusal puts the old state back on disk and keeps it.
func (e *Engine) commit(tx state, changes []Change) error {
	if err := e.save(tx); err != nil {
		return err
	}
	if len(changes) > 0 {
		if err := e.apply.Apply(changes); err != nil {
			if rerr := e.save(e.s); rerr != nil {
				e.log.Error("netd: the saved state could not be put back after a kernel refusal; the next start restores the newer one")
			}
			return err
		}
	}
	e.s = tx
	return nil
}

func (e *Engine) save(s state) error {
	if e.store == nil {
		return nil
	}
	return e.store.Save(s.snapshot())
}

func future(until, now int64) bool { return until == 0 || until > now }

// decide applies req to tx and returns the reply and the kernel changes.
func (e *Engine) decide(tx *state, req netwire.Request, now int64) (netwire.Reply, []Change) {
	invalid := netwire.Reply{Status: netwire.Invalid}
	notFound := netwire.Reply{Status: netwire.NotFound}
	ok := netwire.Reply{Status: netwire.OK}
	switch req.Verb {
	case netwire.AddPeer:
		if _, taken := tx.peers[req.Key]; taken || !e.deviceAddr(req.Addr) || !future(req.Until, now) {
			return invalid, nil
		}
		if _, used := tx.byAddr[req.Addr]; used {
			return invalid, nil
		}
		if until, held := tx.quarantine[req.Addr]; held && until > now {
			return invalid, nil
		}
		delete(tx.quarantine, req.Addr)
		c := Change{Op: OpAddPeer, Key: req.Key, Addr: req.Addr, HasPSK: req.WithPSK}
		reply := netwire.Reply{Status: netwire.OK, ServerKey: e.serverKey}
		if req.WithPSK {
			if _, err := rand.Read(c.PSK[:]); err != nil {
				return netwire.Reply{Status: netwire.Failed}, nil
			}
			reply.PSK = c.PSK
		}
		tx.peers[req.Key] = peer{addr: req.Addr, until: req.Until, psk: c.PSK, hasPSK: c.HasPSK}
		tx.byAddr[req.Addr] = req.Key
		return reply, []Change{c}

	case netwire.RemovePeer:
		if _, known := tx.peers[req.Key]; !known {
			return notFound, nil
		}
		return ok, tx.revoke(req.Key, now)

	case netwire.SetExpiry:
		p, known := tx.peers[req.Key]
		if !known {
			return notFound, nil
		}
		if !future(req.Until, now) {
			return invalid, nil
		}
		p.until = req.Until
		tx.peers[req.Key] = p
		// An unlock window never outlasts the enrolment: a shorter one
		// shortens an open window too, in the kernel as well.
		var changes []Change
		if open, unlocked := tx.unlocked[p.addr]; unlocked && req.Until != 0 && open > req.Until {
			tx.unlocked[p.addr] = req.Until
			changes = append(changes, Change{Op: OpLock, Addr: p.addr}, Change{Op: OpUnlock, Addr: p.addr, Until: req.Until})
		}
		// An admin device leaves the admin-device set when its enrolment
		// ends, in the kernel too, whether the end moved earlier or later.
		if p.admin {
			changes = append(changes, Change{Op: OpUnadmit, Addr: p.addr}, Change{Op: OpAdmit, Addr: p.addr, Until: req.Until})
		}
		return ok, changes

	case netwire.AddAdmin, netwire.RemoveAdmin:
		if !e.deviceAddr(req.Addr) {
			return invalid, nil
		}
		key, known := tx.byAddr[req.Addr]
		if !known {
			return notFound, nil
		}
		p := tx.peers[key]
		add := req.Verb == netwire.AddAdmin
		if p.admin == add {
			return ok, nil // already so: nothing to change
		}
		p.admin = add
		tx.peers[key] = p
		if add {
			return ok, []Change{{Op: OpAdmit, Addr: p.addr, Until: p.until}}
		}
		return ok, []Change{{Op: OpUnadmit, Addr: p.addr}}

	case netwire.Grant:
		if _, known := tx.byAddr[req.Addr]; !known {
			return notFound, nil
		}
		// A device reaches only networks of its own address family: the
		// kernel's allow sets cannot translate between IPv4 and IPv6.
		if !future(req.Until, now) || req.Network.Addr().Is4() != req.Addr.Is4() {
			return invalid, nil
		}
		if !e.ceiling.Covers(req.Proto, req.Network, req.Ports) {
			e.log.Warn("netd: refused a grant outside the ceiling", "device", req.Addr.String(), "network", req.Network.String(), "protocol", int(req.Proto))
			return netwire.Reply{Status: netwire.Refused}, nil
		}
		k := grantKey{req.Addr, req.Proto, req.Network, req.NeedsUnlock}
		var changes []Change
		if old, had := tx.grants[k]; had {
			changes = append(changes, disallow(k, old))
		}
		g := grant{ports: slices.Clone(req.Ports), until: req.Until}
		tx.grants[k] = g
		return ok, append(changes, allow(k, g))

	case netwire.RevokeGrant:
		k := grantKey{req.Addr, req.Proto, req.Network, req.NeedsUnlock}
		g, had := tx.grants[k]
		if !had {
			return notFound, nil
		}
		delete(tx.grants, k)
		return ok, []Change{disallow(k, g)}

	case netwire.Unlock:
		// The key names the device as well as its address, so a window asked
		// for a device that has left opens nothing for another at its address.
		key, known := tx.byAddr[req.Addr]
		if !known || key != req.Key {
			return notFound, nil
		}
		p := tx.peers[key]
		if req.Until <= now || req.Until > now+int64(MaxUnlock/time.Second) || p.until != 0 && req.Until > p.until {
			return invalid, nil
		}
		// The kernel keeps an existing element's timeout, so a new window
		// replaces the old element instead of adding beside it.
		var changes []Change
		if _, open := tx.unlocked[req.Addr]; open {
			changes = append(changes, Change{Op: OpLock, Addr: req.Addr})
		}
		tx.unlocked[req.Addr] = req.Until
		return ok, append(changes, Change{Op: OpUnlock, Addr: req.Addr, Until: req.Until})

	case netwire.Lock:
		if _, known := tx.byAddr[req.Addr]; !known {
			return notFound, nil
		}
		if _, open := tx.unlocked[req.Addr]; !open {
			return ok, nil
		}
		delete(tx.unlocked, req.Addr)
		return ok, []Change{{Op: OpLock, Addr: req.Addr}}

	case netwire.AddWebPlace:
		b := req.Backend
		if e.tunnel.Block.Contains(b.Addr()) {
			return invalid, nil
		}
		if !e.ceiling.Allows(ceiling.TCP, b) {
			e.log.Warn("netd: refused a web place outside the ceiling", "backend", b.String())
			return netwire.Reply{Status: netwire.Refused}, nil
		}
		var changes []Change
		if old, had := tx.places[req.Place]; had {
			if old == b {
				return ok, nil
			}
			if !backendInUse(tx.places, old, req.Place) {
				changes = append(changes, Change{Op: OpDisallowBackend, Backend: old})
			}
		}
		if !backendInUse(tx.places, b, req.Place) {
			changes = append(changes, Change{Op: OpAllowBackend, Backend: b})
		}
		tx.places[req.Place] = b
		return ok, changes

	case netwire.RemoveWebPlace:
		b, had := tx.places[req.Place]
		if !had {
			return notFound, nil
		}
		delete(tx.places, req.Place)
		for k := range tx.web {
			if k.place == req.Place {
				delete(tx.web, k)
			}
		}
		if backendInUse(tx.places, b, req.Place) {
			return ok, nil // another place still uses the backend
		}
		return ok, []Change{{Op: OpDisallowBackend, Backend: b}}

	case netwire.GrantWebPlace:
		if _, known := tx.byAddr[req.Addr]; !known {
			return notFound, nil
		}
		if _, known := tx.places[req.Place]; !known {
			return notFound, nil
		}
		if !future(req.Until, now) {
			return invalid, nil
		}
		tx.web[webKey{req.Addr, req.Place}] = req.Until
		return ok, nil

	case netwire.RevokeWebPlace:
		k := webKey{req.Addr, req.Place}
		if _, had := tx.web[k]; !had {
			return notFound, nil
		}
		delete(tx.web, k)
		return ok, nil
	}
	return invalid, nil
}

// may answers the proxy's question from the same state. A device that is
// not enrolled, or whose enrolment has ended, is refused. One whose unlock
// window is closed is answered before its place is looked at, so that answer
// is the same for every place and tells nothing of which exist: locked, or
// refused when it holds nothing a code would open. An unlocked device hears
// yes only for a web place it is granted, until the earliest end; an unknown
// place and a refused one get the same no.
func (e *Engine) may(req netwire.Request, now int64) netwire.Reply {
	refused := netwire.Reply{Status: netwire.Refused}
	if req.Verb != netwire.May {
		return refused
	}
	key, known := e.s.byAddr[req.Addr]
	if !known {
		return refused
	}
	p := e.s.peers[key]
	if !future(p.until, now) {
		return refused
	}
	unlockUntil := e.s.unlocked[req.Addr]
	if unlockUntil <= now {
		if !e.s.needsUnlock(req.Addr, now) {
			return refused
		}
		return netwire.Reply{Status: netwire.Locked}
	}
	webUntil, granted := e.s.web[webKey{req.Addr, req.Place}]
	if !granted || !future(webUntil, now) {
		return refused
	}
	until := unlockUntil // an unlock always ends
	for _, u := range []int64{p.until, webUntil} {
		if u != 0 && u < until {
			until = u
		}
	}
	return netwire.Reply{Status: netwire.OK, Until: until}
}

// peers answers one page of Peers: the devices after req.After in address
// order, each with what WireGuard knows of its traffic and when its unlock
// window ends, if it is open now. It changes nothing and never answers a
// preshared key.
func (e *Engine) peers(req netwire.Request, now int64) netwire.Reply {
	addrs := slices.SortedFunc(maps.Keys(e.s.byAddr), netip.Addr.Compare)
	if req.After.IsValid() {
		addrs = slices.DeleteFunc(addrs, func(a netip.Addr) bool { return a.Compare(req.After) <= 0 })
	}
	more := len(addrs) > netwire.PeersPerReply
	addrs = addrs[:min(len(addrs), netwire.PeersPerReply)]
	stats, err := e.apply.Stats()
	if err != nil {
		e.log.Error("netd: WireGuard's peers could not be read")
		return netwire.Reply{Status: netwire.Failed}
	}
	var page []netwire.PeerInfo
	for _, a := range addrs {
		key := e.s.byAddr[a]
		p, s := e.s.peers[key], stats[key]
		info := netwire.PeerInfo{Key: key, Addr: a, Until: p.until, Admin: p.admin,
			Handshake: min(max(s.Handshake, 0), netwire.MaxUntil), Received: s.Received, Sent: s.Sent}
		if open := e.s.unlocked[a]; open > now {
			info.Unlocked = open
		}
		if ep := netip.AddrPortFrom(s.Endpoint.Addr().Unmap(), s.Endpoint.Port()); s.Endpoint.IsValid() && ep.Port() != 0 &&
			ep.Addr().Zone() == "" && !ep.Addr().IsUnspecified() {
			info.Endpoint = ep
		}
		page = append(page, info)
	}
	return netwire.Reply{Status: netwire.OK, Peers: page, More: more}
}

// look opens an app's address to borte-proxy for LookFor, so it can read the
// app's certificate before any web place uses it (ADR 0012). The address must
// be one a web place's app could have: outside the tunnel and inside the
// ceiling, for TCP. The kernel closes it by itself; nothing is saved. A
// second look at an open address opens it anew and takes no more room.
func (e *Engine) look(req netwire.Request, now int64) netwire.Reply {
	b := req.Backend
	if e.tunnel.Block.Contains(b.Addr()) {
		return netwire.Reply{Status: netwire.Invalid}
	}
	if !e.ceiling.Allows(ceiling.TCP, b) {
		e.log.Warn("netd: refused a look outside the ceiling", "app", b.String())
		return netwire.Reply{Status: netwire.Refused}
	}
	maps.DeleteFunc(e.looks, func(_ netip.AddrPort, until int64) bool { return until <= now })
	if _, open := e.looks[b]; !open && len(e.looks) >= MaxLooks {
		e.log.Warn("netd: refused a look while the most that may be open are", "app", b.String())
		return netwire.Reply{Status: netwire.Refused}
	}
	until := now + int64(LookFor/time.Second)
	if err := e.apply.Apply([]Change{{Op: OpAllowLook, Backend: b, Until: until}}); err != nil {
		e.log.Error("netd: an app could not be opened for a look", "app", b.String())
		return netwire.Reply{Status: netwire.Failed}
	}
	e.looks[b] = until
	return netwire.Reply{Status: netwire.OK}
}

// rotate sends every device out and replaces the server's key.
func (e *Engine) rotate(now int64) netwire.Reply {
	tx := e.s.clone()
	var changes []Change
	for _, key := range sortedKeys(tx.peers) {
		changes = append(changes, tx.revoke(key, now)...)
	}
	if err := e.commit(tx, changes); err != nil {
		e.log.Error("netd: everyone could not be sent out")
		return netwire.Reply{Status: netwire.Failed}
	}
	key, err := e.apply.RotateServerKey()
	if err != nil || key == [32]byte{} {
		e.log.Error("netd: the server key could not be replaced")
		return netwire.Reply{Status: netwire.Failed}
	}
	e.serverKey = key
	return netwire.Reply{Status: netwire.OK, ServerKey: key}
}

// revoke removes a device in four steps: the peer, every allow set it is in,
// its open connections, and its address into quarantine.
func (s *state) revoke(key [32]byte, now int64) []Change {
	p := s.peers[key]
	changes := []Change{{Op: OpRemovePeer, Key: key, Addr: p.addr}}
	if p.admin {
		changes = append(changes, Change{Op: OpUnadmit, Addr: p.addr})
	}
	for _, k := range sortedGrants(s.grants) {
		if k.addr == p.addr {
			changes = append(changes, disallow(k, s.grants[k]))
			delete(s.grants, k)
		}
	}
	if _, open := s.unlocked[p.addr]; open {
		changes = append(changes, Change{Op: OpLock, Addr: p.addr})
		delete(s.unlocked, p.addr)
	}
	for k := range s.web {
		if k.addr == p.addr {
			delete(s.web, k)
		}
	}
	delete(s.peers, key)
	delete(s.byAddr, p.addr)
	s.quarantine[p.addr] = now + int64(QuarantineFor/time.Second)
	return append(changes, Change{Op: OpDropConnections, Addr: p.addr})
}

// Sweep ends whatever has expired: devices (revoked in the same four
// steps), grants, unlock windows, web grants and quarantines. Kernel set
// timeouts end grants and unlocks on their own; Sweep keeps the state in
// step and removes expired peers, which the kernel cannot time out.
func (e *Engine) Sweep() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.now().Unix()
	tx := e.s.clone()
	var changes []Change
	for _, key := range sortedKeys(tx.peers) {
		if p := tx.peers[key]; !future(p.until, now) {
			changes = append(changes, tx.revoke(key, now)...)
		}
	}
	for _, k := range sortedGrants(tx.grants) {
		if g := tx.grants[k]; !future(g.until, now) {
			changes = append(changes, disallow(k, g))
			delete(tx.grants, k)
		}
	}
	for _, a := range slices.SortedFunc(maps.Keys(tx.unlocked), netip.Addr.Compare) {
		if tx.unlocked[a] <= now {
			changes = append(changes, Change{Op: OpLock, Addr: a})
			delete(tx.unlocked, a)
		}
	}
	for k, until := range tx.web {
		if !future(until, now) {
			delete(tx.web, k)
		}
	}
	for a, until := range tx.quarantine {
		if until <= now {
			delete(tx.quarantine, a)
		}
	}
	return e.commit(tx, changes)
}

func allow(k grantKey, g grant) Change {
	return Change{Op: OpAllow, Addr: k.addr, Proto: k.proto, Network: k.network, Ports: slices.Clone(g.ports), Until: g.until, NeedsUnlock: k.needsUnlock}
}

func disallow(k grantKey, g grant) Change {
	return Change{Op: OpDisallow, Addr: k.addr, Proto: k.proto, Network: k.network, Ports: slices.Clone(g.ports), NeedsUnlock: k.needsUnlock}
}

func sortedKeys[V any](m map[[32]byte]V) [][32]byte {
	return slices.SortedFunc(maps.Keys(m), func(a, b [32]byte) int { return slices.Compare(a[:], b[:]) })
}

func sortedGrants(m map[grantKey]grant) []grantKey {
	return slices.SortedFunc(maps.Keys(m), func(a, b grantKey) int {
		return cmp.Or(a.addr.Compare(b.addr), cmp.Compare(a.proto, b.proto), a.network.Addr().Compare(b.network.Addr()), cmp.Compare(a.network.Bits(), b.network.Bits()),
			cmp.Compare(b2i(a.needsUnlock), b2i(b.needsUnlock)))
	})
}

// b2i orders false before true: an open grant before a locked one.
func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}
