// Package netwire is the request protocol of `borte-netd`, the only process
// that touches WireGuard and nftables.
//
// `borted` sends requests on the main socket and `borte-proxy` asks its one
// read-only question on a socket of its own ([ADR 0002], [ADR 0006]). Each
// request is one Unix seqpacket message and gets one reply. A message has a
// fixed shape for its verb: a version byte, the verb, then exactly the
// fields the verb takes, each in one canonical binary form. Anything else
// is refused before `borte-netd` looks at its meaning: a short or long
// message, a field the verb does not take, a non-canonical address, network
// or port list. Whether a request is inside the ceiling is `borte-netd`'s
// next check, not this package's.
//
// [ADR 0002]: https://github.com/denyfirst/borte/blob/main/docs/adr/0002-privilege-split-and-ceiling.md
// [ADR 0006]: https://github.com/denyfirst/borte/blob/main/docs/adr/0006-web-places.md
package netwire

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"slices"

	"github.com/denyfirst/borte/internal/ceiling"
)

// Version is the protocol version every message starts with.
const Version = 1

// MaxMessage bounds every request and reply.
const MaxMessage = 1024

// MaxUntil is the latest end time a message may carry: 2100-01-01 UTC.
const MaxUntil = 4102444800

// maxPorts matches the ceiling's limit for one rule.
const maxPorts = 64

// Verb names what a request asks for.
type Verb uint8

const (
	AddPeer         Verb = 1  // enrol a device's public key at a tunnel address
	RemovePeer      Verb = 2  // revoke a device
	SetExpiry       Verb = 3  // change when a device's enrolment ends
	Grant           Verb = 4  // let a device reach a network's ports
	RevokeGrant     Verb = 5  // take that back
	Unlock          Verb = 6  // open a device's locked places until a time
	Lock            Verb = 7  // close them now
	RotateServerKey Verb = 8  // replace the server's key ("Everyone out")
	AddWebPlace     Verb = 9  // register a web place's backend
	RemoveWebPlace  Verb = 10 // remove it
	GrantWebPlace   Verb = 11 // let a device reach a web place
	RevokeWebPlace  Verb = 12 // take that back
	AddAdmin        Verb = 13 // put an enrolled device in the admin-device set
	RemoveAdmin     Verb = 14 // take it out
	Peers           Verb = 15 // read the devices WireGuard holds, one page at a time
	Look            Verb = 16 // let borte-proxy reach an app's address for one look at its certificate
	May             Verb = 32 // the proxy's question: may this device reach this place now?
)

// Socket is where a verb may arrive.
type Socket uint8

const (
	MainSocket     Socket = 1 // borted's socket
	QuestionSocket Socket = 2 // borte-proxy's socket
)

// Socket reports the one socket a verb belongs to, or 0 for no verb.
func (v Verb) Socket() Socket {
	switch {
	case v == May:
		return QuestionSocket
	case v >= AddPeer && v <= Look:
		return MainSocket
	}
	return 0
}

type field uint8

const (
	fKey           field = iota + 1 // 32 bytes, not all zero
	fAddr                           // a device's tunnel address
	fProto                          // tcp or udp
	fNetwork                        // a canonical network
	fPorts                          // a count, then ascending ranges
	fUntil                          // 0 for no end, else Unix seconds up to MaxUntil
	fUntilRequired                  // as fUntil, but 0 is refused
	fWithPSK                        // 0 or 1
	fNeedsUnlock                    // 0 or 1
	fPlace                          // a web place's number, not 0
	fBackend                        // a web place's backend address and port
	fAfter                          // where a page of Peers starts: 0 for the first, else a device's address
)

// The fields each verb takes, in wire order.
var schema = map[Verb][]field{
	AddPeer:         {fKey, fAddr, fUntil, fWithPSK},
	RemovePeer:      {fKey},
	SetExpiry:       {fKey, fUntil},
	Grant:           {fAddr, fProto, fNetwork, fPorts, fUntil, fNeedsUnlock},
	RevokeGrant:     {fAddr, fProto, fNetwork, fNeedsUnlock},
	Unlock:          {fKey, fAddr, fUntilRequired},
	Lock:            {fAddr},
	RotateServerKey: {},
	AddWebPlace:     {fPlace, fBackend},
	RemoveWebPlace:  {fPlace},
	GrantWebPlace:   {fAddr, fPlace, fUntil},
	RevokeWebPlace:  {fAddr, fPlace},
	AddAdmin:        {fAddr},
	RemoveAdmin:     {fAddr},
	Peers:           {fAfter},
	Look:            {fBackend},
	May:             {fAddr, fPlace},
}

// Request is one decoded request. Only the fields its verb takes are set.
type Request struct {
	Verb        Verb
	Key         [32]byte            // a device's public key
	Addr        netip.Addr          // a device's tunnel address
	Proto       ceiling.Proto       // for grants
	Network     netip.Prefix        // for grants
	Ports       []ceiling.PortRange // for grants
	Until       int64               // Unix seconds; 0 means no end where allowed
	WithPSK     bool                // AddPeer: make a preshared key and return it once
	NeedsUnlock bool                // Grant, RevokeGrant: reachable only while the device is unlocked, held apart from an open grant
	Place       uint32              // a web place
	Backend     netip.AddrPort      // AddWebPlace, Look: where the proxy connects
	After       netip.Addr          // Peers: the page starts after this address; zero for the first page
}

// ErrMalformed is returned for any message or request this protocol refuses.
var ErrMalformed = errors.New("malformed netd message")

// Encode writes a request in its one canonical form. It refuses a request
// that sets a field its verb does not take, so a caller's mistake cannot
// travel as data the helper might act on later.
func Encode(r Request) ([]byte, error) {
	fields, ok := schema[r.Verb]
	if !ok || !onlyTaken(r, fields) {
		return nil, ErrMalformed
	}
	b := []byte{Version, byte(r.Verb)}
	for _, f := range fields {
		var ok bool
		if b, ok = put(b, f, r); !ok {
			return nil, ErrMalformed
		}
	}
	if len(b) > MaxMessage {
		return nil, ErrMalformed
	}
	return b, nil
}

// Decode reads one request. It accepts only what Encode writes.
func Decode(data []byte) (Request, error) {
	if len(data) < 2 || len(data) > MaxMessage || data[0] != Version {
		return Request{}, ErrMalformed
	}
	r := Request{Verb: Verb(data[1])}
	fields, ok := schema[r.Verb]
	if !ok {
		return Request{}, ErrMalformed
	}
	in := reader{b: data[2:]}
	for _, f := range fields {
		if !in.get(f, &r) {
			return Request{}, ErrMalformed
		}
	}
	if len(in.b) != 0 {
		return Request{}, ErrMalformed
	}
	return r, nil
}

// onlyTaken reports whether every field the verb does not take is zero.
func onlyTaken(r Request, fields []field) bool {
	has := func(f ...field) bool {
		return slices.ContainsFunc(f, func(x field) bool { return slices.Contains(fields, x) })
	}
	return (has(fKey) || r.Key == [32]byte{}) &&
		(has(fAddr) || r.Addr == netip.Addr{}) &&
		(has(fProto) || r.Proto == 0) &&
		(has(fNetwork) || r.Network == netip.Prefix{}) &&
		(has(fPorts) || r.Ports == nil) &&
		(has(fUntil, fUntilRequired) || r.Until == 0) &&
		(has(fWithPSK) || !r.WithPSK) &&
		(has(fNeedsUnlock) || !r.NeedsUnlock) &&
		(has(fPlace) || r.Place == 0) &&
		(has(fBackend) || r.Backend == netip.AddrPort{}) &&
		(has(fAfter) || r.After == netip.Addr{})
}

func put(b []byte, f field, r Request) ([]byte, bool) {
	switch f {
	case fKey:
		return append(b, r.Key[:]...), validKey(r.Key)
	case fAddr:
		return putAddr(b, r.Addr), validDevice(r.Addr)
	case fProto:
		return append(b, byte(r.Proto)), r.Proto == ceiling.TCP || r.Proto == ceiling.UDP
	case fNetwork:
		b = putAddr(b, r.Network.Addr())
		return append(b, byte(r.Network.Bits())), validNetwork(r.Network) // #nosec G115 -- validNetwork bounds Bits to 0..128.
	case fPorts:
		if !validPorts(r.Ports) {
			return b, false
		}
		b = append(b, byte(len(r.Ports))) // #nosec G115 -- validPorts bounds the count to maxPorts (64).
		for _, p := range r.Ports {
			b = binary.BigEndian.AppendUint16(b, p.First)
			b = binary.BigEndian.AppendUint16(b, p.Last)
		}
		return b, true
	case fUntil, fUntilRequired:
		ok := r.Until >= 0 && r.Until <= MaxUntil && (f == fUntil || r.Until > 0)
		return binary.BigEndian.AppendUint64(b, uint64(r.Until)), ok // #nosec G115 -- checked to be 0..MaxUntil.
	case fWithPSK:
		if r.WithPSK {
			return append(b, 1), true
		}
		return append(b, 0), true
	case fNeedsUnlock:
		if r.NeedsUnlock {
			return append(b, 1), true
		}
		return append(b, 0), true
	case fPlace:
		return binary.BigEndian.AppendUint32(b, r.Place), r.Place != 0
	case fBackend:
		b = putAddr(b, r.Backend.Addr())
		return binary.BigEndian.AppendUint16(b, r.Backend.Port()), validBackend(r.Backend)
	case fAfter:
		if r.After == (netip.Addr{}) {
			return append(b, 0), true
		}
		return putAddr(b, r.After), validDevice(r.After)
	}
	return b, false
}

func putAddr(b []byte, a netip.Addr) []byte {
	if a.Is4() {
		v := a.As4()
		return append(append(b, 4), v[:]...)
	}
	v := a.As16()
	return append(append(b, 6), v[:]...)
}

type reader struct{ b []byte }

func (in *reader) take(n int) ([]byte, bool) {
	if len(in.b) < n {
		return nil, false
	}
	out := in.b[:n]
	in.b = in.b[n:]
	return out, true
}

func (in *reader) addr() (netip.Addr, bool) {
	family, ok := in.take(1)
	if !ok {
		return netip.Addr{}, false
	}
	switch family[0] {
	case 4:
		v, ok := in.take(4)
		if !ok {
			return netip.Addr{}, false
		}
		return netip.AddrFrom4([4]byte(v)), true
	case 6:
		v, ok := in.take(16)
		if !ok {
			return netip.Addr{}, false
		}
		a := netip.AddrFrom16([16]byte(v))
		return a, !a.Is4In6() // an IPv4 address has one form: family 4
	}
	return netip.Addr{}, false
}

func (in *reader) get(f field, r *Request) bool {
	switch f {
	case fKey:
		v, ok := in.take(32)
		if ok {
			r.Key = [32]byte(v)
		}
		return ok && validKey(r.Key)
	case fAddr:
		a, ok := in.addr()
		r.Addr = a
		return ok && validDevice(a)
	case fProto:
		v, ok := in.take(1)
		if ok {
			r.Proto = ceiling.Proto(v[0])
		}
		return ok && (r.Proto == ceiling.TCP || r.Proto == ceiling.UDP)
	case fNetwork:
		a, ok := in.addr()
		bits, ok2 := in.take(1)
		if !ok || !ok2 {
			return false
		}
		p, err := a.Prefix(int(bits[0]))
		r.Network = netip.PrefixFrom(a, int(bits[0]))
		return err == nil && p == r.Network && validNetwork(r.Network)
	case fPorts:
		n, ok := in.take(1)
		if !ok || n[0] == 0 || n[0] > maxPorts {
			return false
		}
		raw, ok := in.take(4 * int(n[0]))
		if !ok {
			return false
		}
		r.Ports = make([]ceiling.PortRange, n[0])
		for i := range r.Ports {
			r.Ports[i] = ceiling.PortRange{First: binary.BigEndian.Uint16(raw[4*i:]), Last: binary.BigEndian.Uint16(raw[4*i+2:])}
		}
		return validPorts(r.Ports)
	case fUntil, fUntilRequired:
		v, ok := in.take(8)
		if !ok {
			return false
		}
		u := binary.BigEndian.Uint64(v)
		if u > MaxUntil || (f == fUntilRequired && u == 0) {
			return false
		}
		r.Until = int64(u) // #nosec G115 -- checked to be at most MaxUntil.
		return true
	case fWithPSK:
		v, ok := in.take(1)
		r.WithPSK = ok && v[0] == 1
		return ok && v[0] <= 1
	case fNeedsUnlock:
		v, ok := in.take(1)
		r.NeedsUnlock = ok && v[0] == 1
		return ok && v[0] <= 1
	case fPlace:
		v, ok := in.take(4)
		if ok {
			r.Place = binary.BigEndian.Uint32(v)
		}
		return ok && r.Place != 0
	case fBackend:
		a, ok := in.addr()
		v, ok2 := in.take(2)
		if !ok || !ok2 {
			return false
		}
		r.Backend = netip.AddrPortFrom(a, binary.BigEndian.Uint16(v))
		return validBackend(r.Backend)
	case fAfter:
		if len(in.b) > 0 && in.b[0] == 0 {
			in.b = in.b[1:]
			return true
		}
		a, ok := in.addr()
		r.After = a
		return ok && validDevice(a)
	}
	return false
}

func validKey(k [32]byte) bool { return k != [32]byte{} }

// validDevice holds a device's tunnel address to a plain unicast address.
// Whether it lies in the tunnel block is borte-netd's check.
func validDevice(a netip.Addr) bool {
	return a.IsValid() && a.Zone() == "" && !a.Is4In6() && a.IsGlobalUnicast()
}

func validNetwork(p netip.Prefix) bool {
	return p.IsValid() && p.Addr().Zone() == "" && !p.Addr().Is4In6() && p.Masked() == p
}

func validBackend(ap netip.AddrPort) bool {
	return validDevice(ap.Addr()) && ap.Port() != 0
}

func validPorts(ports []ceiling.PortRange) bool {
	if len(ports) == 0 || len(ports) > maxPorts {
		return false
	}
	for i, p := range ports {
		if p.First == 0 || p.Last < p.First || (i > 0 && p.First <= ports[i-1].Last) {
			return false
		}
	}
	return true
}
