package netwire

import (
	"encoding/binary"
	"net/netip"
)

// Status is the outcome of a request.
type Status uint8

const (
	OK       Status = 0
	Refused  Status = 1 // outside the ceiling; for May, an unknown place, one not granted, or no such device
	NotFound Status = 2 // no such device, grant or place
	Invalid  Status = 3 // well-formed, but not a request the helper takes (an address outside the tunnel block)
	Failed   Status = 4 // the kernel refused; the helper's own log says why
	Locked   Status = 5 // May only: the device's unlock window is closed and something of its needs it, whatever place it asked about
)

// PeersPerReply bounds one page of Peers, so that a reply stays well under
// MaxMessage whatever the address families: at most 8 × 109 bytes.
const PeersPerReply = 8

// PeerInfo is what Peers tells about one device. It holds no preshared key:
// nothing borte-netd answers ever does, except AddPeer's once.
type PeerInfo struct {
	Key       [32]byte
	Addr      netip.Addr     // its tunnel address
	Until     int64          // when its enrolment ends; 0 for no end
	Unlocked  int64          // when its unlock window ends; 0 while it is locked
	Admin     bool           // in the admin-device set
	Handshake int64          // its latest handshake, Unix seconds; 0 for never
	Received  uint64         // bytes from it
	Sent      uint64         // bytes to it
	Endpoint  netip.AddrPort // where its packets last came from; zero if none yet
}

// Reply is one decoded reply. Secrets travel only where the verb needs them.
type Reply struct {
	Status Status
	// AddPeer, OK: the server's public key, for the device's configuration.
	// RotateServerKey, OK: the new one.
	ServerKey [32]byte
	// AddPeer with WithPSK, OK: the device's preshared key. It goes into that
	// device's QR code once and is never readable from the helper again.
	PSK [32]byte
	// May, OK: when this access ends; 0 means no end.
	Until int64
	// Peers, OK: up to PeersPerReply devices after the request's After, in
	// address order, and whether a later page has more.
	Peers []PeerInfo
	More  bool
}

type carries struct{ serverKey, psk, until, peers bool }

// replyFields says what an accepted reply to req carries.
func replyFields(req Request) carries {
	switch req.Verb {
	case AddPeer:
		return carries{serverKey: true, psk: req.WithPSK}
	case RotateServerKey:
		return carries{serverKey: true}
	case May:
		return carries{until: true}
	case Peers:
		return carries{peers: true}
	}
	return carries{}
}

// statusAllowed holds May to three answers: yes; locked, which is the same
// for every place, so it tells nothing of which exist; and no, the same for an
// unknown place and one the device may not reach. Locked is May's alone.
func statusAllowed(v Verb, s Status) bool {
	if v == May {
		return s == OK || s == Locked || s == Refused
	}
	return s <= Failed
}

// validPage checks a page of Peers: no more than PeersPerReply, every
// address after the one before it and after the request's After, and a
// later page announced only by a full one.
func validPage(req Request, peers []PeerInfo, more bool) bool {
	if len(peers) > PeersPerReply || (more && len(peers) != PeersPerReply) {
		return false
	}
	last := req.After
	for _, p := range peers {
		if !validKey(p.Key) || !validDevice(p.Addr) || (last.IsValid() && p.Addr.Compare(last) <= 0) ||
			p.Until < 0 || p.Until > MaxUntil || p.Unlocked < 0 || p.Unlocked > MaxUntil || p.Handshake < 0 || p.Handshake > MaxUntil ||
			(p.Endpoint != netip.AddrPort{} && !validEndpoint(p.Endpoint)) {
			return false
		}
		last = p.Addr
	}
	return true
}

// validEndpoint holds a device's outer address to one plain form.
func validEndpoint(ap netip.AddrPort) bool {
	a := ap.Addr()
	return a.IsValid() && a.Zone() == "" && !a.Is4In6() && !a.IsUnspecified() && ap.Port() != 0
}

// EncodeReply writes the reply to req. It refuses a reply that carries
// anything its verb and status do not need.
func EncodeReply(req Request, r Reply) ([]byte, error) {
	if _, ok := schema[req.Verb]; !ok || !statusAllowed(req.Verb, r.Status) {
		return nil, ErrMalformed
	}
	c := replyFields(req)
	if r.Status != OK {
		c = carries{}
	}
	if (c.serverKey != validKey(r.ServerKey)) || (c.psk != validKey(r.PSK)) ||
		(!c.until && r.Until != 0) || r.Until < 0 || r.Until > MaxUntil ||
		(!c.peers && (r.Peers != nil || r.More)) || (c.peers && !validPage(req, r.Peers, r.More)) {
		return nil, ErrMalformed
	}
	b := []byte{Version, byte(req.Verb), byte(r.Status)}
	if c.serverKey {
		b = append(b, r.ServerKey[:]...)
	}
	if c.psk {
		b = append(b, r.PSK[:]...)
	}
	if c.until {
		b = binary.BigEndian.AppendUint64(b, uint64(r.Until)) // #nosec G115 -- checked to be 0..MaxUntil.
	}
	if c.peers {
		b = append(b, byte(len(r.Peers))) // #nosec G115 -- validPage bounds the count to PeersPerReply.
		for _, p := range r.Peers {
			b = append(b, p.Key[:]...)
			b = putAddr(b, p.Addr)
			b = binary.BigEndian.AppendUint64(b, uint64(p.Until))    // #nosec G115 -- checked to be 0..MaxUntil.
			b = binary.BigEndian.AppendUint64(b, uint64(p.Unlocked)) // #nosec G115 -- checked to be 0..MaxUntil.
			b = append(b, flag(p.Admin))
			b = binary.BigEndian.AppendUint64(b, uint64(p.Handshake)) // #nosec G115 -- checked to be 0..MaxUntil.
			b = binary.BigEndian.AppendUint64(b, p.Received)
			b = binary.BigEndian.AppendUint64(b, p.Sent)
			if p.Endpoint == (netip.AddrPort{}) {
				b = append(b, 0)
			} else {
				b = binary.BigEndian.AppendUint16(putAddr(b, p.Endpoint.Addr()), p.Endpoint.Port())
			}
		}
		b = append(b, flag(r.More))
	}
	if len(b) > MaxMessage {
		return nil, ErrMalformed
	}
	return b, nil
}

func flag(on bool) byte {
	if on {
		return 1
	}
	return 0
}

// DecodeReply reads the reply to req and accepts only what EncodeReply
// would write for it.
func DecodeReply(req Request, data []byte) (Reply, error) {
	if len(data) < 3 || len(data) > MaxMessage || data[0] != Version || Verb(data[1]) != req.Verb {
		return Reply{}, ErrMalformed
	}
	r := Reply{Status: Status(data[2])}
	if _, ok := schema[req.Verb]; !ok || !statusAllowed(req.Verb, r.Status) {
		return Reply{}, ErrMalformed
	}
	c := replyFields(req)
	if r.Status != OK {
		c = carries{}
	}
	in := reader{b: data[3:]}
	if c.serverKey {
		v, ok := in.take(32)
		if !ok || !validKey([32]byte(v)) {
			return Reply{}, ErrMalformed
		}
		r.ServerKey = [32]byte(v)
	}
	if c.psk {
		v, ok := in.take(32)
		if !ok || !validKey([32]byte(v)) {
			return Reply{}, ErrMalformed
		}
		r.PSK = [32]byte(v)
	}
	if c.until {
		v, ok := in.take(8)
		if !ok || binary.BigEndian.Uint64(v) > MaxUntil {
			return Reply{}, ErrMalformed
		}
		r.Until = int64(binary.BigEndian.Uint64(v)) // #nosec G115 -- checked to be at most MaxUntil.
	}
	if c.peers {
		peers, more, ok := in.page()
		if !ok || !validPage(req, peers, more) {
			return Reply{}, ErrMalformed
		}
		r.Peers, r.More = peers, more
	}
	if len(in.b) != 0 {
		return Reply{}, ErrMalformed
	}
	return r, nil
}

// page reads a page of Peers. validPage checks what it means.
func (in *reader) page() ([]PeerInfo, bool, bool) {
	n, ok := in.take(1)
	if !ok || n[0] > PeersPerReply {
		return nil, false, false
	}
	var peers []PeerInfo // an empty page reads back as nil, as it was written
	if n[0] > 0 {
		peers = make([]PeerInfo, n[0])
	}
	for i := range peers {
		p := &peers[i]
		k, ok := in.take(32)
		if !ok {
			return nil, false, false
		}
		p.Key = [32]byte(k)
		if p.Addr, ok = in.addr(); !ok {
			return nil, false, false
		}
		v, ok := in.take(8 + 8 + 1 + 8 + 8 + 8)
		if !ok || v[16] > 1 {
			return nil, false, false
		}
		until, unlocked, handshake := binary.BigEndian.Uint64(v[0:]), binary.BigEndian.Uint64(v[8:]), binary.BigEndian.Uint64(v[17:])
		if until > MaxUntil || unlocked > MaxUntil || handshake > MaxUntil {
			return nil, false, false
		}
		p.Until = int64(until)         // #nosec G115 -- checked to be at most MaxUntil.
		p.Unlocked = int64(unlocked)   // #nosec G115 -- checked to be at most MaxUntil.
		p.Handshake = int64(handshake) // #nosec G115 -- checked to be at most MaxUntil.
		p.Admin = v[16] == 1
		p.Received, p.Sent = binary.BigEndian.Uint64(v[25:]), binary.BigEndian.Uint64(v[33:])
		if len(in.b) > 0 && in.b[0] == 0 {
			in.b = in.b[1:]
			continue
		}
		a, ok := in.addr()
		port, ok2 := in.take(2)
		if !ok || !ok2 {
			return nil, false, false
		}
		p.Endpoint = netip.AddrPortFrom(a, binary.BigEndian.Uint16(port))
	}
	m, ok := in.take(1)
	if !ok || m[0] > 1 {
		return nil, false, false
	}
	return peers, m[0] == 1, true
}
