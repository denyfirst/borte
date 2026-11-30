package netwire

import "encoding/binary"

// Status is the outcome of a request.
type Status uint8

const (
	OK       Status = 0
	Refused  Status = 1 // outside the ceiling, or (for May) not allowed now
	NotFound Status = 2 // no such device, grant or place
	Invalid  Status = 3 // well-formed, but not a request the helper takes (an address outside the tunnel block)
	Failed   Status = 4 // the kernel refused; the helper's own log says why
)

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
}

// replyFields says what an accepted reply to req carries.
func replyFields(req Request) (serverKey, psk, until bool) {
	switch req.Verb {
	case AddPeer:
		return true, req.WithPSK, false
	case RotateServerKey:
		return true, false, false
	case May:
		return false, false, true
	}
	return false, false, false
}

// statusAllowed holds May to two answers, so the proxy cannot tell an unknown
// place from one the device may not reach.
func statusAllowed(v Verb, s Status) bool {
	if v == May {
		return s == OK || s == Refused
	}
	return s <= Failed
}

// EncodeReply writes the reply to req. It refuses a reply that carries
// anything its verb and status do not need.
func EncodeReply(req Request, r Reply) ([]byte, error) {
	if _, ok := schema[req.Verb]; !ok || !statusAllowed(req.Verb, r.Status) {
		return nil, ErrMalformed
	}
	serverKey, psk, until := replyFields(req)
	if r.Status != OK {
		serverKey, psk, until = false, false, false
	}
	if (serverKey != validKey(r.ServerKey)) || (psk != validKey(r.PSK)) ||
		(!until && r.Until != 0) || r.Until < 0 || r.Until > MaxUntil {
		return nil, ErrMalformed
	}
	b := []byte{Version, byte(req.Verb), byte(r.Status)}
	if serverKey {
		b = append(b, r.ServerKey[:]...)
	}
	if psk {
		b = append(b, r.PSK[:]...)
	}
	if until {
		b = binary.BigEndian.AppendUint64(b, uint64(r.Until)) // #nosec G115 -- checked to be 0..MaxUntil.
	}
	return b, nil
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
	serverKey, psk, until := replyFields(req)
	if r.Status != OK {
		serverKey, psk, until = false, false, false
	}
	in := reader{b: data[3:]}
	if serverKey {
		v, ok := in.take(32)
		if !ok || !validKey([32]byte(v)) {
			return Reply{}, ErrMalformed
		}
		r.ServerKey = [32]byte(v)
	}
	if psk {
		v, ok := in.take(32)
		if !ok || !validKey([32]byte(v)) {
			return Reply{}, ErrMalformed
		}
		r.PSK = [32]byte(v)
	}
	if until {
		v, ok := in.take(8)
		if !ok || binary.BigEndian.Uint64(v) > MaxUntil {
			return Reply{}, ErrMalformed
		}
		r.Until = int64(binary.BigEndian.Uint64(v)) // #nosec G115 -- checked to be at most MaxUntil.
	}
	if len(in.b) != 0 {
		return Reply{}, ErrMalformed
	}
	return r, nil
}
