// Package lookup is borte-lookup, which passes devices' DNS queries from
// borted to the host's resolvers, and borted's client of it.
//
// borted has no network of its own, so it cannot ask a resolver itself.
// borte-lookup is the one process with a way out for DNS: it runs as its
// own user, holds no file and no secret, and systemd lets it reach only the
// resolvers' addresses.
//
// borted speaks to it over a Unix seqpacket socket that systemd makes. The
// server admits only borted's UID by SO_PEERCRED, and the client speaks only
// to a socket root made. One connection carries one query:
//
//   - the request is one byte, U or T, for whether the device asked over UDP
//     or TCP, then the query exactly as dnswire.Query.Pack builds it, so
//     nothing else reaches a resolver;
//   - the reply is the byte A and the answer, or the byte F alone when no
//     resolver answered.
//
// Each query goes to the resolvers in order, each time with a fresh random
// ID, over UDP or TCP as the device asked. An answer is taken only from the
// resolver asked, with that ID and the question sent, and it goes back with
// the query's own ID. Nothing here logs a name.
package lookup

import (
	"errors"
	"net/netip"

	"github.com/denyfirst/borte/internal/dnswire"
)

// Bytes of the protocol.
const (
	overUDP  = 'U'
	overTCP  = 'T'
	answered = 'A'
	failed   = 'F'
)

// Sizes.
const (
	// maxQuery is the longest query Pack builds: a header, one question
	// of at most 255 bytes of name, and an OPT record without options.
	maxQuery   = 512
	maxRequest = 1 + maxQuery
	maxReply   = 1 + dnswire.MaxTCP
	// MaxUpstreams is how many resolvers may be named, as in
	// /etc/resolv.conf.
	MaxUpstreams = 3
)

var (
	// ErrConfig is returned for a configuration that cannot be served.
	ErrConfig = errors.New("lookup: invalid configuration")
	// ErrRequest is a request that is refused.
	ErrRequest = errors.New("lookup: refused request")
	// ErrReply is a reply that is refused.
	ErrReply = errors.New("lookup: refused reply")
	// ErrServer is returned when the socket was not made by the expected
	// user.
	ErrServer = errors.New("lookup: the socket was not made by the expected user")
	// ErrNoAnswer is returned when no resolver answered.
	ErrNoAnswer = errors.New("lookup: no resolver answered")
)

// ValidUpstream reports whether a resolver's address can be used: one
// plain unicast address and a port.
func ValidUpstream(u netip.AddrPort) bool {
	a := u.Addr()
	return u.IsValid() && u.Port() != 0 && !a.IsUnspecified() && !a.IsMulticast() && a.Zone() == "" && !a.Is4In6()
}

// encodeRequest builds a request.
func encodeRequest(tcp bool, query []byte) ([]byte, error) {
	if len(query) == 0 || len(query) > maxQuery {
		return nil, ErrRequest
	}
	way := byte(overUDP)
	if tcp {
		way = overTCP
	}
	return append([]byte{way}, query...), nil
}

// decodeRequest reads a request. The query must be exactly what
// dnswire.Query.Pack builds from it with its own ID.
func decodeRequest(data []byte) (bool, dnswire.Query, error) {
	if len(data) < 2 || len(data) > maxRequest || data[0] != overUDP && data[0] != overTCP {
		return false, dnswire.Query{}, ErrRequest
	}
	query := data[1:]
	q, err := dnswire.Parse(query)
	if err != nil {
		return false, q, ErrRequest
	}
	again, err := q.Pack(q.ID)
	if err != nil || string(again) != string(query) {
		return false, q, ErrRequest
	}
	return data[0] == overTCP, q, nil
}

// encodeReply builds a reply: the answer, or failure when there is none.
func encodeReply(answer []byte) []byte {
	if answer == nil {
		return []byte{failed}
	}
	return append([]byte{answered}, answer...)
}

// decodeReply reads a reply.
func decodeReply(data []byte) ([]byte, error) {
	switch {
	case len(data) == 1 && data[0] == failed:
		return nil, ErrNoAnswer
	case len(data) > 1 && len(data) <= maxReply && data[0] == answered:
		return data[1:], nil
	}
	return nil, ErrReply
}
