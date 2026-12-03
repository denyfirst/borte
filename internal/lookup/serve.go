package lookup

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"time"
)

// Config says who may ask and whom to ask.
type Config struct {
	BortedUID uint32           // the only peer admitted
	Upstreams []netip.AddrPort // the resolvers, asked in this order
	Log       *slog.Logger     // nil discards
}

// Limits.
const (
	// maxConns bounds the queries in hand at once: as many as borted
	// passes on.
	maxConns     = 256
	readTimeout  = 2 * time.Second
	writeTimeout = 2 * time.Second
)

// check refuses root as the peer, no resolver or too many, and any
// address that is not one plain resolver.
func (c Config) check() error {
	if c.BortedUID == 0 || len(c.Upstreams) == 0 || len(c.Upstreams) > MaxUpstreams {
		return ErrConfig
	}
	seen := make(map[netip.AddrPort]bool, len(c.Upstreams))
	for _, u := range c.Upstreams {
		if !ValidUpstream(u) || seen[u] {
			return ErrConfig
		}
		seen[u] = true
	}
	return nil
}

// packetConn is one admitted connection that moves whole messages; the
// Linux implementation refuses truncated messages and passed descriptors.
type packetConn interface {
	readPacket(limit int, deadline time.Time) ([]byte, error)
	writePacket(b []byte, deadline time.Time) error
	Close() error
}

// errRefusedPacket marks a message the connection ends on.
var errRefusedPacket = errors.New("lookup: refused packet")

// serveConn answers the one request on conn.
func serveConn(ctx context.Context, conn packetConn, x exchanger, log *slog.Logger) {
	defer conn.Close()
	data, err := conn.readPacket(maxRequest, time.Now().Add(readTimeout))
	switch {
	case errors.Is(err, errRefusedPacket):
		log.Warn("lookup: refused a packet")
		return
	case err != nil: // the peer left, or the time ran out
		return
	}
	tcp, q, err := decodeRequest(data)
	if err != nil {
		log.Warn("lookup: refused a malformed request")
		return
	}
	resp, err := x.exchange(ctx, q, tcp)
	if err != nil {
		resp = nil
	}
	_ = conn.writePacket(encodeReply(resp), time.Now().Add(writeTimeout))
}
