package lookup

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"time"

	"github.com/denyfirst/borte/internal/dnswire"
)

// Times.
const (
	// tryTimeout bounds asking one resolver.
	tryTimeout = 2 * time.Second
	// exchangeTimeout bounds asking them all, inside the five seconds
	// borted waits.
	exchangeTimeout = 4 * time.Second
)

// errNotAnswer is a message that does not answer the query sent.
var errNotAnswer = errors.New("lookup: not the answer")

// exchanger asks the resolvers.
type exchanger struct {
	upstreams []netip.AddrPort
	try       time.Duration
	newID     func() uint16
}

// randomID is a query ID no one outside can guess.
func randomID() uint16 {
	var b [2]byte
	_, _ = rand.Read(b[:]) // never fails; Go stops the program first
	return binary.BigEndian.Uint16(b[:])
}

// Ask asks server q once, over TCP when tcp is set and over UDP otherwise,
// with an ID no one outside can guess, and returns the answer with q's own
// ID. It is for questions the gate asks for itself, such as borte-certd's;
// ctx bounds it, and without a deadline it lasts two seconds.
func Ask(ctx context.Context, server netip.AddrPort, q dnswire.Query, tcp bool) ([]byte, error) {
	id := randomID()
	msg, err := q.Pack(id)
	if err != nil {
		return nil, err
	}
	var resp []byte
	if tcp {
		resp, err = askTCP(ctx, server, q, id, msg)
	} else {
		resp, err = askUDP(ctx, server, q, id, msg)
	}
	if err != nil {
		return nil, err
	}
	binary.BigEndian.PutUint16(resp, q.ID)
	return resp, nil
}

// exchange asks each resolver in turn until one answers q, and returns its
// answer with q's own ID.
func (x exchanger) exchange(ctx context.Context, q dnswire.Query, tcp bool) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, exchangeTimeout)
	defer cancel()
	for _, up := range x.upstreams {
		if ctx.Err() != nil {
			break
		}
		id := x.newID()
		msg, err := q.Pack(id)
		if err != nil {
			return nil, err
		}
		try, stop := context.WithTimeout(ctx, x.try)
		var resp []byte
		if tcp {
			resp, err = askTCP(try, up, q, id, msg)
		} else {
			resp, err = askUDP(try, up, q, id, msg)
		}
		stop()
		if err == nil {
			binary.BigEndian.PutUint16(resp, q.ID)
			return resp, nil
		}
	}
	return nil, ErrNoAnswer
}

// askUDP asks one resolver over UDP from a socket of its own, connected to
// that resolver, so the kernel drops what anyone else sends. A datagram
// that is not the answer is passed over while the try lasts.
func askUDP(ctx context.Context, up netip.AddrPort, q dnswire.Query, id uint16, msg []byte) ([]byte, error) {
	var d net.Dialer
	c, err := d.DialContext(ctx, "udp", up.String())
	if err != nil {
		return nil, err
	}
	defer c.Close()
	if err := bound(ctx, c); err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = c.SetDeadline(time.Unix(1, 0)) })
	defer stop()
	if _, err := c.Write(msg); err != nil {
		return nil, err
	}
	// The buffer takes any datagram whole, so a longer one is read and
	// passed over on every system rather than failing the read on some.
	limit := q.UDPLimit()
	buf := make([]byte, 65536)
	for {
		n, err := c.Read(buf)
		if err != nil {
			return nil, err
		}
		if n <= limit && q.Answers(id, buf[:n]) {
			return append([]byte(nil), buf[:n]...), nil
		}
	}
}

// askTCP asks one resolver over TCP, framed by the two-byte length.
func askTCP(ctx context.Context, up netip.AddrPort, q dnswire.Query, id uint16, msg []byte) ([]byte, error) {
	var d net.Dialer
	c, err := d.DialContext(ctx, "tcp", up.String())
	if err != nil {
		return nil, err
	}
	defer c.Close()
	if err := bound(ctx, c); err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = c.SetDeadline(time.Unix(1, 0)) })
	defer stop()
	framed := make([]byte, 2+len(msg))
	binary.BigEndian.PutUint16(framed, uint16(len(msg))) // #nosec G115 -- a packed query is at most maxQuery bytes.
	copy(framed[2:], msg)
	if _, err := c.Write(framed); err != nil {
		return nil, err
	}
	var size [2]byte
	if _, err := io.ReadFull(c, size[:]); err != nil {
		return nil, err
	}
	resp := make([]byte, binary.BigEndian.Uint16(size[:]))
	if _, err := io.ReadFull(c, resp); err != nil {
		return nil, err
	}
	if !q.Answers(id, resp) {
		return nil, errNotAnswer
	}
	return resp, nil
}

// bound sets the connection's deadline to the context's.
func bound(ctx context.Context, c net.Conn) error {
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(tryTimeout)
	}
	return c.SetDeadline(deadline)
}
