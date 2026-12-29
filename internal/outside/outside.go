// Package outside connects to a server on the internet, and to nothing else.
//
// borte-notice and borte-updates speak to servers they know by name alone. A
// name may lead anywhere: to the host itself, to a network behind the gate, to
// a cloud's metadata service. So the address judged is the one dialled, after
// the lookup, whatever DNS said. systemd and borte-netd refuse the same
// networks to both processes.
package outside

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"syscall"
	"time"

	"github.com/denyfirst/borte/internal/inside"
)

// Wait bounds one connection, the name's lookup included.
const Wait = 10 * time.Second

var (
	// ErrInside is an address that is not on the internet.
	ErrInside = errors.New("outside: an address that is not on the internet")
	// ErrPort is an address without the port that was asked for.
	ErrPort = errors.New("outside: not the port asked for")
	// ErrTooMuch ends a connection that said more than it was let.
	ErrTooMuch = errors.New("outside: the server sent more than was asked for")
)

// Dial connects to that port of host, only at an address on the internet, and
// reads at most that many bytes from it.
func Dial(ctx context.Context, host string, port uint16, most int) (net.Conn, error) {
	return dial(ctx, host, port, most, judge)
}

// dial is Dial with the judgement given, for a test that has no internet.
func dial(ctx context.Context, host string, port uint16, most int, judge func(address string, port uint16) error) (net.Conn, error) {
	d := net.Dialer{Timeout: Wait, Control: func(_, address string, _ syscall.RawConn) error { return judge(address, port) }}
	c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(int(port))))
	if err != nil {
		return nil, err
	}
	return Bound(c, most), nil
}

// judge refuses an address that is not the port at an address on the internet.
func judge(address string, port uint16) error {
	at, err := netip.ParseAddrPort(address)
	if err != nil || at.Port() != port {
		return ErrPort
	}
	for _, n := range inside.Networks() {
		// The list holds the IPv4-mapped addresses and NAT64's too.
		if n.Contains(at.Addr().WithZone("")) {
			return ErrInside
		}
	}
	return nil
}

// Bound is c, of which at most that many bytes are read. It goes under TLS, so
// it counts the handshake too. The TLS client over it is its one reader at a
// time.
func Bound(c net.Conn, most int) net.Conn { return &bounded{Conn: c, left: most} }

type bounded struct {
	net.Conn
	left int
}

func (c *bounded) Read(p []byte) (int, error) {
	if c.left <= 0 {
		return 0, ErrTooMuch
	}
	n, err := c.Conn.Read(p[:min(len(p), c.left)])
	c.left -= n
	return n, err
}
