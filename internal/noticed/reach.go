// Package noticed is `borte-notice`: the one process that holds a bot's token
// and a mail password, and sends Borte's notices with them ([ADR 0016]).
//
// This part of it reaches the two services. It connects to nothing but
// api.telegram.org on 443 and the mail server root named on 465 or 587, each
// only at an address on the internet, checked after its name was looked up.
// TLS comes before any secret, and the certificate must hold for the name. It
// follows no redirect, uses no proxy from the environment, and reads a bounded
// answer. How a try ended is a notice.Result and nothing else: an error may
// hold the token, which is part of an address at Telegram, and an answer holds
// words of somebody else's.
//
// [ADR 0016]: https://github.com/denyfirst/borte/blob/main/docs/adr/0016-notices.md
package noticed

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"syscall"
	"time"

	"github.com/denyfirst/borte/internal/inside"
	"github.com/denyfirst/borte/internal/notice"
)

// Bounds of one try.
const (
	// sendWait bounds one message, from the name's lookup to the last answer.
	sendWait = 45 * time.Second
	dialWait = 10 * time.Second
	// maxHeard bounds what is read from a mail server, its TLS handshake
	// included, and at Telegram what comes beside the answer. A few kilobytes
	// is what they send.
	maxHeard = 256 << 10
)

var (
	errInside  = errors.New("noticed: an address that is not on the internet")
	errPort    = errors.New("noticed: not a port notices go to")
	errTooMuch = errors.New("noticed: the service sent more than a message needs")
)

// Sender reaches the services.
type Sender struct {
	roots *x509.CertPool
	dial  func(ctx context.Context, host string, port uint16) (net.Conn, error)
}

// NewSender returns a Sender that trusts roots, the system's when nil.
func NewSender(roots *x509.CertPool) *Sender { return &Sender{roots: roots, dial: dialOutside} }

// dialOutside connects to host, only on a port notices go to and only at an
// address on the internet. The address judged is the one dialled, after the
// lookup, so a name that leads inside is refused whatever DNS said. systemd
// and borte-netd refuse the same networks to the process.
func dialOutside(ctx context.Context, host string, port uint16) (net.Conn, error) {
	if port != 443 && port != 465 && port != 587 {
		return nil, errPort
	}
	d := net.Dialer{Timeout: dialWait, Control: func(_, address string, _ syscall.RawConn) error { return outside(address, port) }}
	return d.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(int(port))))
}

// outside refuses an address that is not the port at an address on the
// internet.
func outside(address string, port uint16) error {
	at, err := netip.ParseAddrPort(address)
	if err != nil || at.Port() != port {
		return errPort
	}
	for _, n := range inside.Networks() {
		// The list holds the IPv4-mapped addresses and NAT64's too.
		if n.Contains(at.Addr().WithZone("")) {
			return errInside
		}
	}
	return nil
}

// connect dials host and reads at most that many bytes from it.
func (s *Sender) connect(ctx context.Context, host string, port uint16, most int) (net.Conn, error) {
	c, err := s.dial(ctx, host, port)
	if err != nil {
		return nil, err
	}
	return &bounded{Conn: c, left: most}, nil
}

// bounded reads at most left more bytes. It is under TLS, so it counts the
// handshake too. The TLS client over it is its one reader at a time.
type bounded struct {
	net.Conn
	left int
}

func (c *bounded) Read(p []byte) (int, error) {
	if c.left <= 0 {
		return 0, errTooMuch
	}
	n, err := c.Conn.Read(p[:min(len(p), c.left)])
	c.left -= n
	return n, err
}

// tls is the client's side of TLS with host.
func (s *Sender) tls(host string, least uint16) *tls.Config {
	return &tls.Config{ServerName: host, RootCAs: s.roots, MinVersion: least}
}

// failed says how a connection that did not work out ended.
func failed(err error) notice.Result {
	var name *net.DNSError
	var cert *tls.CertificateVerificationError
	switch {
	case errors.Is(err, errInside):
		return notice.Inside
	case errors.As(err, &name) && name.IsNotFound:
		return notice.NoName
	case errors.As(err, &cert):
		return notice.Untrusted
	}
	return notice.Unreachable
}
