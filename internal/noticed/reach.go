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
	"time"

	"github.com/denyfirst/borte/internal/notice"
	"github.com/denyfirst/borte/internal/outside"
)

// Bounds of one try.
const (
	// sendWait bounds one message, from the name's lookup to the last answer.
	sendWait = 45 * time.Second
	// maxHeard bounds what is read from a mail server, its TLS handshake
	// included, and at Telegram what comes beside the answer. A few kilobytes
	// is what they send.
	maxHeard = 256 << 10
)

var errPort = errors.New("noticed: not a port notices go to")

// Sender reaches the services.
type Sender struct {
	roots *x509.CertPool
	dial  func(ctx context.Context, host string, port uint16, most int) (net.Conn, error)
}

// NewSender returns a Sender that trusts roots, the system's when nil.
func NewSender(roots *x509.CertPool) *Sender { return &Sender{roots: roots, dial: dialOutside} }

// dialOutside connects to host, only on a port notices go to and only at an
// address on the internet, and reads at most that many bytes from it.
func dialOutside(ctx context.Context, host string, port uint16, most int) (net.Conn, error) {
	if port != 443 && port != 465 && port != 587 {
		return nil, errPort
	}
	return outside.Dial(ctx, host, port, most)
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
	case errors.Is(err, outside.ErrInside):
		return notice.Inside
	case errors.As(err, &name) && name.IsNotFound:
		return notice.NoName
	case errors.As(err, &cert):
		return notice.Untrusted
	}
	return notice.Unreachable
}
