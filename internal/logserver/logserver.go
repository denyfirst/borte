// Package logserver gives records of the audit log to the organisation's own
// log server ([ADR 0018]): as syslog messages (RFC 5424) over TLS (RFC 5425),
// which rsyslog, syslog-ng and most others take.
//
// The server is held to the certificate root said yes to, as a web place's app
// is to its own. One that shows another gets nothing.
//
// Syslog has no answer to a message. But whoever ends its side of a TLS
// connection gets the other side's end back once that side has read
// everything (RFC 5425, 4.4). So every call opens a connection, says what it
// has, ends its side and waits for the server's end: then it has arrived, and
// nobody on the way can make that end up.
//
// rsyslog reads everything too, but then it closes the connection without
// ending TLS. This system still knows that the server's took every byte and
// that no reset came back, so nothing is lost. But a server that is not there
// could be played by somebody on the way, and so that is a result of its own.
//
// Nothing the server says is kept or passed on.
//
// [ADR 0018]: https://github.com/denyfirst/borte/blob/main/docs/adr/0018-a-copy-of-the-audit-log.md
package logserver

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"time"

	"github.com/denyfirst/borte/internal/appcert"
	"github.com/denyfirst/borte/internal/audit"
)

// Port is where a log server takes syslog over TLS.
const Port = 6514

const (
	// reach is how long a connection may take to open, its handshake too.
	reach = 10 * time.Second
	// within is how long a whole call may take.
	within = time.Minute
	// linger is how long the connection may take to close once the server has
	// ended its side.
	linger = 2 * time.Second
)

// Result is how a call ended. The numbers go between processes, so one is
// never used again for something else.
type Result uint8

const (
	Arrived     Result = 1  // the server read everything, and ended TLS
	Closed      Result = 2  // it read everything and closed, as rsyslog does: true unless somebody on the way plays it
	Unreachable Result = 3  // nothing answers there
	NoTLS       Result = 4  // what answers does not speak TLS as it is spoken today, or says nothing
	Another     Result = 5  // it shows another certificate than the one it is held to
	Ended       Result = 6  // its public certificate is outside its dates
	NoRoots     Result = 7  // this server's list of public authorities cannot be read
	WantsOurs   Result = 8  // it asks for a certificate of the gate's own, which it has not, and did not take the records
	Answers     Result = 9  // it answers, which no log server does
	Broke       Result = 10 // the connection ended before the server had read everything
	NoEnd       Result = 11 // it did not end its side in time, so nobody knows
)

// Valid reports whether r is a result.
func (r Result) Valid() bool { return r >= Arrived && r <= NoEnd }

// Server is the log server root named.
type Server struct {
	At   netip.AddrPort
	Name string       // as root named it: a name, or At's address
	Cert appcert.Cert // what it is held to
}

// Sender sends one gate's records.
type Sender struct {
	Gate   string // the gate's name, which each message says it is from
	Server Server
	Roots  *x509.CertPool // the public authorities this server trusts, or nil
	Dial   appcert.Dial
}

// Send gives the server rs, in their order.
func (s *Sender) Send(ctx context.Context, rs []audit.Record) Result {
	var b []byte
	for _, r := range rs {
		b = frame(b, s.record(r))
	}
	return s.give(ctx, b)
}

// SendLast tells the server that the log's last record is the one numbered
// seq, for an hour in which none was written.
func (s *Sender) SendLast(ctx context.Context, now time.Time, seq uint64, hash [32]byte) Result {
	return s.give(ctx, frame(nil, s.message(informational, now, "last", audit.LastLine(seq, hash))))
}

// A message's priority is its facility, 13 for a log audit, times 8, and how
// grave it is.
const (
	logAudit      = 13 * 8
	failure       = logAudit + 3 // an error
	warning       = logAudit + 4
	informational = logAudit + 6
)

func (s *Sender) record(r audit.Record) []byte {
	p := informational
	switch r.Outcome {
	case audit.Refused:
		p = warning
	case audit.Failed:
		p = failure
	}
	return s.message(p, time.Unix(r.Time, 0), r.Action, r.Line())
}

// message is one syslog message: its version, its time, the gate, the program,
// no process, what kind of message it is, no structured data, and the text.
// RFC 5424 would have a byte order mark before a text in UTF-8, or the text
// taken for bytes. JSON has no such mark, and those who read it stumble over
// one, so the text goes as it is.
func (s *Sender) message(priority int, at time.Time, kind string, text []byte) []byte {
	return append([]byte("<"+strconv.Itoa(priority)+">1 "+at.UTC().Format(time.RFC3339)+" "+s.Gate+" borte - "+kind+" - "), text...)
}

// frame puts m behind b with its length before it, as RFC 5425 has it.
func frame(b, m []byte) []byte {
	return append(append(strconv.AppendInt(b, int64(len(m)), 10), ' '), m...)
}

// watched knows whether the connection itself is over. crypto/tls takes that
// for the server's end of TLS as well, for the sake of web sites that never
// say it.
type watched struct {
	net.Conn
	over bool
}

func (w *watched) Read(b []byte) (int, error) {
	n, err := w.Conn.Read(b)
	w.over = w.over || errors.Is(err, io.EOF)
	return n, err
}

// give opens a connection, says b, and waits until the server has read it.
func (s *Sender) give(ctx context.Context, b []byte) Result {
	ctx, cancel := context.WithTimeout(ctx, within)
	defer cancel()
	first, cancelFirst := context.WithTimeout(ctx, reach)
	defer cancelFirst()
	conn, err := s.Dial(first, "tcp", s.Server.At.String())
	if err != nil {
		return Unreachable
	}
	defer func() { _ = conn.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Unix(1, 0)) })
	defer stop()

	asked := false
	cfg := s.Server.Cert.VerifyingConfig(s.Server.Name, s.Roots)
	cfg.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
		asked = true
		return &tls.Certificate{}, nil // none
	}
	w := &watched{Conn: conn}
	c := tls.Client(w, cfg)
	if err := c.HandshakeContext(first); err != nil {
		var other *appcert.OtherError
		switch {
		case errors.As(err, &other):
			return Another
		case errors.Is(err, appcert.ErrEnded):
			return Ended
		case errors.Is(err, appcert.ErrNoRoots):
			return NoRoots
		case asked:
			return WantsOurs
		}
		return NoTLS
	}
	broke := func() Result {
		// A server that wants a certificate says so only once the handshake is
		// over, by closing.
		if asked {
			return WantsOurs
		}
		return Broke
	}
	if _, err := c.Write(b); err != nil {
		return broke()
	}
	if err := c.CloseWrite(); err != nil {
		return broke()
	}
	switch n, err := c.Read(make([]byte, 1)); {
	case n > 0:
		return Answers
	case errors.Is(err, os.ErrDeadlineExceeded):
		return NoEnd
	case !errors.Is(err, io.EOF):
		return broke()
	}
	// A server that is being stopped ends its side as well, whatever it has
	// not read yet, and one that wants a certificate may just close. Their
	// system then resets the connection.
	switch {
	case !settled(conn):
		return broke()
	case w.over:
		return Closed
	}
	return Arrived
}
