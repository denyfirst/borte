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
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/denyfirst/borte/internal/appcert"
	"github.com/denyfirst/borte/internal/audit"
	"github.com/denyfirst/borte/internal/hostname"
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

// Took reports whether the server has every record of the call.
func (r Result) Took() bool { return r == Arrived || r == Closed }

var results = map[Result]string{
	Arrived:     "it read everything",
	Closed:      "it read everything, and closed without ending TLS",
	Unreachable: "it does not answer",
	NoTLS:       "it does not speak TLS as it is spoken today",
	Another:     "it shows another certificate than the one root said yes to",
	Ended:       "its certificate is outside its dates",
	NoRoots:     "this server's list of public authorities cannot be read",
	WantsOurs:   "it did not take the records, and asked for a certificate of the gate's own",
	Answers:     "it answers, which no log server does",
	Broke:       "the connection ended before it had read everything",
	NoEnd:       "it did not end the connection in time",
}

// String says of the server how the call ended, for the journal.
func (r Result) String() string { return results[r] }

// Server is the log server root named.
type Server struct {
	At   netip.AddrPort
	Name string       // as root named it: a name, or At's address
	Cert appcert.Cert // what it is held to
}

// How String says what a server is held to.
const (
	byName   = "name"
	bySHA256 = "sha256"
)

// String writes s in one word, as borte-log's unit holds it: the address with
// its port, the name, and what its certificate is known by, which for a
// SHA-256 has the time the certificate ends behind it. What the certificate
// says of itself is not kept.
func (s Server) String() string {
	parts := []string{s.At.String(), s.Name, byName, s.Cert.Name}
	if !s.Cert.Public() {
		parts = append(parts[:2], bySHA256, hex.EncodeToString(s.Cert.SHA256[:]), strconv.FormatInt(s.Cert.Until, 10))
	}
	return strings.Join(parts, ",")
}

// Host is the server as root's command takes it: its name, with the port only
// where that is another than Port.
func (s Server) Host() string {
	switch {
	case s.At.Port() == Port:
		return s.Name
	case s.Name == s.At.Addr().String():
		return s.At.String()
	}
	return s.Name + ":" + strconv.Itoa(int(s.At.Port()))
}

// ErrServer is a log server that cannot be sent to as it is written.
var ErrServer = errors.New("logserver: this names no log server")

// ParseServer reads what String wrote, and nothing else.
func ParseServer(text string) (Server, error) {
	var s Server
	parts := strings.Split(text, ",")
	if len(parts) < 4 {
		return Server{}, ErrServer
	}
	at, err := netip.ParseAddrPort(parts[0])
	if err != nil {
		return Server{}, ErrServer
	}
	s.At, s.Name = at, parts[1]
	switch {
	case parts[2] == byName:
		s.Cert.Name = parts[3]
	case parts[2] == bySHA256 && len(parts) == 5:
		sum, err := hex.DecodeString(parts[3])
		if err != nil || len(sum) != len(s.Cert.SHA256) {
			return Server{}, ErrServer
		}
		s.Cert.SHA256 = [32]byte(sum)
		if s.Cert.Until, err = strconv.ParseInt(parts[4], 10, 64); err != nil {
			return Server{}, ErrServer
		}
	}
	if !s.Valid() || s.String() != text {
		return Server{}, ErrServer
	}
	return s, nil
}

// Valid reports whether s is one server: a plain address and port, the name or
// the address root gave, and a certificate to hold it to.
func (s Server) Valid() bool {
	a := s.At.Addr()
	return s.At.IsValid() && s.At.Port() != 0 && !a.IsUnspecified() && !a.IsMulticast() && a.Zone() == "" && !a.Is4In6() &&
		(hostname.Valid(s.Name) || s.Name == a.String()) && s.Cert.Valid()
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
