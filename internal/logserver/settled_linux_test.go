package logserver

import (
	"context"
	"crypto/tls"
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// late has what it says leave only after the server closed, all at once: as
// on a long way, where the reset is still coming when the gate has read the
// server's end.
type late struct {
	*net.TCPConn
	closed <-chan struct{}
}

func (c *late) Write(b []byte) (int, error) {
	select {
	case <-c.closed:
		raw, err := c.SyscallConn()
		if err != nil {
			return 0, err
		}
		if err := raw.Control(func(fd uintptr) { _ = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_CORK, 1) }); err != nil {
			return 0, err
		}
	case <-time.After(200 * time.Millisecond): // still the handshake
	}
	return c.TCPConn.Write(b)
}

// A server that closed before it got the records, as one does that is being
// stopped or that wants a certificate, does not look like one that read them.
func TestAServerThatClosedFirstHasNotReadTheRecords(t *testing.T) {
	t.Parallel()
	cert := made(t, "logs.example.org", soon, nil)
	for name, c := range map[string]struct {
		auth  tls.ClientAuthType
		close func(raw net.Conn, s *tls.Conn)
		want  Result
	}{
		"it just closed":                   {tls.NoClientCert, func(raw net.Conn, _ *tls.Conn) { _ = raw.Close() }, Broke},
		"it ended TLS and closed":          {tls.NoClientCert, func(_ net.Conn, s *tls.Conn) { _ = s.Close() }, Broke},
		"it asked for a certificate first": {tls.RequestClientCert, func(raw net.Conn, _ *tls.Conn) { _ = raw.Close() }, WantsOurs},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			closed := make(chan struct{})
			at, _ := listen(t, func(raw net.Conn) struct{} {
				s := tls.Server(raw, &tls.Config{Certificates: []tls.Certificate{cert}, ClientAuth: c.auth, SessionTicketsDisabled: true})
				_ = s.Handshake()
				c.close(raw, s)
				close(closed)
				return struct{}{}
			})
			s := sender(at, held(cert), nil)
			s.Dial = func(ctx context.Context, network, address string) (net.Conn, error) {
				conn, err := (&net.Dialer{}).DialContext(ctx, network, address)
				if err != nil {
					return nil, err
				}
				return &late{conn.(*net.TCPConn), closed}, nil
			}
			if r := s.Send(t.Context(), some(t, 3)); r != c.want {
				t.Errorf("result %d, want %d", r, c.want)
			}
		})
	}
}

// Without a word from the other side nothing is known.
func TestSettledSaysWhetherEveryByteWasTaken(t *testing.T) {
	t.Parallel()
	dial := func(at netip.AddrPort) *net.TCPConn {
		c, err := net.Dial("tcp", at.String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		return c.(*net.TCPConn)
	}
	hold := make(chan struct{})
	at, _ := listen(t, func(c net.Conn) struct{} { _ = c.(*net.TCPConn).SetReadBuffer(4096); <-hold; return struct{}{} })
	defer close(hold)
	full := dial(at)
	_ = full.SetWriteDeadline(time.Now().Add(300 * time.Millisecond))
	for {
		if _, err := full.Write(make([]byte, 64<<10)); err != nil {
			break
		}
	}
	if settled(full) {
		t.Error("a server that takes no more has every byte")
	}
	if a, b := net.Pipe(); settled(a) {
		t.Error("it knows of a connection that is none of this system's")
	} else {
		_ = b.Close()
	}
}
