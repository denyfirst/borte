package logserver

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"io"
	"math/big"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/appcert"
	"github.com/denyfirst/borte/internal/audit"
	"github.com/denyfirst/borte/internal/store"
	"github.com/denyfirst/borte/internal/store/storetest"
)

// made is a certificate for name with its key, its own maker unless by is
// given.
func made(t *testing.T, name string, until time.Time, by *tls.Certificate) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := &x509.Certificate{SerialNumber: big.NewInt(7), DNSNames: []string{name}, NotBefore: until.Add(-90 * 24 * time.Hour), NotAfter: until,
		IsCA: by == nil, BasicConstraintsValid: true}
	parent, signer := c, key
	if by != nil {
		parent, signer = by.Leaf, by.PrivateKey.(*ecdsa.PrivateKey)
	}
	der, err := x509.CreateCertificate(rand.Reader, c, parent, &key.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
}

// held is what root said yes to when the server showed c.
func held(c tls.Certificate) appcert.Cert {
	return appcert.Cert{SHA256: sha256.Sum256(c.Leaf.Raw), Until: c.Leaf.NotAfter.Unix()}
}

// listen is a server on this computer that has serve answer one connection.
// Its answer comes through the channel.
func listen[T any](t *testing.T, serve func(net.Conn) T) (netip.AddrPort, <-chan T) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	out := make(chan T, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		_ = c.SetDeadline(time.Now().Add(20 * time.Second))
		out <- serve(c)
	}()
	return ln.Addr().(*net.TCPAddr).AddrPort(), out
}

func sender(at netip.AddrPort, cert appcert.Cert, roots *x509.CertPool) *Sender {
	return &Sender{Gate: "gate.example.org", Server: Server{At: at, Name: "logs.example.org", Cert: cert}, Roots: roots, Dial: (&net.Dialer{}).DialContext}
}

// messages reads frames until the gate ends its side.
func messages(r io.Reader) (out []string) {
	in := bufio.NewReader(r)
	for {
		n, err := in.ReadString(' ')
		if err != nil {
			return out
		}
		size, err := strconv.Atoi(strings.TrimSuffix(n, " "))
		if err != nil {
			return append(out, "no length: "+n)
		}
		b := make([]byte, size)
		if _, err := io.ReadFull(in, b); err != nil {
			return append(out, "cut: "+string(b))
		}
		out = append(out, string(b))
	}
}

// some are n records of a log.
func some(t *testing.T, n int) (out []audit.Record) {
	t.Helper()
	s, err := store.Open(storetest.Dir(t))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	if err := s.Update(func(tx *bolt.Tx) error {
		for i := range n {
			r, err := audit.Append(tx, audit.Record{Time: 1798534800 + int64(i), Actor: "Leyla Əliyeva", Device: netip.MustParseAddr("10.77.0.10"),
				Action: []string{"sign-in", "place-outside", "restore"}[i%3], Outcome: []audit.Outcome{audit.Done, audit.Refused, audit.Failed}[i%3], Say: "Leyla Əliyeva did it."})
			if err != nil {
				return err
			}
			out = append(out, r)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

var soon = time.Now().Add(24 * time.Hour)

// What the server gets is a syslog message for each record, in order, whose
// text is the record's line. It has arrived once the server read it all.
func TestRecordsArrive(t *testing.T) {
	cert := made(t, "logs.example.org", soon, nil)
	rs := some(t, 2000)
	for _, version := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
		asked := ""
		serve := func(c net.Conn) []string {
			s := tls.Server(c, &tls.Config{MaxVersion: version, ClientAuth: tls.RequestClientCert, GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
				asked = h.ServerName
				return &cert, nil
			}})
			got := messages(s)
			_ = s.Close()
			return got
		}
		at, got := listen(t, serve)
		if r := sender(at, held(cert), nil).Send(t.Context(), rs); r != Arrived {
			t.Fatalf("TLS %x: result %d", version, r)
		}
		read := <-got
		if len(read) != len(rs) || asked != "logs.example.org" {
			t.Fatalf("TLS %x: the server read %d messages of %d, and was asked for %q", version, len(read), len(rs), asked)
		}
		for i, want := range []string{
			"<110>1 2026-12-29T09:00:00Z gate.example.org borte - sign-in - ",
			"<108>1 2026-12-29T09:00:01Z gate.example.org borte - place-outside - ",
			"<107>1 2026-12-29T09:00:02Z gate.example.org borte - restore - ",
		} {
			if want += string(rs[i].Line()); read[i] != want {
				t.Errorf("message %d is\n%s\nwant\n%s", i+1, read[i], want)
			}
		}
		for i, m := range read {
			if r, err := audit.ReadLine([]byte(m)); err != nil || r != rs[i] {
				t.Fatalf("message %d does not hold record %d: %v\n%s", i+1, i+1, err, m)
			}
		}

		at, got = listen(t, serve)
		if r := sender(at, held(cert), nil).SendLast(t.Context(), time.Date(2026, 12, 29, 13, 0, 0, 0, time.FixedZone("", 4*3600)), 2000, rs[1999].Hash); r != Arrived {
			t.Fatalf("TLS %x: result %d", version, r)
		}
		if read, want := <-got, "<110>1 2026-12-29T09:00:00Z gate.example.org borte - last - "+string(audit.LastLine(2000, rs[1999].Hash)); !slices.Equal(read, []string{want}) {
			t.Errorf("in a quiet hour the server read\n%q\nwant\n%s", read, want)
		}
	}
}

// Every message fits what RFC 5425 has each server take, for the longest
// record of the gate with the longest name.
func TestAMessageFitsEveryLogServer(t *testing.T) {
	s := &Sender{Gate: strings.Repeat("a", 253)}
	r := audit.Record{Seq: 1<<64 - 1, Time: 1798534800, Actor: strings.Repeat(`"`, audit.MaxActor), Device: netip.MustParseAddr("2001:db8:1111:2222:3333:4444:5555:6666"),
		Action: strings.Repeat("a", 32), Outcome: audit.Refused, Say: strings.Repeat(`\`, audit.MaxSay)}
	if n := len(s.record(r)); n > 2048 {
		t.Errorf("a message has %d bytes", n)
	}
}

// "Arrived" is said only when the server read everything and ended TLS, and
// "Closed" when it read everything and closed. Whatever else it does, the
// records go again.
func TestNothingIsTakenToHaveArrivedThatMayNotHave(t *testing.T) {
	t.Parallel()
	cert := made(t, "logs.example.org", soon, nil)
	rs := some(t, 3000)
	for name, c := range map[string]struct {
		serve func(raw net.Conn, s *tls.Conn)
		want  Result
	}{
		"it closes without ending its side": {func(raw net.Conn, s *tls.Conn) { _, _ = io.Copy(io.Discard, s); _ = raw.Close() }, Closed},
		"it closes with only half a record of TLS said": {func(raw net.Conn, s *tls.Conn) {
			_, _ = io.Copy(io.Discard, s)
			_, _ = raw.Write([]byte{21, 3, 3})
			_ = raw.Close()
		}, Broke},
		"it is gone after the handshake": {func(raw net.Conn, s *tls.Conn) { _ = s.Handshake(); _ = raw.Close() }, Broke},
		"it stops, with records unread": {func(_ net.Conn, s *tls.Conn) {
			_, _ = io.CopyN(io.Discard, s, 1000)
			time.Sleep(300 * time.Millisecond) // the rest is in its system by now
			_ = s.Close()
		}, Broke},
		"it reads everything and stays": {func(raw net.Conn, s *tls.Conn) { _, _ = io.Copy(io.Discard, s); _, _ = io.Copy(io.Discard, raw) }, NoEnd},
		"it reads nothing":              {func(net.Conn, *tls.Conn) { time.Sleep(3 * time.Second) }, NoTLS},
		"it talks without end": {func(_ net.Conn, s *tls.Conn) {
			go func() { _, _ = io.Copy(io.Discard, s) }()
			for {
				if _, err := s.Write(make([]byte, 16<<10)); err != nil {
					return
				}
			}
		}, Answers},
		"it is a web site": {func(_ net.Conn, s *tls.Conn) {
			_, _ = s.Write([]byte("HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n"))
			_, _ = io.Copy(io.Discard, s)
			_ = s.Close()
		}, Answers},
		"it ends its side and holds the connection": {func(raw net.Conn, s *tls.Conn) {
			_, _ = io.Copy(io.Discard, s)
			_ = s.CloseWrite()
			time.Sleep(2 * linger)
		}, Arrived},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			at, _ := listen(t, func(raw net.Conn) struct{} {
				_ = raw.(*net.TCPConn).SetReadBuffer(4 << 20) // room for all of it, so the gate gets through
				c.serve(raw, tls.Server(raw, &tls.Config{Certificates: []tls.Certificate{cert}}))
				return struct{}{}
			})
			ctx := t.Context()
			if c.want == NoEnd || c.want == NoTLS {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, 1500*time.Millisecond)
				defer cancel()
			}
			if r := sender(at, held(cert), nil).Send(ctx, rs); r != c.want {
				t.Errorf("result %d, want %d", r, c.want)
			}
		})
	}
}

// A server may close only after the gate does. It is not waited for.
func TestAServerThatWaitsForTheGateToCloseHoldsNothingUp(t *testing.T) {
	t.Parallel()
	cert := made(t, "logs.example.org", soon, nil)
	at, _ := listen(t, func(raw net.Conn) struct{} {
		s := tls.Server(raw, &tls.Config{Certificates: []tls.Certificate{cert}})
		_, _ = io.Copy(io.Discard, s)
		_ = s.CloseWrite()
		_, _ = io.Copy(io.Discard, raw)
		return struct{}{}
	})
	start := time.Now()
	if r := sender(at, held(cert), nil).Send(t.Context(), some(t, 3)); r != Arrived || time.Since(start) > linger {
		t.Errorf("result %d after %v", r, time.Since(start))
	}
}

// Only the server root said yes to gets anything, and what keeps the records
// back is told apart, for root to see.
func TestOnlyTheServerRootNamedGetsRecords(t *testing.T) {
	t.Parallel()
	authority := made(t, "Example Root", soon, nil)
	roots := x509.NewCertPool()
	roots.AddCert(authority.Leaf)
	own, again := made(t, "logs.example.org", soon, nil), made(t, "logs.example.org", soon, nil)
	public, renewed := made(t, "logs.example.org", soon, &authority), made(t, "logs.example.org", soon, &authority)
	ended, elsewhere := made(t, "logs.example.org", time.Now().Add(-time.Hour), &authority), made(t, "other.example.org", soon, &authority)
	name := appcert.Cert{Name: "logs.example.org"}
	serving := func(c tls.Certificate) *tls.Config { return &tls.Config{Certificates: []tls.Certificate{c}} }
	wants := func(version uint16) *tls.Config {
		c := serving(own)
		c.ClientAuth, c.MaxVersion = tls.RequireAnyClientCert, version
		return c
	}
	old := serving(own)
	old.MaxVersion = tls.VersionTLS11
	old.MinVersion = tls.VersionTLS10
	for what, c := range map[string]struct {
		server *tls.Config
		cert   appcert.Cert
		roots  *x509.CertPool
		want   Result
	}{
		"its own certificate":                {serving(own), held(own), nil, Arrived},
		"a new one that says the same":       {serving(again), held(own), roots, Another},
		"a public one":                       {serving(public), name, roots, Arrived},
		"a public one, renewed":              {serving(renewed), name, roots, Arrived},
		"a public one for another name":      {serving(elsewhere), name, roots, Another},
		"its own where a public one was":     {serving(own), name, roots, Another},
		"a public one that ended":            {serving(ended), name, roots, Ended},
		"a public one nobody can judge":      {serving(public), name, nil, NoRoots},
		"one that wants the gate's, TLS 1.2": {wants(tls.VersionTLS12), held(own), nil, WantsOurs},
		"one that wants the gate's, TLS 1.3": {wants(tls.VersionTLS13), held(own), nil, WantsOurs},
		"one that speaks only TLS of old":    {old, held(own), nil, NoTLS},
	} {
		t.Run(what, func(t *testing.T) {
			t.Parallel()
			at, got := listen(t, func(raw net.Conn) int {
				s := tls.Server(raw, c.server)
				n := len(messages(s))
				_ = s.Close()
				return n
			})
			r := sender(at, c.cert, c.roots).Send(t.Context(), some(t, 3))
			if n := <-got; r != c.want || (n == 3) != (c.want == Arrived) || c.want != Arrived && n != 0 {
				t.Errorf("result %d, want %d; the server read %d messages", r, c.want, n)
			}
		})
	}
}

func TestWhatIsNoLogServerIsSaidToBe(t *testing.T) {
	t.Parallel()
	cert := made(t, "logs.example.org", soon, nil)
	at, got := listen(t, func(c net.Conn) []byte {
		_, _ = io.WriteString(c, "220 mail.example.org ESMTP\r\n")
		b, _ := io.ReadAll(io.LimitReader(c, 64<<10))
		return b
	})
	if r := sender(at, held(cert), nil).Send(t.Context(), some(t, 1)); r != NoTLS {
		t.Errorf("a mail server: result %d", r)
	}
	if b := <-got; bytes.Contains(b, []byte("Leyla")) {
		t.Error("a mail server was told a name")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	at = ln.Addr().(*net.TCPAddr).AddrPort()
	_ = ln.Close()
	if r := sender(at, held(cert), nil).Send(t.Context(), some(t, 1)); r != Unreachable {
		t.Errorf("nobody there: result %d", r)
	}
	for r, want := range map[Result]bool{0: false, Arrived: true, NoEnd: true, NoEnd + 1: false} {
		if r.Valid() != want {
			t.Errorf("result %d is valid: %v", r, r.Valid())
		}
	}
}
