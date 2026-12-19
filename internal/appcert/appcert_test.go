package appcert

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

var now = time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)

// maker makes certificates: an authority's, or with no parent its own.
type maker struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func (m *maker) make(t testing.TB, c x509.Certificate) maker {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c.SerialNumber = big.NewInt(7)
	if c.NotAfter.IsZero() {
		c.NotAfter = now.Add(90 * 24 * time.Hour)
	}
	c.NotBefore = c.NotAfter.Add(-365 * 24 * time.Hour)
	parent, by := &c, key
	if m != nil {
		parent, by = m.cert, m.key
	}
	der, err := x509.CreateCertificate(rand.Reader, &c, parent, &key.PublicKey, by)
	if err != nil {
		t.Fatal(err)
	}
	made, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return maker{made, key}
}

func authority(name string) x509.Certificate {
	return x509.Certificate{Subject: pkix.Name{CommonName: name, Organization: []string{"Example Trust"}}, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
}

func pool(cs ...*x509.Certificate) *x509.CertPool {
	p := x509.NewCertPool()
	for _, c := range cs {
		p.AddCert(c)
	}
	return p
}

// app serves HTTPS with chain until the test ends. It says where it is, the
// last name it was asked for, and how many bytes it read inside TLS.
func app(t *testing.T, key *ecdsa.PrivateKey, chain ...*x509.Certificate) (at netip.AddrPort, asked *atomic.Value, inside *atomic.Int64) {
	t.Helper()
	asked, inside = &atomic.Value{}, &atomic.Int64{}
	cert := tls.Certificate{PrivateKey: key}
	for _, c := range chain {
		cert.Certificate = append(cert.Certificate, c.Raw)
	}
	at = listen(t, func(c net.Conn) {
		s := tls.Server(c, &tls.Config{GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
			asked.Store(h.ServerName)
			return &cert, nil
		}})
		if s.Handshake() == nil {
			n, _ := io.Copy(io.Discard, s)
			inside.Add(n + 1)
		}
	})
	return at, asked, inside
}

func listen(t *testing.T, serve func(net.Conn)) netip.AddrPort {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			serve(c)
			_ = c.Close()
		}
	}()
	t.Cleanup(func() { _ = ln.Close(); <-done })
	return ln.Addr().(*net.TCPAddr).AddrPort()
}

func look(t *testing.T, at netip.AddrPort, roots *x509.CertPool) (Cert, error) {
	t.Helper()
	return Look(t.Context(), (&net.Dialer{}).DialContext, at, "wiki.gate.example.org", roots, now)
}

// An app's own certificate is known by its SHA-256, with what it says of
// itself, and the look asks for the place's name and sends the app nothing.
func TestLookKnowsAnAppsOwnCertificateByItsSHA256(t *testing.T) {
	m := (*maker)(nil).make(t, x509.Certificate{Subject: pkix.Name{CommonName: "appliance"}, DNSNames: []string{"Monitoring.Office.LAN"}})
	at, asked, inside := app(t, m.key, m.cert)
	got, err := look(t, at, pool())
	want := Cert{SHA256: sha256.Sum256(m.cert.Raw), For: "monitoring.office.lan", Until: m.cert.NotAfter.Unix()}
	if err != nil || got != want || !got.Valid() || got.Public() {
		t.Fatalf("%+v, %v; want %+v", got, err, want)
	}
	if fp := got.Fingerprint(); len(fp) != 95 || got.ID() != fp || fp != strings.ToUpper(fp) || strings.Count(fp, ":") != 31 {
		t.Fatalf("fingerprint %q, ID %q", fp, got.ID())
	}
	if asked.Load() != "wiki.gate.example.org" || inside.Load() != 0 {
		t.Fatalf("asked for %v; the app's handshake ended well %d times", asked.Load(), inside.Load())
	}
}

// A certificate an authority this server trusts made is known by its name,
// whatever certificates stand between; the same one is not once it has
// ended, its authority is not trusted, it is not for servers, or its name
// is not one Borte may keep.
func TestLookKnowsAPublicCertificateByItsName(t *testing.T) {
	root := (*maker)(nil).make(t, authority("Example Root"))
	mid := root.make(t, authority("Example R1"))
	roots := pool(root.cert)
	leaf := func(c x509.Certificate) maker { return mid.make(t, c) }
	m := leaf(x509.Certificate{DNSNames: []string{"Wiki.Example.com", "www.example.com"}})
	at, _, inside := app(t, m.key, m.cert, mid.cert)
	if got, err := look(t, at, roots); err != nil || got != (Cert{Name: "wiki.example.com"}) || !got.Valid() || got.ID() != "wiki.example.com" || inside.Load() != 0 {
		t.Fatalf("%+v, %v, %d", got, err, inside.Load())
	}
	// Even an app whose certificate is good for the very name asked for, by
	// an authority this server trusts, hears nothing but the handshake.
	same := leaf(x509.Certificate{DNSNames: []string{"wiki.gate.example.org"}})
	at, _, inside = app(t, same.key, same.cert, mid.cert)
	if got, err := look(t, at, roots); err != nil || got != (Cert{Name: "wiki.gate.example.org"}) || inside.Load() != 0 {
		t.Fatalf("%+v, %v, %d", got, err, inside.Load())
	}
	for _, tc := range []struct {
		what  string
		chain []*x509.Certificate
		roots *x509.CertPool
		want  string
	}{
		{"a wildcard", []*x509.Certificate{leaf(x509.Certificate{DNSNames: []string{"*.example.com"}}).cert, mid.cert}, roots, "*.example.com"},
		{"the first name that is one", []*x509.Certificate{leaf(x509.Certificate{DNSNames: []string{"intranet", "wiki.example.com"}}).cert, mid.cert}, roots, "wiki.example.com"},
		{"the longest name", []*x509.Certificate{leaf(x509.Certificate{DNSNames: []string{strings.Repeat("w", 60) + "." + strings.Repeat("w", 60) + ".abc.de"}}).cert, mid.cert}, roots, strings.Repeat("w", 60) + "." + strings.Repeat("w", 60) + ".abc.de"},
		{"a longer one", []*x509.Certificate{leaf(x509.Certificate{DNSNames: []string{strings.Repeat("w", 60) + "." + strings.Repeat("w", 60) + ".abcd.de"}}).cert, mid.cert}, roots, ""},
		{"ended", []*x509.Certificate{leaf(x509.Certificate{DNSNames: []string{"wiki.example.com"}, NotAfter: now.Add(-time.Second)}).cert, mid.cert}, roots, ""},
		{"no certificate between", []*x509.Certificate{m.cert}, roots, ""},
		{"an authority not trusted", []*x509.Certificate{m.cert, mid.cert}, pool(), ""},
		{"its own root beside it", []*x509.Certificate{m.cert, mid.cert, root.cert}, pool(), ""},
		{"no authorities at all", []*x509.Certificate{m.cert, mid.cert}, nil, ""},
		{"for programs, not servers", []*x509.Certificate{leaf(x509.Certificate{DNSNames: []string{"wiki.example.com"}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}).cert, mid.cert}, roots, ""},
		{"no name", []*x509.Certificate{leaf(x509.Certificate{Subject: pkix.Name{CommonName: "wiki.example.com"}}).cert, mid.cert}, roots, ""},
		{"a name like a secret", []*x509.Certificate{leaf(x509.Certificate{DNSNames: []string{strings.Repeat("0a", 16) + ".example.com"}}).cert, mid.cert}, roots, ""},
	} {
		got := judge(tc.chain, tc.roots, now)
		if got.Name != tc.want || !got.Valid() {
			t.Errorf("%s: %+v", tc.what, got)
		}
		if tc.want == "" && (got.SHA256 != sha256.Sum256(tc.chain[0].Raw) || got.By != "Example R1") {
			t.Errorf("%s: %+v, not known by its SHA-256", tc.what, got)
		}
	}
}

// What a certificate says of itself is shown only as one plain line.
func TestACertificateSaysOnlyPlainLinesOfItself(t *testing.T) {
	ca := (*maker)(nil).make(t, authority("Office CA"))
	nameless := (*maker)(nil).make(t, x509.Certificate{Subject: pkix.Name{CommonName: "evil\u202egnp.exe"}, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign})
	org := (*maker)(nil).make(t, x509.Certificate{Subject: pkix.Name{Organization: []string{"Office Trust"}}, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign})
	for _, tc := range []struct {
		what    string
		c       *x509.Certificate
		is, was string
	}{
		{"an address", ca.make(t, x509.Certificate{IPAddresses: []net.IP{net.IPv4(10, 20, 1, 95)}, Subject: pkix.Name{CommonName: "x"}}).cert, "10.20.1.95", "Office CA"},
		{"a subject", nameless.make(t, x509.Certificate{Subject: pkix.Name{CommonName: "UniFi Network"}}).cert, "UniFi Network", "an authority that gives no name"},
		{"two lines", org.make(t, x509.Certificate{Subject: pkix.Name{CommonName: "Printer\nTrust me"}}).cert, "", "Office Trust"},
		{"a one-label name", ca.make(t, x509.Certificate{DNSNames: []string{"nas"}}).cert, "nas", "Office CA"},
		{"a secret", ca.make(t, x509.Certificate{Subject: pkix.Name{CommonName: "code 123456"}}).cert, "", "Office CA"},
		{"nothing", ca.make(t, x509.Certificate{}).cert, "", "Office CA"},
	} {
		if got := judge([]*x509.Certificate{tc.c}, pool(), now); got.For != tc.is || got.By != tc.was || !got.Valid() {
			t.Errorf("%s: for %q by %q", tc.what, got.For, got.By)
		}
	}
}

// What is no HTTPS app ends in one of two errors, soon.
func TestLookSaysWhatIsNoHTTPSApp(t *testing.T) {
	m := (*maker)(nil).make(t, x509.Certificate{DNSNames: []string{"old.office.lan"}})
	many := make([]*x509.Certificate, maxChain+1)
	for i := range many {
		many[i] = m.cert
	}
	long, _, _ := app(t, m.key, many...)
	most, _, _ := app(t, m.key, many[:maxChain]...)
	if _, err := look(t, most, pool()); err != nil {
		t.Errorf("%d certificates: %v", maxChain, err)
	}
	for what, at := range map[string]netip.AddrPort{
		"too many certificates": long,
		"plain HTTP": listen(t, func(c net.Conn) {
			_, _ = c.Read(make([]byte, 512))
			_, _ = c.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
		}),
		"a hang-up": listen(t, func(net.Conn) {}),
		"TLS 1.1": listen(t, func(c net.Conn) {
			_ = tls.Server(c, &tls.Config{MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS11,
				Certificates: []tls.Certificate{{Certificate: [][]byte{m.cert.Raw}, PrivateKey: m.key}}}).Handshake()
		}),
	} {
		if got, err := look(t, at, pool()); !errors.Is(err, ErrNotHTTPS) || got != (Cert{}) {
			t.Errorf("%s: %+v, %v", what, got, err)
		}
	}
	refused := errors.New("refused")
	if _, err := Look(t.Context(), func(context.Context, string, string) (net.Conn, error) { return nil, refused }, long, "x", nil, now); !errors.Is(err, ErrNoAnswer) || !errors.Is(err, refused) {
		t.Errorf("no answer: %v", err)
	}
	// An app that takes the connection and says nothing is left when the
	// caller's time ends, or Wait's.
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	var limit time.Time
	silent := listen(t, func(c net.Conn) { _, _ = io.Copy(io.Discard, c) })
	began := time.Now()
	if _, err := Look(ctx, (&net.Dialer{}).DialContext, silent, "x", nil, now); !errors.Is(err, ErrNotHTTPS) || time.Since(began) > 3*time.Second {
		t.Errorf("a silent app: %v after %v", err, time.Since(began))
	}
	_, _ = Look(t.Context(), func(ctx context.Context, _, _ string) (net.Conn, error) {
		limit, _ = ctx.Deadline()
		return nil, refused
	}, silent, "x", nil, now)
	if left := time.Until(limit); limit.IsZero() || left > Wait {
		t.Errorf("a look may take %v", left)
	}
}

func TestValidCertIsOneLookReturns(t *testing.T) {
	own := Cert{SHA256: [32]byte{1}, For: "nas", By: "Office CA", Until: 1}
	if !own.Valid() || !(Cert{Name: "*.example.com"}).Valid() {
		t.Fatal("a good one refused")
	}
	for i, c := range []Cert{
		{}, {SHA256: [32]byte{1}}, {Until: 1}, {SHA256: [32]byte{1}, Until: -1}, {SHA256: [32]byte{1}, Until: 1, For: "a\nb"}, {SHA256: [32]byte{1}, Until: 1, By: " x"},
		{Name: "wiki"}, {Name: "Wiki.example.com"}, {Name: "*.*.example.com"}, {Name: "wiki.example.com."}, {Name: "10.20.1.1"},
		{Name: "wiki.example.com", SHA256: [32]byte{1}}, {Name: "wiki.example.com", Until: 1}, {Name: "wiki.example.com", For: "x"}, {Name: "wiki.example.com", By: "x"},
	} {
		if c.Valid() {
			t.Errorf("%d: %+v taken", i, c)
		}
	}
}

// Whatever an app's certificate holds, Look's answer is one the store keeps
// and the audit log takes.
func FuzzJudge(f *testing.F) {
	m := (*maker)(nil).make(f, x509.Certificate{DNSNames: []string{"monitoring.office.lan"}})
	ca := (*maker)(nil).make(f, authority("Office CA"))
	f.Add(m.cert.Raw)
	f.Add(ca.make(f, x509.Certificate{Subject: pkix.Name{CommonName: "nas"}}).cert.Raw)
	f.Fuzz(func(t *testing.T, der []byte) {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return
		}
		got := judge([]*x509.Certificate{c}, pool(ca.cert), now)
		if !got.Valid() || got.Public() && !bytes.Contains(bytes.ToLower(der), []byte(got.Name)) {
			t.Fatalf("%+v", got)
		}
	})
}
