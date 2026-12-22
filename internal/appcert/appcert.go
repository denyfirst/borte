// Package appcert looks at the certificate an HTTPS app shows, so an admin
// can decide whether Borte may hold the app to it ([ADR 0006]).
//
// A certificate a public authority made is known by the name it was made
// for, as browsers know one. Any other is known by its SHA-256 alone: Borte
// then opens the app only while it shows that exact certificate.
//
// A look ends inside the TLS handshake. Borte sends the app nothing but the
// name it would ask for: the handshake trusts no authority, so it always
// stops at the app's certificate, which the error carries.
//
// To open the app, Borte's proxy judges the certificate itself in every
// handshake ([Cert.Check]), since neither way of knowing one is crypto/tls's
// own. No switch leaves the check out.
//
// [ADR 0006]: https://github.com/denyfirst/borte/blob/main/docs/adr/0006-web-places.md
package appcert

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/denyfirst/borte/internal/hostname"
	"github.com/denyfirst/borte/internal/logsafe"
	"github.com/denyfirst/borte/internal/names"
)

const (
	// Wait is how long a look may take, from the first packet to the
	// certificate.
	Wait = 5 * time.Second
	// MaxName is the longest name Borte knows a public certificate by. One
	// with a longer name is known by its SHA-256, the stricter way.
	MaxName = 128
	// maxChain is the most certificates an app may show.
	maxChain = 10
)

var (
	// ErrNoAnswer is an address where nothing answers.
	ErrNoAnswer = errors.New("nothing answers there")
	// ErrNotHTTPS is an answer that is not TLS as browsers speak it today.
	ErrNotHTTPS = errors.New("what answers there does not speak HTTPS")
)

// Cert is what Borte holds an app to: the name of a public certificate, or
// the SHA-256 of any other, with what that one says of itself.
type Cert struct {
	// Name is the name a public authority made the certificate for, which
	// may start with "*."; "" for any other certificate.
	Name string
	// The rest is empty for a public certificate, which its authority
	// renews without asking anyone.
	SHA256 [sha256.Size]byte
	For    string // the name it says it is for, or ""
	By     string // who it says made it; "" when it made itself
	Until  int64  // when it ends, in Unix seconds
}

// Public reports whether c is known by its name.
func (c Cert) Public() bool { return c.Name != "" }

// Fingerprint is c's SHA-256 as browsers and root's terminal show it: pairs
// of capital hex digits joined by colons.
func (c Cert) Fingerprint() string {
	pairs := make([]string, len(c.SHA256))
	for i, b := range c.SHA256 {
		pairs[i] = fmt.Sprintf("%02X", b)
	}
	return strings.Join(pairs, ":")
}

// ID is what c is known by: its name, or its fingerprint. Two looks that
// return one ID saw what Borte would take for one certificate.
func (c Cert) ID() string {
	if c.Public() {
		return c.Name
	}
	return c.Fingerprint()
}

// Valid reports whether c is one Look can return.
func (c Cert) Valid() bool {
	if c.Public() {
		return validName(c.Name) && c == Cert{Name: c.Name}
	}
	return c.SHA256 != [sha256.Size]byte{} && c.Until > 0 && (c.For == "" || says(c.For)) && (c.By == "" || names.Valid(c.By))
}

// Dial connects to an address, as net.Dialer.DialContext does.
type Dial func(ctx context.Context, network, address string) (net.Conn, error)

// Look connects to the app at, asks for name as Borte will when it opens
// the app, and returns the certificate it shows, judged against roots, the
// authorities this server trusts. It returns ErrNoAnswer or ErrNotHTTPS for
// what is not an HTTPS app. The caller has checked that the ceiling covers
// at.
//
// The app does not prove here that it holds the certificate's key, since
// the handshake stops first. Whoever shows another's certificate gains
// nothing by it: Borte opens the app only over handshakes that prove it.
func Look(ctx context.Context, dial Dial, at netip.AddrPort, name string, roots *x509.CertPool, now time.Time) (Cert, error) {
	ctx, cancel := context.WithTimeout(ctx, Wait)
	defer cancel()
	conn, err := dial(ctx, "tcp", at.String())
	if err != nil {
		return Cert{}, fmt.Errorf("%w: %w", ErrNoAnswer, err)
	}
	defer func() { _ = conn.Close() }()
	// No authority is trusted, so the handshake always stops at the app's
	// certificate, and nothing is ever sent to the app over it.
	err = tls.Client(conn, &tls.Config{ServerName: name, RootCAs: x509.NewCertPool(), MinVersion: tls.VersionTLS12}).HandshakeContext(ctx)
	var shown *tls.CertificateVerificationError
	if !errors.As(err, &shown) || len(shown.UnverifiedCertificates) == 0 || len(shown.UnverifiedCertificates) > maxChain {
		return Cert{}, fmt.Errorf("%w: %w", ErrNotHTTPS, err)
	}
	return judge(shown.UnverifiedCertificates, roots, now), nil
}

// judge says what Borte holds an app to that shows chain, its own
// certificate first.
func judge(chain []*x509.Certificate, roots *x509.CertPool, now time.Time) Cert {
	leaf := chain[0]
	between := x509.NewCertPool()
	for _, c := range chain[1:] {
		between.AddCert(c)
	}
	if roots != nil {
		_, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: between, CurrentTime: now})
		if i := slices.IndexFunc(leaf.DNSNames, func(n string) bool { return validName(strings.ToLower(n)) }); err == nil && i >= 0 {
			return Cert{Name: strings.ToLower(leaf.DNSNames[i])}
		}
	}
	c := Cert{SHA256: sha256.Sum256(leaf.Raw), For: madeFor(leaf), Until: max(leaf.NotAfter.Unix(), 1)}
	if !bytes.Equal(leaf.RawIssuer, leaf.RawSubject) {
		c.By = madeBy(leaf)
	}
	return c
}

// validName reports whether a public certificate may be known by name: a
// DNS name, or one under "*.", that the log filter cannot mistake for a
// secret.
func validName(name string) bool {
	return len(name) <= MaxName && hostname.Valid(strings.TrimPrefix(name, "*.")) && !logsafe.Secret(name)
}

// says reports whether s is one plain line a certificate may say of itself.
func says(s string) bool { return names.Valid(s) || validName(s) }

// madeFor is the first thing a certificate says it is for that is one plain
// line: a DNS name, an IP address, or the name of its subject.
func madeFor(c *x509.Certificate) string {
	for _, n := range c.DNSNames {
		if n = strings.ToLower(n); says(n) {
			return n
		}
	}
	for _, ip := range c.IPAddresses {
		if a, ok := netip.AddrFromSlice(ip); ok && says(a.Unmap().String()) {
			return a.Unmap().String()
		}
	}
	if names.Valid(c.Subject.CommonName) {
		return c.Subject.CommonName
	}
	return ""
}

// madeBy names who issued a certificate: its name, or its organisation,
// when either is one plain line.
func madeBy(c *x509.Certificate) string {
	for _, s := range append([]string{c.Issuer.CommonName}, c.Issuer.Organization...) {
		if names.Valid(s) {
			return s
		}
	}
	return "an authority that gives no name"
}
