// Package keypair holds one of the gate's certificates and the key made
// for it, in the process that made the key: the pages' in borted, the web
// places' in borte-proxy. Each order makes a new key, and only a
// certificate request for the one name the certificate holds leaves the
// process. What comes back is taken only after the checks a certificate
// root gives passes, and is kept in the process's own directory.
package keypair

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/denyfirst/borte/internal/hostname"
)

// Files names a certificate's two files in its holder's own directory: the
// chain, leaf first, and its private key. Both are the holder's alone.
type Files struct{ Cert, Key string }

var (
	// PagesFiles are the pages' certificate and key, in borted's directory.
	PagesFiles = Files{Cert: "pages.crt", Key: "pages.key"}
	// PlacesFiles are the web places' certificate and key, in
	// borte-proxy's directory.
	PlacesFiles = Files{Cert: "places.crt", Key: "places.key"}
)

const (
	// MaxFile bounds each file: a chain of a few certificates is a few
	// kilobytes.
	MaxFile = 64 << 10
	// maxChain bounds the certificates in the chain.
	maxChain = 6
)

// ErrCertificate is returned for a certificate that will not be served.
// Its text, after the colon, tells the person what to fix.
var ErrCertificate = errors.New("the certificate cannot be used")

func refuse(why string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrCertificate, fmt.Sprintf(why, a...))
}

// ParseCertificate reads a certificate and its key and accepts them only
// for name, now. name is the pages' name, or the web places' wildcard
// under it:
//
//   - the chain holds certificates only, leaf first, and the key file one
//     private key, the leaf's;
//   - the leaf names name and nothing else: no other name, no address, and
//     for the pages no wildcard, so the pages' key can never stand in for a
//     web place, nor the web places' key for the pages or another of the
//     organisation's names;
//   - it is for serving TLS, is not a CA, and is valid now;
//   - its key is ECDSA P-256 or P-384, or RSA of at least 2048 bits, the
//     kinds every browser takes.
func ParseCertificate(chainPEM, keyPEM []byte, name string, now time.Time) (*tls.Certificate, error) {
	if len(chainPEM) > MaxFile || len(keyPEM) > MaxFile {
		return nil, refuse("a file is larger than %d KiB", MaxFile>>10)
	}
	var chain [][]byte
	for rest := chainPEM; ; {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			if strings.TrimSpace(string(rest)) != "" {
				return nil, refuse("the certificate file holds something that is not a certificate")
			}
			break
		}
		if b.Type != "CERTIFICATE" || len(b.Headers) != 0 {
			return nil, refuse("the certificate file holds a %q block; it must hold certificates only", b.Type)
		}
		chain = append(chain, b.Bytes)
	}
	if len(chain) == 0 || len(chain) > maxChain {
		return nil, refuse("the certificate file must hold 1 to %d certificates, the one for %s first", maxChain, name)
	}
	if n := countBlocks(keyPEM); n != 1 {
		return nil, refuse("the key file must hold exactly one private key")
	}
	pair, err := tls.X509KeyPair(chainPEM, keyPEM)
	if err != nil {
		return nil, refuse("the key is not the certificate's, or one of them cannot be read")
	}
	leaf, err := x509.ParseCertificate(chain[0])
	if err != nil {
		return nil, refuse("the first certificate cannot be read")
	}
	for i, der := range chain[1:] {
		if _, err := x509.ParseCertificate(der); err != nil {
			return nil, refuse("certificate %d of the chain cannot be read", i+2)
		}
	}
	switch {
	case len(leaf.DNSNames) != 1 || leaf.DNSNames[0] != name:
		return nil, refuse("it must name %s and nothing else; it names %s", name, certNames(leaf))
	case len(leaf.IPAddresses) != 0 || len(leaf.EmailAddresses) != 0 || len(leaf.URIs) != 0:
		return nil, refuse("it must name %s and nothing else; it also names addresses", name)
	case leaf.IsCA:
		return nil, refuse("it is a certificate authority's, not a server's")
	case len(leaf.ExtKeyUsage) != 0 && !slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageServerAuth):
		return nil, refuse("it is not for serving TLS")
	case leaf.KeyUsage != 0 && leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0:
		return nil, refuse("its key may not sign, which TLS 1.3 needs")
	case now.Before(leaf.NotBefore):
		return nil, refuse("it is valid only from %s", leaf.NotBefore.UTC().Format(time.DateTime+" MST"))
	case !now.Before(leaf.NotAfter):
		return nil, refuse("it expired on %s", leaf.NotAfter.UTC().Format(time.DateTime+" MST"))
	}
	switch k := leaf.PublicKey.(type) {
	case *ecdsa.PublicKey:
		if k.Curve != elliptic.P256() && k.Curve != elliptic.P384() {
			return nil, refuse("its ECDSA key must be P-256 or P-384")
		}
	case *rsa.PublicKey:
		if k.N.BitLen() < 2048 {
			return nil, refuse("its RSA key has %d bits; at least 2048 are needed", k.N.BitLen())
		}
	default:
		return nil, refuse("its key must be ECDSA P-256 or P-384, or RSA, which every browser takes")
	}
	pair.Leaf = leaf
	return &pair, nil
}

// countBlocks counts the PEM blocks in b and refuses anything between or
// after them.
func countBlocks(b []byte) int {
	n := 0
	for {
		var block *pem.Block
		block, b = pem.Decode(b)
		if block == nil {
			if strings.TrimSpace(string(b)) != "" {
				return -1
			}
			return n
		}
		n++
	}
}

func certNames(c *x509.Certificate) string {
	all := slices.Clone(c.DNSNames)
	for _, ip := range c.IPAddresses {
		all = append(all, ip.String())
	}
	if len(all) == 0 {
		return "no name"
	}
	if len(all) > 4 {
		return strings.Join(all[:4], ", ") + fmt.Sprintf(" and %d more", len(all)-4)
	}
	return strings.Join(all, ", ")
}

// Certificates holds the certificate served for one name. It starts empty,
// when its process has none yet, and can be replaced while connections are
// open.
type Certificates struct {
	name    string
	current atomic.Pointer[tls.Certificate]
}

// NewCertificates returns an empty holder for name: the pages' name, or
// the web places' wildcard under it.
func NewCertificates(name string) *Certificates { return &Certificates{name: name} }

// Name is the one name the certificate held may have.
func (c *Certificates) Name() string { return c.name }

// Set replaces the certificate served from the next handshake on.
func (c *Certificates) Set(cert *tls.Certificate) { c.current.Store(cert) }

// Current returns the certificate served now, or nil.
func (c *Certificates) Current() *tls.Certificate { return c.current.Load() }

var (
	errNoCertificate = errors.New("no certificate yet")
	errUnknownName   = errors.New("a handshake for a name the certificate is not for")
)

// Get picks the certificate for a handshake: only for its name, or for one
// name a label under the wildcard's, so a connection by address or for
// another name is refused before HTTP.
func (c *Certificates) Get(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	if !Covers(c.name, hello.ServerName) {
		return nil, errUnknownName
	}
	cert := c.current.Load()
	if cert == nil {
		return nil, errNoCertificate
	}
	return cert, nil
}

// TLSConfig is the TLS the gate's HTTPS listeners speak, the pages' and the
// web places': 1.3 only, hybrid post-quantum first. crypto/tls picks the
// key exchange by its own preference among these, which puts
// X25519MLKEM768 first; TLS 1.3's ciphers are all AEADs.
func (c *Certificates) TLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
		GetCertificate:   c.Get,
		// A handshake that resumes an earlier one picks no certificate, so
		// its name is checked here, where every handshake passes.
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			if !Covers(c.name, hello.ServerName) {
				return nil, errUnknownName
			}
			return nil, nil
		},
		NextProtos: []string{"h2", "http/1.1"},
	}
}

// Covers reports whether a certificate for name serves asked: name itself,
// or, when name is a wildcard, a name of one more label under it, as
// browsers match it. Names are in small letters, as browsers send them.
func Covers(name, asked string) bool {
	base, wild := strings.CutPrefix(name, "*.")
	if !wild {
		return asked == name
	}
	label, rest, _ := strings.Cut(asked, ".")
	return label != "" && rest == base && hostname.Valid(asked)
}
