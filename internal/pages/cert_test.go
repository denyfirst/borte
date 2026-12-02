package pages

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

const name = "gate.example.org"

var now = time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)

// testCA is the tests' own certificate authority.
var testCA = sync.OnceValues(func() (*x509.Certificate, crypto.Signer) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Borte test CA"},
		// Valid for any date a test runs on: the TLS tests check it against the real clock.
		NotBefore: time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC), NotAfter: time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		panic(err)
	}
	ca, err := x509.ParseCertificate(der)
	if err != nil {
		panic(err)
	}
	return ca, key
})

func caPool() *x509.CertPool {
	ca, _ := testCA()
	p := x509.NewCertPool()
	p.AddCert(ca)
	return p
}

// spec is a leaf certificate to issue; zero fields take a good value.
type spec struct {
	names     []string
	ips       []net.IP
	emails    []string
	ca        bool
	eku       []x509.ExtKeyUsage
	ku        x509.KeyUsage
	notBefore time.Time
	notAfter  time.Time
	key       crypto.Signer
}

func ecKey(c elliptic.Curve) crypto.Signer {
	k, err := ecdsa.GenerateKey(c, rand.Reader)
	if err != nil {
		panic(err)
	}
	return k
}

// issue returns the chain (leaf, then the CA) and the leaf's key in PEM.
func issue(t testing.TB, s spec) (chain, key []byte) {
	t.Helper()
	if s.names == nil {
		s.names = []string{name}
	}
	if s.eku == nil {
		s.eku = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	}
	if s.ku == 0 {
		s.ku = x509.KeyUsageDigitalSignature
	}
	if s.notBefore.IsZero() {
		s.notBefore = now.Add(-time.Hour)
	}
	if s.notAfter.IsZero() {
		s.notAfter = now.AddDate(0, 3, 0)
	}
	if s.key == nil {
		s.key = ecKey(elliptic.P256())
	}
	ca, caKey := testCA()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), DNSNames: s.names, IPAddresses: s.ips, EmailAddresses: s.emails,
		NotBefore: s.notBefore, NotAfter: s.notAfter, KeyUsage: s.ku, ExtKeyUsage: s.eku,
		IsCA: s.ca, BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, s.key.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(s.key)
	if err != nil {
		t.Fatal(err)
	}
	chain = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	chain = append(chain, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw})...)
	return chain, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
}

// The pages serve a certificate only for their own name and nothing else,
// for serving TLS, valid now, with a key every browser takes.
func TestParseCertificateTakesOnlyAServerCertificateForThePagesName(t *testing.T) {
	rsaKey := func(bits int) crypto.Signer {
		k, err := rsa.GenerateKey(rand.Reader, bits)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	for label, s := range map[string]spec{
		"ECDSA P-256": {},
		"ECDSA P-384": {key: ecKey(elliptic.P384())},
		"RSA 2048":    {key: rsaKey(2048)},
		"a key that also enciphers": {ku: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
			eku: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}},
	} {
		chain, key := issue(t, s)
		cert, err := ParseCertificate(chain, key, name, now)
		if err != nil || cert.Leaf == nil || cert.Leaf.DNSNames[0] != name || len(cert.Certificate) != 2 {
			t.Errorf("%s: %v", label, err)
		}
	}

	_, otherKey := issue(t, spec{})
	edPub, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_ = edPub
	for label, c := range map[string]struct {
		s    spec
		why  string
		edit func(chain, key []byte) ([]byte, []byte)
	}{
		"another name":                    {s: spec{names: []string{"other.example.org"}}, why: "it must name gate.example.org and nothing else; it names other.example.org"},
		"a second name":                   {s: spec{names: []string{name, "www.example.org"}}, why: "it names gate.example.org, www.example.org"},
		"the places' wildcard as well":    {s: spec{names: []string{name, "*.gate.example.org"}}, why: "nothing else"},
		"a wildcard that covers the name": {s: spec{names: []string{"*.example.org"}}, why: "nothing else"},
		"the name in capitals":            {s: spec{names: []string{"GATE.example.org"}}, why: "nothing else"},
		"an address as well":              {s: spec{ips: []net.IP{net.ParseIP("10.77.0.2")}}, why: "also names addresses"},
		"an email address as well":        {s: spec{emails: []string{"it@example.org"}}, why: "also names addresses"},
		"a CA's certificate":              {s: spec{ca: true, ku: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign}, why: "certificate authority"},
		"a client's certificate":          {s: spec{eku: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}, why: "not for serving TLS"},
		"a key that may not sign":         {s: spec{ku: x509.KeyUsageKeyEncipherment}, why: "may not sign"},
		"expired":                         {s: spec{notBefore: now.AddDate(0, -3, 0), notAfter: now.Add(-time.Second)}, why: "expired on"},
		"expiring this very second":       {s: spec{notAfter: now}, why: "expired on"},
		"not valid yet":                   {s: spec{notBefore: now.Add(time.Minute)}, why: "valid only from"},
		"a P-521 key":                     {s: spec{key: ecKey(elliptic.P521())}, why: "P-256 or P-384"},
		"an Ed25519 key":                  {s: spec{key: edKey}, why: "every browser takes"},
		"an RSA key of 1024 bits":         {s: spec{key: rsaKey(1024)}, why: "1024 bits"},
		"another certificate's key": {why: "the key is not the certificate's", edit: func(chain, _ []byte) ([]byte, []byte) {
			return chain, otherKey
		}},
		"two keys": {why: "exactly one private key", edit: func(chain, key []byte) ([]byte, []byte) {
			return chain, append(bytes.Clone(key), otherKey...)
		}},
		"no key": {why: "exactly one private key", edit: func(chain, _ []byte) ([]byte, []byte) { return chain, nil }},
		"text after the key": {why: "exactly one private key", edit: func(chain, key []byte) ([]byte, []byte) {
			return chain, append(bytes.Clone(key), "trailing"...)
		}},
		"the key in the certificate file": {why: "certificates only", edit: func(chain, key []byte) ([]byte, []byte) {
			return append(bytes.Clone(chain), key...), key
		}},
		"text after the certificates": {why: "something that is not a certificate", edit: func(chain, key []byte) ([]byte, []byte) {
			return append(bytes.Clone(chain), "trailing"...), key
		}},
		"no certificate": {why: "1 to 6 certificates", edit: func(_, key []byte) ([]byte, []byte) { return nil, key }},
		"seven certificates": {why: "1 to 6 certificates", edit: func(chain, key []byte) ([]byte, []byte) {
			_, ca := pem.Decode(chain)
			return append(bytes.Clone(chain), bytes.Repeat(ca, 5)...), key
		}},
		"a chain certificate that cannot be read": {why: "certificate 2 of the chain cannot be read", edit: func(chain, key []byte) ([]byte, []byte) {
			leaf, _ := pem.Decode(chain)
			return append(pem.EncodeToMemory(leaf), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte{0x30, 0}})...), key
		}},
		"a header in the PEM block": {why: "certificates only", edit: func(chain, key []byte) ([]byte, []byte) {
			b, rest := pem.Decode(chain)
			b.Headers = map[string]string{"Proc-Type": "4,ENCRYPTED"}
			return append(pem.EncodeToMemory(b), rest...), key
		}},
		"a file too large": {why: "larger than 64 KiB", edit: func(chain, key []byte) ([]byte, []byte) {
			return append(bytes.Clone(chain), make([]byte, MaxCertFile)...), key
		}},
	} {
		chain, key := issue(t, c.s)
		if c.edit != nil {
			chain, key = c.edit(chain, key)
		}
		_, err := ParseCertificate(chain, key, name, now)
		if !errors.Is(err, ErrCertificate) || !strings.Contains(err.Error(), c.why) {
			t.Errorf("%s: %v; want %q", label, err, c.why)
		}
	}
}

// What the pages refuse in a certificate is said in words a person can act
// on, and never repeats the key.
func TestCertificateRefusalsNeverHoldTheKey(t *testing.T) {
	chain, key := issue(t, spec{names: []string{"other.example.org"}})
	_, err := ParseCertificate(chain, key, name, now)
	if err == nil {
		t.Fatal("taken")
	}
	block, _ := pem.Decode(key)
	for _, part := range []string{string(key), string(block.Bytes[:16])} {
		if strings.Contains(err.Error(), part) {
			t.Fatal("the refusal holds the key")
		}
	}
}

func TestValidNameIsAPlainDNSName(t *testing.T) {
	for n, ok := range map[string]bool{
		"gate.example.org":                  true,
		"vpn-1.corp.example":                true,
		"a.b":                               true,
		"gate":                              false, // one label
		"GATE.example.org":                  false, // browsers send small letters
		"gate.example.org.":                 false,
		".gate.example.org":                 false,
		"gate..example.org":                 false,
		"-gate.example.org":                 false,
		"gate-.example.org":                 false,
		"gate_1.example.org":                false,
		"*.example.org":                     false,
		"10.77.0.2":                         false,
		"[fd77::2]":                         false,
		"gate.example.org:443":              false,
		"gäte.example.org":                  false,
		"":                                  false,
		strings.Repeat("a", 64) + ".org":    false,
		strings.Repeat("abc.", 62) + "org":  true,
		strings.Repeat("abcd.", 51) + "org": false,
	} {
		if ValidName(n) != ok {
			t.Errorf("ValidName(%q) = %v", n, !ok)
		}
	}
}

// FuzzParseCertificate holds, for any two files: ParseCertificate never
// panics, refuses only with ErrCertificate, and what it accepts names the
// pages' name alone, is a server's and is valid now.
func FuzzParseCertificate(f *testing.F) {
	chain, key := issue(f, spec{})
	f.Add(chain, key)
	f.Add(chain[:len(chain)/2], key)
	other, otherKey := issue(f, spec{names: []string{name, "www.example.org"}})
	f.Add(other, otherKey)
	f.Add([]byte("-----BEGIN CERTIFICATE-----\n"), []byte{})
	f.Fuzz(func(t *testing.T, chain, key []byte) {
		cert, err := ParseCertificate(chain, key, name, now)
		if err != nil {
			if !errors.Is(err, ErrCertificate) {
				t.Fatalf("refused without ErrCertificate: %v", err)
			}
			return
		}
		l := cert.Leaf
		if len(l.DNSNames) != 1 || l.DNSNames[0] != name || len(l.IPAddresses) != 0 || l.IsCA ||
			now.Before(l.NotBefore) || !now.Before(l.NotAfter) {
			t.Fatalf("accepted %v, %v, CA %v, %v to %v", l.DNSNames, l.IPAddresses, l.IsCA, l.NotBefore, l.NotAfter)
		}
	})
}
