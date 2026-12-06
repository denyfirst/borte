package issuer

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"net"
	"net/url"
	"slices"
	"testing"
	"time"
)

func TestCheckRequestTakesOnlyARequestForThePagesName(t *testing.T) {
	key := newKey(t)
	for what, edit := range map[string]func(*x509.CertificateRequest){
		"no subject":         nil,
		"the name as its CN": func(r *x509.CertificateRequest) { r.Subject = pkix.Name{CommonName: gate} },
	} {
		if _, err := CheckRequest(request(t, key, edit), gate); err != nil {
			t.Errorf("%s: %v", what, err)
		}
	}

	refused := map[string][]byte{
		"another name":    request(t, key, func(r *x509.CertificateRequest) { r.DNSNames = []string{"other.borte.test"} }),
		"a second name":   request(t, key, func(r *x509.CertificateRequest) { r.DNSNames = append(r.DNSNames, "www.borte.test") }),
		"the name twice":  request(t, key, func(r *x509.CertificateRequest) { r.DNSNames = append(r.DNSNames, gate) }),
		"a wildcard":      request(t, key, func(r *x509.CertificateRequest) { r.DNSNames = []string{"*.borte.test"} }),
		"no name":         request(t, key, func(r *x509.CertificateRequest) { r.DNSNames = nil; r.Subject.CommonName = gate }),
		"an address":      request(t, key, func(r *x509.CertificateRequest) { r.IPAddresses = []net.IP{net.IPv4(10, 77, 0, 2)} }),
		"a mail address":  request(t, key, func(r *x509.CertificateRequest) { r.EmailAddresses = []string{"root@borte.test"} }),
		"a URI":           request(t, key, func(r *x509.CertificateRequest) { r.URIs = []*url.URL{{Scheme: "https", Host: gate}} }),
		"another CN":      request(t, key, func(r *x509.CertificateRequest) { r.Subject = pkix.Name{CommonName: "other.borte.test"} }),
		"an organisation": request(t, key, func(r *x509.CertificateRequest) { r.Subject = pkix.Name{Organization: []string{"Borte"}} }),
		"CN and more":     request(t, key, func(r *x509.CertificateRequest) { r.Subject = pkix.Name{CommonName: gate, Country: []string{"AZ"}} }),
		"another extension": request(t, key, func(r *x509.CertificateRequest) {
			r.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 19}, Value: []byte{0x30, 0}}}
		}),
		"a P-384 key": request(t, mustKey(t, elliptic.P384()), nil),
		"a P-384 key signing with SHA-256": request(t, mustKey(t, elliptic.P384()), func(r *x509.CertificateRequest) {
			r.SignatureAlgorithm = x509.ECDSAWithSHA256
		}),
		"an RSA key":        request(t, mustRSA(t), nil),
		"an Ed25519 key":    request(t, mustEd25519(t), nil),
		"SHA-384 signature": request(t, key, func(r *x509.CertificateRequest) { r.SignatureAlgorithm = x509.ECDSAWithSHA384 }),
		"too long":          append(request(t, key, nil), make([]byte, MaxRequest)...),
		"empty":             nil,
		"not a request":     []byte("-----BEGIN CERTIFICATE REQUEST-----"),
	}
	good := request(t, key, nil)
	forged := slices.Clone(good)
	forged[len(forged)-5] ^= 1 // inside the signature
	refused["a broken signature"] = forged
	for what, csr := range refused {
		if _, err := CheckRequest(csr, gate); !errors.Is(err, ErrRequest) {
			t.Errorf("%s: taken", what)
		}
	}
	for _, name := range []string{"GATE.borte.test", "gate.borte.test.", "*.borte.test", "10.77.0.2", "gate", ""} {
		if _, err := CheckRequest(good, name); !errors.Is(err, ErrRequest) {
			t.Errorf("a request taken for %q", name)
		}
	}
}

func mustKey(t testing.TB, c elliptic.Curve) *ecdsa.PrivateKey {
	k, err := ecdsa.GenerateKey(c, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func mustRSA(t testing.TB) *rsa.PrivateKey {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func mustEd25519(t testing.TB) ed25519.PrivateKey {
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// FuzzCheckRequest holds, for any bytes: CheckRequest never panics, and
// what it takes asks for the pages' name alone with a P-256 key.
func FuzzCheckRequest(f *testing.F) {
	f.Add(request(f, newKey(f), nil))
	f.Add(request(f, newKey(f), func(r *x509.CertificateRequest) { r.Subject.CommonName = gate }))
	f.Add(request(f, newKey(f), func(r *x509.CertificateRequest) { r.DNSNames = append(r.DNSNames, "x.borte.test") }))
	f.Fuzz(func(t *testing.T, csr []byte) {
		req, err := CheckRequest(csr, gate)
		if err != nil {
			return
		}
		k, ok := req.PublicKey.(*ecdsa.PublicKey)
		if !ok || k.Curve != elliptic.P256() || !slices.Equal(req.DNSNames, []string{gate}) || len(req.IPAddresses) != 0 {
			t.Fatalf("took %+v", req)
		}
	})
}

func TestTheChainMustFitTheRequest(t *testing.T) {
	key := newKey(t)
	req, err := CheckRequest(request(t, key, nil), gate)
	if err != nil {
		t.Fatal(err)
	}
	ca, caKey := testCA(t)
	now := time.Now()
	chain := func(edit func(*x509.Certificate)) [][]byte {
		return [][]byte{issue(t, key.Public(), ca, caKey, edit).Raw, ca.Raw}
	}
	if err := checkChain(chain(nil), gate, req, now); err != nil {
		t.Fatalf("a fitting chain: %v", err)
	}
	if err := checkChain(append(chain(nil)[:1], slices.Repeat([][]byte{ca.Raw}, maxChain-1)...), gate, req, now); err != nil {
		t.Errorf("the longest chain: %v", err)
	}
	other, otherKey := testCA(t)
	for what, c := range map[string][][]byte{
		"another key":           {issue(t, newKey(t).Public(), ca, caKey, nil).Raw, ca.Raw},
		"another name":          chain(func(c *x509.Certificate) { c.DNSNames = []string{"other.borte.test"} }),
		"a second name":         chain(func(c *x509.Certificate) { c.DNSNames = append(c.DNSNames, "www.borte.test") }),
		"an address":            chain(func(c *x509.Certificate) { c.IPAddresses = []net.IP{net.IPv4(10, 77, 0, 2)} }),
		"a CA's":                chain(func(c *x509.Certificate) { c.IsCA, c.BasicConstraintsValid = true, true }),
		"expired":               chain(func(c *x509.Certificate) { c.NotAfter = now.Add(-time.Minute) }),
		"not yet valid":         chain(func(c *x509.Certificate) { c.NotBefore = now.Add(time.Hour) }),
		"for clients only":      chain(func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth} }),
		"signed by another":     {issue(t, key.Public(), other, otherKey, nil).Raw, ca.Raw},
		"no certificate":        {},
		"too many certificates": append(chain(nil)[:1], slices.Repeat([][]byte{ca.Raw}, maxChain)...),
		"not a certificate":     {[]byte("x"), ca.Raw},
	} {
		if err := checkChain(c, gate, req, now); err == nil {
			t.Errorf("%s: taken", what)
		}
	}
}
