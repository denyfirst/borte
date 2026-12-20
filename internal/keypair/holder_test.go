package keypair

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/denyfirst/borte/internal/issuer"
)

// places is the web places' wildcard under the pages' name.
const places = "*." + name

// TestTheRequestAsksForItsOneNameAloneWithANewKey: each request, for the
// pages or for the web places, is for its one name alone, signed by a new
// P-256 key of its own that it does not carry, and borte-certd takes it
// only on the socket of that certificate.
func TestTheRequestAsksForItsOneNameAloneWithANewKey(t *testing.T) {
	for which, other := range map[issuer.Which]issuer.Which{issuer.Pages: issuer.Places, issuer.Places: issuer.Pages} {
		holds := which.Holds(name)
		k1, csr1, err := Request(holds)
		if err != nil {
			t.Fatal(err)
		}
		k2, csr2, err := Request(holds)
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range []struct {
			key *ecdsa.PrivateKey
			csr []byte
		}{{k1, csr1}, {k2, csr2}} {
			req, err := issuer.CheckRequest(c.csr, which, name)
			if err != nil {
				t.Fatalf("%v: borte-certd would refuse it: %v", which, err)
			}
			if !c.key.PublicKey.Equal(req.PublicKey) || c.key.Curve != elliptic.P256() {
				t.Errorf("%v: the request is not signed by its own new P-256 key", which)
			}
			raw, err := c.key.Bytes()
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Contains(c.csr, raw) {
				t.Errorf("%v: the request carries the private key", which)
			}
			if _, err := issuer.CheckRequest(c.csr, which, "other.example.org"); err == nil {
				t.Errorf("%v: the request would serve another name", which)
			}
			if _, err := issuer.CheckRequest(c.csr, other, name); err == nil {
				t.Errorf("%v: the request would be taken for %v", which, other)
			}
		}
		if k1.Equal(k2) {
			t.Errorf("%v: two orders share a key", which)
		}
	}
}

// The web places' certificate is held to the pages' rules for its one
// name, the wildcard under the pages' name: nothing else, and so never the
// pages' name, which the wildcard does not cover.
func TestTheWebPlacesCertificateNamesTheWildcardAlone(t *testing.T) {
	chain, key := issue(t, spec{names: []string{places}})
	if cert, err := ParseCertificate(chain, key, places, now); err != nil || cert.Leaf.DNSNames[0] != places {
		t.Fatalf("the wildcard alone: %v", err)
	}
	if _, err := ParseCertificate(chain, key, name, now); !errors.Is(err, ErrCertificate) {
		t.Errorf("the wildcard taken for the pages: %v", err)
	}
	for label, names := range map[string][]string{
		"the pages' name":            {name},
		"the pages' name as well":    {places, name},
		"a wildcard one level up":    {"*.example.org"},
		"a wildcard one level down":  {"*.wiki." + name},
		"a place's own name":         {"wiki." + name},
		"the wildcard twice":         {places, places},
		"the wildcard in capitals":   {"*.GATE.example.org"},
		"a wildcard of another gate": {"*.other.example.org"},
	} {
		chain, key := issue(t, spec{names: names})
		if _, err := ParseCertificate(chain, key, places, now); !errors.Is(err, ErrCertificate) || !strings.Contains(err.Error(), "nothing else") {
			t.Errorf("%s: %v", label, err)
		}
	}
}

// TestEachCertificateServesOnlyItsOwnNames: the pages' certificate is
// served only for the pages' name, and the web places' only for a name of
// one label under it, as a browser asks: never the pages' name, a name two
// labels down, another gate's, an address or none.
func TestEachCertificateServesOnlyItsOwnNames(t *testing.T) {
	for _, c := range []struct {
		holds string
		want  map[string]bool
	}{
		{name, map[string]bool{name: true, "wiki." + name: false, "": false, "GATE.example.org": false, "10.77.0.1": false}},
		{places, map[string]bool{
			"wiki." + name: true, "git-web." + name: true, "a." + name: true,
			name: false, "": false, "." + name: false, "a.b." + name: false, "*." + name: false, "WIKI." + name: false,
			"-wiki." + name: false, "wiki_1." + name: false, "wiki.other.example.org": false, "wiki." + name + ".": false,
			"wiki.example.org": false, "10.77.0.1": false, "wiki." + name + ":443": false,
		}},
	} {
		certs := NewCertificates(c.holds)
		if _, err := certs.Get(&tls.ClientHelloInfo{ServerName: firstTrue(c.want)}); err == nil {
			t.Errorf("%s: a handshake had a certificate before there was one", c.holds)
		}
		chain, key := issue(t, spec{names: []string{c.holds}})
		cert, err := ParseCertificate(chain, key, c.holds, now)
		if err != nil {
			t.Fatal(err)
		}
		certs.Set(cert)
		for asked, ok := range c.want {
			got, err := certs.Get(&tls.ClientHelloInfo{ServerName: asked})
			if ok != (err == nil) || ok && got != cert {
				t.Errorf("%s, asked for %q: %v", c.holds, asked, err)
			}
			if Covers(c.holds, asked) != ok {
				t.Errorf("Covers(%q, %q) = %v", c.holds, asked, !ok)
			}
		}
	}
}

func firstTrue(m map[string]bool) string {
	for k, ok := range m {
		if ok {
			return k
		}
	}
	return ""
}

// fakeIssuer is borte-certd as a holder reaches it: it issues from the
// tests' CA for the request's key and name, or fails as told.
type fakeIssuer struct {
	t     *testing.T
	which issuer.Which
	fail  error
	edit  func(*x509.Certificate)
	csrs  [][]byte
	yeses []issuer.Yes
}

func (f *fakeIssuer) Issue(ctx context.Context, csr []byte, yes issuer.Yes, stage func(issuer.Stage)) ([][]byte, error) {
	f.csrs, f.yeses = append(f.csrs, csr), append(f.yeses, yes)
	req, err := issuer.CheckRequest(csr, f.which, name)
	if err != nil {
		f.t.Errorf("borte-certd would refuse the request: %v", err)
		return nil, err
	}
	if stage != nil {
		stage(issuer.StageRequest)
	}
	if f.fail != nil {
		return nil, f.fail
	}
	ca, caKey := testCA()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), DNSNames: req.DNSNames,
		NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(0, 3, 0),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if f.edit != nil {
		f.edit(tmpl)
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, req.PublicKey, caKey)
	if err != nil {
		return nil, err
	}
	return [][]byte{der, ca.Raw}, nil
}

// TestTheGetterKeepsOnlyWhatItAskedFor: the holder of each key gets its
// certificate with a request of its own, and keeps it only when it is for
// its name and key; a failure, a refusal and a write that fails each leave
// the certificate in use and say why, and the key is in no error.
func TestTheGetterKeepsOnlyWhatItAskedFor(t *testing.T) {
	yes := issuer.Yes{Directory: "https://acme-v02.api.letsencrypt.org/directory", Terms: "https://letsencrypt.org/documents/LE-SA-v1.6-August-18-2025.pdf"}
	for _, which := range []issuer.Which{issuer.Pages, issuer.Places} {
		f := &fakeIssuer{t: t, which: which}
		var kept [][2][]byte
		var keepErr error
		g := Getter{Name: which.Holds(name), Certd: f, Now: func() time.Time { return now },
			Keep: func(chainPEM, keyPEM []byte, _ *tls.Certificate) error {
				if keepErr != nil {
					return keepErr
				}
				kept = append(kept, [2][]byte{chainPEM, keyPEM})
				return nil
			}}
		var heard []issuer.Stage
		leaf, err := g.Get(context.Background(), yes, func(s issuer.Stage) { heard = append(heard, s) })
		if err != nil || len(kept) != 1 || leaf.DNSNames[0] != which.Holds(name) || len(heard) != 1 || f.yeses[0] != yes {
			t.Fatalf("%v: %v, kept %d, heard %v", which, err, len(kept), heard)
		}
		cert, err := ParseCertificate(kept[0][0], kept[0][1], which.Holds(name), now)
		if err != nil || !cert.Leaf.Equal(leaf) {
			t.Fatalf("%v: what was kept does not read back: %v", which, err)
		}

		// Each order has a key of its own.
		if _, err := g.Get(context.Background(), yes, nil); err != nil || bytes.Equal(kept[0][1], kept[1][1]) {
			t.Errorf("%v: the second order: %v, or the same key", which, err)
		}
		block, _ := pem.Decode(kept[1][1])
		f.fail = &issuer.Failure{Stage: issuer.StageCheck, Reason: issuer.ReasonCAChallenge}
		var fail *issuer.Failure
		if _, err := g.Get(context.Background(), yes, nil); !errors.As(err, &fail) || fail.Reason != issuer.ReasonCAChallenge || len(kept) != 2 {
			t.Errorf("%v: a failed order: %v", which, err)
		}
		f.fail = nil
		for what, edit := range map[string]func(*x509.Certificate){
			"for the other certificate's name": func(c *x509.Certificate) {
				c.DNSNames = []string{map[issuer.Which]string{issuer.Pages: places, issuer.Places: name}[which]}
			},
			"expired": func(c *x509.Certificate) { c.NotAfter = now },
		} {
			f.edit = edit
			if _, err := g.Get(context.Background(), yes, nil); !errors.Is(err, ErrCertificate) || len(kept) != 2 {
				t.Errorf("%v, %s: %v", which, what, err)
			} else if strings.Contains(err.Error(), string(block.Bytes[:16])) {
				t.Errorf("%v, %s: the refusal holds a key", which, what)
			}
		}
		f.edit, keepErr = nil, errors.New("no space left on device")
		if _, err := g.Get(context.Background(), yes, nil); !errors.Is(err, ErrKeep) || len(kept) != 2 {
			t.Errorf("%v: a write that failed: %v", which, err)
		}
	}
}
