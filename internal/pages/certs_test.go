package pages

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"strings"
	"testing"
	"time"

	"github.com/denyfirst/borte/internal/keypair"
	"github.com/denyfirst/borte/internal/pages/pagestest"
)

const name = "gate.example.org"

func ecKey(c elliptic.Curve) crypto.Signer {
	k, err := ecdsa.GenerateKey(c, rand.Reader)
	if err != nil {
		panic(err)
	}
	return k
}

// live is a certificate valid around the real clock, for real handshakes,
// from the tests' own CA.
func live(t *testing.T) *keypair.Certificates {
	t.Helper()
	chain, key, _ := pagestest.Issue(t, name)
	cert, err := keypair.ParseCertificate(chain, key, name, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	certs := keypair.NewCertificates(name)
	certs.Set(cert)
	return certs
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
