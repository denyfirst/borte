//go:build linux

package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/denyfirst/borte/internal/desec"
	"github.com/denyfirst/borte/internal/install"
	"github.com/denyfirst/borte/internal/issuer"
)

// credentials makes a credentials directory holding the token, or none.
func credentials(t *testing.T, token string, mode os.FileMode) string {
	t.Helper()
	dir := t.TempDir()
	if token != "" {
		p := filepath.Join(dir, install.TokenCredential)
		if err := os.WriteFile(p, []byte(token), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestTheTokenComesOnlyFromSystemdsCredential(t *testing.T) {
	hc := issuer.HTTPClient(nil)
	t.Setenv("CREDENTIALS_DIRECTORY", "")
	if p, err := tokenProvider(desec.Endpoint, hc); err != nil || p != (issuer.NoToken{}) {
		t.Errorf("no credentials: %T, %v", p, err)
	}
	t.Setenv("CREDENTIALS_DIRECTORY", credentials(t, "", 0))
	if p, err := tokenProvider(desec.Endpoint, hc); err != nil || p != (issuer.NoToken{}) {
		t.Errorf("no token given: %T, %v", p, err)
	}
	const id, token = "3f2b7c1e-9a4d-4e6b-8c2f-1d5e7a9b0c3d", "a1B2c3D4e5F6g7H8i9J0k1L2m3N4"
	for what, cred := range map[string]string{
		"a token":           id + " " + token,
		"the longest token": id + " " + strings.Repeat("a", desec.MaxToken),
	} {
		t.Setenv("CREDENTIALS_DIRECTORY", credentials(t, cred, 0o400))
		if p, err := tokenProvider(desec.Endpoint, hc); err != nil {
			t.Errorf("%s: %v", what, err)
		} else if _, ok := p.(*desec.Client); !ok {
			t.Errorf("%s gave %T", what, p)
		}
	}
	for what, c := range map[string]struct {
		token string
		mode  os.FileMode
	}{
		"a token without its ID": {token, 0o400},
		"an ID without a token":  {id, 0o400},
		"a newline":              {id + " " + token + "\n", 0o400},
		"a space in the token":   {id + " a1B2c3D4e5F6 g7H8i9J0k1L2m3N4", 0o400},
		"an ID in capitals":      {"3F2B7C1E-9A4D-4E6B-8C2F-1D5E7A9B0C3D " + token, 0o400},
		"too long":               {id + " " + string(make([]byte, desec.MaxToken+1)), 0o400},
		"others may read it":     {id + " " + token, 0o404},
	} {
		t.Setenv("CREDENTIALS_DIRECTORY", credentials(t, c.token, c.mode))
		// Not used, and said in the journal; borte-certd runs on, so root
		// can give it again.
		if p, err := tokenProvider(desec.Endpoint, hc); err == nil || p != (issuer.Unreadable{}) {
			t.Errorf("%s: taken as %T, %v", what, p, err)
		} else if strings.Contains(err.Error(), token) || strings.Contains(err.Error(), id) {
			t.Errorf("%s: the error holds what was kept: %v", what, err)
		}
	}
	t.Setenv("CREDENTIALS_DIRECTORY", "credentials")
	if p, err := tokenProvider(desec.Endpoint, hc); err == nil || p != (issuer.Unreadable{}) {
		t.Error("a relative credentials directory was read")
	}
}

func TestTheLabsRootsReplaceTheSystemsOnlyWhenNamed(t *testing.T) {
	if pool, err := labRoots(""); pool != nil || err != nil {
		t.Errorf("no file: %v, %v", pool, err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Pebble lab root"},
		NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	good := filepath.Join(dir, "roots.pem")
	if err := os.WriteFile(good, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		t.Fatal(err)
	}
	if pool, err := labRoots(good); err != nil || pool == nil {
		t.Errorf("a root: %v", err)
	}
	for what, content := range map[string][]byte{
		"no certificate": []byte("not PEM"),
		"too long":       make([]byte, maxRoots+1),
	} {
		p := filepath.Join(dir, "bad.pem")
		if err := os.WriteFile(p, content, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := labRoots(p); err == nil {
			t.Errorf("%s: taken", what)
		}
	}
	if _, err := labRoots(filepath.Join(dir, "missing.pem")); err == nil {
		t.Error("a missing file was taken")
	}
}
