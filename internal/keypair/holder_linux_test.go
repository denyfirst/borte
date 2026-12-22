//go:build linux

package keypair

import (
	"bytes"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/denyfirst/borte/internal/pages/pagestest"
	"github.com/denyfirst/borte/internal/privfile"
)

// TestARenewedCertificateIsKeptAndReadBackAtStart: borted's holder of the
// pages' certificate and borte-proxy's of the web places' each write a new
// certificate, the key first, serve it at once and read it back at start.
// A key left without its chain serves nothing, and files that no longer
// match never replace the certificate in use.
func TestARenewedCertificateIsKeptAndReadBackAtStart(t *testing.T) {
	for _, c := range []struct {
		name  string
		files Files
	}{{"gate.example.org", PagesFiles}, {"*.gate.example.org", PlacesFiles}} {
		// The holder's directory is its own alone, as systemd makes it.
		dir := t.TempDir()
		if err := os.Chmod(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		owner := uint32(os.Geteuid()) // #nosec G115 -- a Linux UID fits in uint32.
		holder := func() *Holder { return NewHolder(c.name, dir, owner, c.files, nil) }
		chain, key, _ := pagestest.Issue(t, c.name)
		cert, err := ParseCertificate(chain, key, c.name, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		h := holder()
		if err := h.Keep(chain, key, cert); err != nil {
			t.Fatal(err)
		}
		if h.Current() != cert {
			t.Fatalf("%s: the new certificate is not served at once", c.name)
		}
		for _, f := range []string{c.files.Cert, c.files.Key} {
			if _, err := os.Stat(dir + "/" + f); err != nil {
				t.Errorf("%s: %s was not written: %v", c.name, f, err)
			}
		}
		again := holder()
		again.Load()
		if got := again.Current(); got == nil || !bytes.Equal(got.Leaf.Raw, cert.Leaf.Raw) {
			t.Fatalf("%s: the holder does not read back the certificate it kept", c.name)
		}
		// A key written without its chain does not match at the next start:
		// there is no certificate, so the renewer orders one at once.
		_, otherKey, _ := pagestest.Issue(t, c.name)
		if err := privfile.Write(dir, c.files.Key, owner, otherKey); err != nil {
			t.Fatal(err)
		}
		third := holder()
		third.Load()
		if third.Current() != nil {
			t.Errorf("%s: a chain was served with another certificate's key", c.name)
		}
		// The certificate in use stays when the files no longer match.
		again.Load()
		if got := again.Current(); got == nil || !bytes.Equal(got.Leaf.Raw, cert.Leaf.Raw) {
			t.Errorf("%s: files that do not match replaced the certificate in use", c.name)
		}
	}
}

// TestEachHolderReadsItsOwnFilesForItsOwnName: the pages' files never give
// the web places their certificate, nor the other way round, even when
// both lie in one directory.
func TestEachHolderReadsItsOwnFilesForItsOwnName(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	owner := uint32(os.Geteuid()) // #nosec G115 -- a Linux UID fits in uint32.
	pages, places := NewHolder("gate.example.org", dir, owner, PagesFiles, nil), NewHolder("*.gate.example.org", dir, owner, PlacesFiles, nil)
	chain, key, _ := pagestest.Issue(t, "gate.example.org")
	for _, f := range []struct {
		name string
		data []byte
	}{{PlacesFiles.Cert, chain}, {PlacesFiles.Key, key}} {
		if err := privfile.Write(dir, f.name, owner, f.data); err != nil {
			t.Fatal(err)
		}
	}
	pages.Load()
	places.Load()
	if pages.Current() != nil || places.Current() != nil {
		t.Error("the pages' certificate was taken from the web places' files, or for them")
	}
}

// TestNoWildcardIsNoWarning: a gate whose pages have no certificate is one
// root must do something about, and the log warns of it. A gate with no web
// place needs no wildcard, so that its holder has none is only said.
func TestNoWildcardIsNoWarning(t *testing.T) {
	owner := uint32(os.Geteuid()) // #nosec G115 -- a Linux UID fits in uint32.
	for _, c := range []struct {
		name  string
		files Files
		want  string
	}{
		{"gate.example.org", PagesFiles, `level=WARN msg="there is no certificate yet, so every handshake is refused until one is in place" `},
		{"*.gate.example.org", PlacesFiles, `level=INFO msg="there is no certificate for the web places yet, so every handshake is refused; borted has one ordered once there is a web place" `},
	} {
		dir := filepath.Join(t.TempDir(), "state")
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		var said bytes.Buffer
		NewHolder(c.name, dir, owner, c.files, slog.New(slog.NewTextHandler(&said, nil))).Load()
		if got := said.String(); strings.Count(got, "\n") != 1 || !strings.Contains(got, c.want) {
			t.Errorf("%s: said %q, want %q", c.name, got, c.want)
		}
	}
}
