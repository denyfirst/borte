//go:build linux

package main

import (
	"bytes"
	"log/slog"
	"os"
	"testing"
	"time"

	"github.com/denyfirst/borte/internal/pages"
	"github.com/denyfirst/borte/internal/pages/pagestest"
	"github.com/denyfirst/borte/internal/privfile"
)

func TestARenewedCertificateIsKeptAndReadBackAtStart(t *testing.T) {
	// borted's directory is its own alone, as systemd makes it.
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	owner := uint32(os.Geteuid()) // #nosec G115 -- a Linux UID fits in uint32.
	cfg := config{Name: "gate.example.org", StateDir: dir}
	holder := func() *pagesCert {
		return &pagesCert{cfg: cfg, owner: owner, certs: pages.NewCertificates(cfg.Name), log: slog.New(slog.DiscardHandler)}
	}
	chain, key, _ := pagestest.Issue(t, cfg.Name)
	cert, err := pages.ParseCertificate(chain, key, cfg.Name, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	p := holder()
	if err := p.keep(chain, key, cert); err != nil {
		t.Fatal(err)
	}
	if p.certs.Current() != cert {
		t.Fatal("the new certificate is not served at once")
	}
	again := holder()
	again.load()
	if c := again.certs.Current(); c == nil || !bytes.Equal(c.Leaf.Raw, cert.Leaf.Raw) {
		t.Fatal("borted does not read back the certificate it kept")
	}
	// A key written without its chain does not match at the next start: the
	// pages have no certificate, so the renewer orders one at once.
	_, otherKey, _ := pagestest.Issue(t, cfg.Name)
	if err := privfile.Write(dir, pages.KeyFile, owner, otherKey); err != nil {
		t.Fatal(err)
	}
	third := holder()
	third.load()
	if third.certs.Current() != nil {
		t.Error("a chain was served with another certificate's key")
	}
	// The certificate in use stays when the files no longer match.
	again.load()
	if c := again.certs.Current(); c == nil || !bytes.Equal(c.Leaf.Raw, cert.Leaf.Raw) {
		t.Error("files that do not match replaced the certificate in use")
	}
}
