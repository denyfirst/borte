//go:build linux

package main

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/denyfirst/borte/internal/keypair"
	"github.com/denyfirst/borte/internal/pages/pagestest"
	"github.com/denyfirst/borte/internal/rootwire"
)

// bortedDir stands in for borted's 0700 directory, held by the test's own
// user; the root test of privfile.Give hands files to another user.
func bortedDir(t *testing.T) (dir string, uid, gid uint32) {
	t.Helper()
	dir = filepath.Join(t.TempDir(), "borted")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir, uint32(os.Getuid()), uint32(os.Getgid()) // #nosec G115 -- Linux IDs fit in uint32.
}

// given writes a file root names on the command line.
func given(t *testing.T, name string, data []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// TestCertificateIsPlacedOnlyIfBortedWouldServeIt: what root gives is held
// to borted's own rules for the pages' name before anything is written, and
// what is written is exactly what borted then reads and serves.
func TestCertificateIsPlacedOnlyIfBortedWouldServeIt(t *testing.T) {
	const name = "borte.example.org"
	dir, uid, gid := bortedDir(t)
	chain, key, _ := pagestest.Issue(t, name)
	leaf, err := placeCertificate(dir, uid, gid, name, given(t, "chain.pem", chain), given(t, "key.pem", key), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	cert, err := keypair.Read(dir, uid, keypair.PagesFiles, name, time.Now())
	if err != nil {
		t.Fatalf("borted would not take what was placed: %v", err)
	}
	if !bytes.Equal(cert.Leaf.Raw, leaf.Raw) {
		t.Fatal("borted reads another certificate than the one placed")
	}
	for _, f := range []string{keypair.PagesFiles.Cert, keypair.PagesFiles.Key} {
		info, err := os.Lstat(filepath.Join(dir, f))
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
			t.Fatalf("%s: %v, %v", f, info, err)
		}
	}

	// Refusals leave borted's directory as it was: another name's
	// certificate, an expired one, a key that is not the certificate's.
	other, otherKey, _ := pagestest.Issue(t, "other.example.org")
	for why, c := range map[string]struct {
		chain, key []byte
		now        time.Time
	}{
		"another name":    {other, otherKey, time.Now()},
		"an expired one":  {chain, key, time.Now().Add(2 * time.Hour)},
		"a key not its":   {chain, otherKey, time.Now()},
		"the key as both": {key, key, time.Now()},
		"empty files":     {[]byte{}, []byte{}, time.Now()},
	} {
		_, err := placeCertificate(dir, uid, gid, name, given(t, "c.pem", c.chain), given(t, "k.pem", c.key), c.now)
		if err == nil || !strings.HasPrefix(err.Error(), "nothing was changed: ") {
			t.Errorf("%s: %v", why, err)
		}
		if got, err := os.ReadFile(filepath.Join(dir, keypair.PagesFiles.Key)); err != nil || !bytes.Equal(got, key) {
			t.Fatalf("%s: the key in place changed", why)
		}
	}
	// No refusal repeats the key.
	_, err = placeCertificate(dir, uid, gid, name, given(t, "c.pem", other), given(t, "k.pem", key), time.Now())
	if err == nil || strings.Contains(err.Error(), "PRIVATE KEY") || strings.Contains(err.Error(), string(key[30:60])) {
		t.Fatalf("a refusal holds the key: %v", err)
	}
}

// TestCertificateFilesMustBeSmallRegularFiles: a pipe does not hold the
// command, and a directory or an oversized file is refused by name.
func TestCertificateFilesMustBeSmallRegularFiles(t *testing.T) {
	const name = "borte.example.org"
	dir, uid, gid := bortedDir(t)
	chain, key, _ := pagestest.Issue(t, name)
	keyPath := given(t, "key.pem", key)
	fifo := filepath.Join(t.TempDir(), "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	huge := given(t, "huge.pem", append(bytes.Repeat([]byte("#"), keypair.MaxFile), chain...))
	for why, c := range map[string]struct{ chain, flag string }{
		"a pipe":           {fifo, "--chain"},
		"a directory":      {t.TempDir(), "--chain"},
		"an oversized one": {huge, "--chain"},
		"a missing one":    {filepath.Join(t.TempDir(), "missing.pem"), "--chain"},
	} {
		done := make(chan error, 1)
		go func() {
			_, err := placeCertificate(dir, uid, gid, name, c.chain, keyPath, time.Now())
			done <- err
		}()
		select {
		case err := <-done:
			if err == nil || !strings.HasPrefix(err.Error(), c.flag+" ") {
				t.Errorf("%s: %v", why, err)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: the command waits", why)
		}
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Fatalf("refused files were written: %v", entries)
	}
}

// TestCertificateIsNeverWrittenThroughALink: borted's directory is
// borted's, so a compromised borted could leave links there for root to
// write through. Root removes or replaces each link and writes nothing
// outside the directory.
func TestCertificateIsNeverWrittenThroughALink(t *testing.T) {
	const name = "borte.example.org"
	dir, uid, gid := bortedDir(t)
	chain, key, _ := pagestest.Issue(t, name)
	outside := filepath.Join(t.TempDir(), "shadow")
	if err := os.WriteFile(outside, []byte("root's own file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, link := range []string{keypair.PagesFiles.Key, keypair.PagesFiles.Key + ".new", keypair.PagesFiles.Cert, keypair.PagesFiles.Cert + ".new"} {
		if err := os.Symlink(outside, filepath.Join(dir, link)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := placeCertificate(dir, uid, gid, name, given(t, "chain.pem", chain), given(t, "key.pem", key), time.Now()); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(outside); err != nil || string(got) != "root's own file\n" {
		t.Fatalf("a file outside borted's directory was written through a link: %q, %v", got, err)
	}
	if _, err := keypair.Read(dir, uid, keypair.PagesFiles, name, time.Now()); err != nil {
		t.Fatalf("the links were not replaced: %v", err)
	}
	// A directory that is not borted's alone is refused before anything
	// is written.
	if err := os.Chmod(dir, 0o755); err != nil { // #nosec G302 -- the case under test.
		t.Fatal(err)
	}
	if _, err := placeCertificate(dir, uid, gid, name, given(t, "chain.pem", chain), given(t, "key.pem", key), time.Now()); err == nil {
		t.Fatal("a directory others may enter was written to")
	}
	// A missing directory says borted has not started.
	_, err := placeCertificate(filepath.Join(dir, "missing"), uid, gid, name, given(t, "chain.pem", chain), given(t, "key.pem", key), time.Now())
	if err == nil || !strings.Contains(err.Error(), "has borted started?") {
		t.Fatalf("a missing directory: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "missing")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("the missing directory was made")
	}
}

func TestFingerprintIsWrittenAsBrowsersShowIt(t *testing.T) {
	if got := fingerprint([]byte{0x00, 0xab, 0x7f, 0xff}); got != "00:AB:7F:FF" {
		t.Fatalf("got %s", got)
	}
}

// TestRootsOwnCertificateWaitsUntilNoOrderCanReplaceIt: root's own
// certificate is given only after borte-certd's socket is off, borte-certd
// has stopped and borted has forgotten root's yes; then borted reads it.
// A step that fails stops every step after it.
func TestRootsOwnCertificateWaitsUntilNoOrderCanReplaceIt(t *testing.T) {
	steps := []string{
		"systemctl disable --now borte-certd.socket borte-certd-places.socket",
		"systemctl stop borte-certd.service",
		"borted certificate-forget",
		"give",
		"systemctl reload borted.service",
	}
	for failing := -1; failing < len(steps); failing++ {
		var ran []string
		step := func(what string) error {
			ran = append(ran, what)
			if failing >= 0 && what == steps[failing] {
				return errors.New("no")
			}
			return nil
		}
		err := placeOwn(func(args ...string) error {
			return step("systemctl " + strings.Join(args, " "))
		}, func(req rootwire.Request) (rootwire.Reply, error) {
			if err := step("borted " + string(req.Verb)); err != nil {
				return rootwire.Reply{}, err
			}
			return rootwire.Reply{OK: true}, nil
		}, func() error {
			return step("give")
		})
		want := steps
		if failing >= 0 {
			want = steps[:failing+1]
		}
		if !slices.Equal(ran, want) || (err == nil) != (failing < 0) {
			t.Errorf("with step %d failing: ran %q, %v", failing, ran, err)
		}
	}
}
