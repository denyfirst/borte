//go:build linux

package main

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/denyfirst/borte/internal/keypair"
	"github.com/denyfirst/borte/internal/pages/pagestest"
	"github.com/denyfirst/borte/internal/privfile"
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

// TestTheWebPlacesWildcardIsHeldToItsOwnName: root's own wildcard is held
// to borte-proxy's rules for *.NAME before anything is written, and what is
// written is what borte-proxy reads; the pages' certificate is no wildcard
// for the web places, and a wildcard is no certificate for the pages.
func TestTheWebPlacesWildcardIsHeldToItsOwnName(t *testing.T) {
	const name = "borte.example.org"
	dir, uid, gid := bortedDir(t)
	wildChain, wildKey, _ := pagestest.Issue(t, "*."+name)
	pagesChain, pagesKey, _ := pagestest.Issue(t, name)
	chain, key, leaf, err := readCertificate("*."+name, given(t, "w.pem", wildChain), given(t, "w.key", wildKey), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := giveCertificate(dir, uid, gid, keypair.PlacesFiles, "borte-proxy", chain, key); err != nil {
		t.Fatal(err)
	}
	cert, err := keypair.Read(dir, uid, keypair.PlacesFiles, "*."+name, time.Now())
	if err != nil {
		t.Fatalf("borte-proxy would not take what was placed: %v", err)
	}
	if !bytes.Equal(cert.Leaf.Raw, leaf.Raw) {
		t.Fatal("borte-proxy reads another certificate than the one placed")
	}
	if _, err := os.Stat(filepath.Join(dir, keypair.PagesFiles.Key)); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("the wildcard went into the pages' files")
	}
	if _, _, _, err := readCertificate("*."+name, given(t, "p.pem", pagesChain), given(t, "p.key", pagesKey), time.Now()); !errors.Is(err, keypair.ErrCertificate) {
		t.Errorf("the pages' certificate for the web places: %v", err)
	}
	if _, _, _, err := readCertificate(name, given(t, "w.pem", wildChain), given(t, "w.key", wildKey), time.Now()); !errors.Is(err, keypair.ErrCertificate) {
		t.Errorf("a wildcard for the pages: %v", err)
	}
	// A missing directory names borte-proxy.
	err = giveCertificate(filepath.Join(dir, "missing"), uid, gid, keypair.PlacesFiles, "borte-proxy", chain, key)
	if err == nil || !strings.Contains(err.Error(), "borte-proxy's directory") || !strings.Contains(err.Error(), "systemctl status borte-proxy") {
		t.Fatalf("a missing directory: %v", err)
	}
}

// TestBorteProxysDirectoryIsMadeItsAlone: before borte-proxy has first run,
// its directory is made for it alone; one that is there is left as it is,
// and its files are given only if it is borte-proxy's alone. A link in its
// place is never followed. Run as root, it is handed to another user.
func TestBorteProxysDirectoryIsMadeItsAlone(t *testing.T) {
	const name = "borte.example.org"
	chain, key, _ := pagestest.Issue(t, "*."+name)
	uid, gid := uint32(os.Getuid()), uint32(os.Getgid()) // #nosec G115 -- Linux IDs fit in uint32.
	if uid == 0 {
		// As root, the directory goes to another user, as to borte-proxy.
		uid, gid = 65534, 65534
	}
	top := t.TempDir()
	dir := filepath.Join(top, "borte-proxy")
	if err := proxyDir(dir, uid, gid); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if st := info.Sys().(*syscall.Stat_t); !info.IsDir() || info.Mode().Perm() != 0o700 || st.Uid != uid || st.Gid != gid {
		t.Fatalf("made %v, owned by %d:%d", info.Mode(), st.Uid, st.Gid)
	}
	if err := giveCertificate(dir, uid, gid, keypair.PlacesFiles, "borte-proxy", chain, key); err != nil {
		t.Fatal(err)
	}
	// Made again, it is left as it is, files and all.
	if err := proxyDir(dir, uid, gid); err != nil {
		t.Fatal(err)
	}
	if _, err := keypair.Read(dir, uid, keypair.PlacesFiles, "*."+name, time.Now()); err != nil {
		t.Fatalf("the directory was not left as it was: %v", err)
	}
	// One others may enter is refused before anything is written.
	open := filepath.Join(top, "open")
	if err := os.Mkdir(open, 0o755); err != nil { // #nosec G301 -- the case under test.
		t.Fatal(err)
	}
	if err := os.Chmod(open, 0o755); err != nil { // #nosec G302 -- past the umask.
		t.Fatal(err)
	}
	if err := proxyDir(open, uid, gid); err != nil {
		t.Fatal(err)
	}
	if err := giveCertificate(open, uid, gid, keypair.PlacesFiles, "borte-proxy", chain, key); err == nil {
		t.Fatal("a directory others may enter was written to")
	}
	if entries, _ := os.ReadDir(open); len(entries) != 0 {
		t.Fatalf("wrote %v", entries)
	}
	// A link in the directory's place is not followed.
	target := filepath.Join(top, "elsewhere")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(top, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := proxyDir(link, uid, gid); err != nil {
		t.Fatal(err)
	}
	if err := giveCertificate(link, uid, gid, keypair.PlacesFiles, "borte-proxy", chain, key); err == nil {
		t.Fatal("the files were given through a link")
	}
	if entries, _ := os.ReadDir(target); len(entries) != 0 {
		t.Fatalf("wrote through the link: %v", entries)
	}
	// An ID an int could not hold everywhere is refused before the
	// directory is made.
	past := filepath.Join(top, "past")
	if err := proxyDir(past, math.MaxInt32+1, gid); !errors.Is(err, privfile.ErrID) {
		t.Fatalf("a user past 2^31: %v", err)
	}
	if _, err := os.Lstat(past); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("a directory was made for a user past 2^31")
	}
	// A directory that cannot be made says so.
	if err := proxyDir(filepath.Join(top, "none", "borte-proxy"), uid, gid); err == nil || !strings.Contains(err.Error(), "making borte-proxy's directory") {
		t.Fatalf("under a missing parent: %v", err)
	}
}

// TestRootsOwnWildcardSaysWhereThingsStand: root's command gives a
// wildcard for *.NAME to borte-proxy once borted has noted it, asks a
// running borte-proxy to read it, and prints what root reads, as drawn in
// design/web-gate-own.html. The pages' certificate is refused before
// borted is asked anything.
func TestRootsOwnWildcardSaysWhereThingsStand(t *testing.T) {
	const name = "borte.example.org"
	chain, key, _ := pagestest.Issue(t, "*."+name)
	chainPath, keyPath := given(t, "wildcard.crt", chain), given(t, "wildcard.key", key)
	uid, gid := uint32(os.Getuid()), uint32(os.Getgid()) // #nosec G115 -- Linux IDs fit in uint32.
	for _, running := range []bool{false, true} {
		dir := filepath.Join(t.TempDir(), "borte-proxy")
		var asked, ran []string
		ask := func(req rootwire.Request) (rootwire.Reply, error) {
			asked = append(asked, string(req.Verb))
			return rootwire.Reply{OK: true}, nil
		}
		systemctl := func(args ...string) error {
			ran = append(ran, strings.Join(args, " "))
			if args[0] == "is-active" && !running {
				return errors.New("inactive")
			}
			return nil
		}
		var out bytes.Buffer
		if err := placesOwn(name, chainPath, keyPath, dir, uid, gid, ask, systemctl, time.Now(), &out); err != nil {
			t.Fatal(err)
		}
		cert, err := keypair.Read(dir, uid, keypair.PlacesFiles, "*."+name, time.Now())
		if err != nil {
			t.Fatalf("borte-proxy would not take what was placed: %v", err)
		}
		sum := sha256.Sum256(cert.Leaf.Raw)
		serves, reloads := "borte-proxy serves it once it runs.", []string{"is-active --quiet borte-proxy.service"}
		if running {
			serves, reloads = "borte-proxy serves it from now on.", append(reloads, "try-reload-or-restart borte-proxy.service")
		}
		want := "The web places' certificate for *.borte.example.org is in place.\n\n" +
			"  Valid until   " + cert.Leaf.NotAfter.UTC().Format("2 January 2006, 15:04 UTC") + "\n" +
			"  SHA-256       " + fingerprint(sum[:]) + "\n\n" +
			serves + " It keeps its own copy of the key, so the file you gave can be deleted.\n" +
			"Borte gets no certificate for the web places from Let's Encrypt now, so none replaces yours: give a new one before this one ends.\n" +
			"These pages' certificate stays as it is.\n" +
			"To have Let's Encrypt's again: borte certificate --lets-encrypt\n"
		if out.String() != want {
			t.Errorf("running %v, root read:\n%s\nwant:\n%s", running, out.String(), want)
		}
		if !slices.Equal(asked, []string{"certificate-places-own"}) || !slices.Equal(ran, reloads) {
			t.Errorf("running %v: asked %q, ran %q", running, asked, ran)
		}
	}
	// The pages' certificate is no wildcard: nothing is asked or made.
	pagesChain, pagesKey, _ := pagestest.Issue(t, name)
	dir := filepath.Join(t.TempDir(), "borte-proxy")
	err := placesOwn(name, given(t, "p.crt", pagesChain), given(t, "p.key", pagesKey), dir, uid, gid,
		func(rootwire.Request) (rootwire.Reply, error) {
			t.Fatal("borted was asked")
			return rootwire.Reply{}, nil
		},
		func(...string) error { t.Fatal("systemctl ran"); return nil }, time.Now(), io.Discard)
	if !errors.Is(err, keypair.ErrCertificate) {
		t.Fatalf("the pages' certificate: %v", err)
	}
	if _, err := os.Lstat(dir); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("borte-proxy's directory was made for a certificate that was refused")
	}
}

// TestRootsOwnWildcardIsGivenOnlyOnceNoOrderCanReplaceIt: root's own
// wildcard is given only after borted has noted it, so no order for the
// web places replaces it; then borte-proxy is asked to read it. A step
// that fails stops every step after it, and says where things stand.
func TestRootsOwnWildcardIsGivenOnlyOnceNoOrderCanReplaceIt(t *testing.T) {
	steps := []string{"borted certificate-places-own", "give", "reload"}
	says := []string{"nothing was changed", "borte certificate --lets-encrypt", "systemctl restart borte-proxy"}
	for failing := -1; failing < len(steps); failing++ {
		var ran []string
		step := func(what string) error {
			ran = append(ran, what)
			if failing >= 0 && what == steps[failing] {
				return errors.New("no")
			}
			return nil
		}
		err := placeOwnWildcard(func(req rootwire.Request) (rootwire.Reply, error) {
			if err := step("borted " + string(req.Verb)); err != nil {
				return rootwire.Reply{}, err
			}
			return rootwire.Reply{OK: true}, nil
		}, func() error { return step("give") }, func() error { return step("reload") })
		want := steps
		if failing >= 0 {
			want = steps[:failing+1]
		}
		if !slices.Equal(ran, want) || (err == nil) != (failing < 0) {
			t.Errorf("with step %d failing: ran %q, %v", failing, ran, err)
		}
		if failing >= 0 && (err == nil || !strings.Contains(err.Error(), says[failing])) {
			t.Errorf("with step %d failing, it says %v", failing, err)
		}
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
