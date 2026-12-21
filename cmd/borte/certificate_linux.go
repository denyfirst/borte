//go:build linux

package main

import (
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"
	"syscall"
	"time"

	"github.com/denyfirst/borte/internal/install"
	"github.com/denyfirst/borte/internal/keypair"
	"github.com/denyfirst/borte/internal/privfile"
	"github.com/denyfirst/borte/internal/rootwire"
)

// runCertificate gives the pages their certificate: from Let's Encrypt, or
// root's own. Root's own is put in place only once borte-certd is stopped
// and off and borted has forgotten root's yes to the CA's agreement, so no
// order replaces it behind root's back. Then borted reads it again.
func runCertificate(c command, stdout io.Writer) error {
	if c.letsEncrypt {
		return runLetsEncrypt(c, stdout)
	}
	if c.places {
		return runPlacesOwn(c, stdout)
	}
	s, err := loadSettings()
	if err != nil {
		return err
	}
	uid, gid, err := lookupUser("borted")
	if err != nil {
		return err
	}
	chain, key, leaf, err := readCertificate(s.Name, c.chain, c.key, time.Now())
	if err != nil {
		return err
	}
	systemctl, err := program("systemctl")
	if err != nil {
		return err
	}
	if err := placeOwn(func(args ...string) error { return run(systemctl, args...) }, askRoot, func() error {
		return giveCertificate(install.BortedDir, uid, gid, keypair.PagesFiles, "borted", chain, key)
	}); err != nil {
		return err
	}
	sum := sha256.Sum256(leaf.Raw)
	fmt.Fprintf(stdout, "The pages' certificate for %s is in place.\n\n", s.Name)
	fmt.Fprintf(stdout, "  Valid until   %s\n", leaf.NotAfter.UTC().Format("2 January 2006, 15:04 UTC"))
	fmt.Fprintf(stdout, "  SHA-256       %s\n\n", fingerprint(sum[:]))
	fmt.Fprintln(stdout, "borted serves it from now on. It keeps its own copy of the key, so the file you gave can be deleted.")
	fmt.Fprintln(stdout, "Borte gets no certificate from Let's Encrypt now, so none replaces yours: give a new one before this one ends.")
	fmt.Fprintln(stdout, "To have Let's Encrypt's again: borte certificate --lets-encrypt")
	return nil
}

// placeOwn puts root's own certificate where no order can replace it.
// borte-certd's sockets go off, so no new connection reaches it, and
// borte-certd stops, so an order running ends with it. Then borted forgets
// root's yes, so no order starts again. Only then is the certificate given
// and borted asked to read it. No step runs after one that fails.
func placeOwn(systemctl func(args ...string) error, ask func(rootwire.Request) (rootwire.Reply, error), give func() error) error {
	if err := systemctl(append([]string{"disable", "--now"}, install.CertdSockets...)...); err != nil {
		return fmt.Errorf("borte-certd was not turned off, so nothing was changed: %w", err)
	}
	if err := systemctl("stop", install.CertdUnit); err != nil {
		return fmt.Errorf("borte-certd did not stop, so nothing else was changed: %w", err)
	}
	if _, err := ask(rootwire.Request{Verb: rootwire.CertForget}); err != nil {
		return fmt.Errorf("borte-certd is stopped and off, but borted did not forget your yes to Let's Encrypt, so the certificate was not put in place: %w", err)
	}
	if err := give(); err != nil {
		return err
	}
	if err := systemctl("reload", install.BortedUnit); err != nil {
		return fmt.Errorf("the certificate is in place, but borted was not asked to read it: %w\nborted reads it when it starts: systemctl restart borted", err)
	}
	return nil
}

// runPlacesOwn gives the web places a wildcard of root's own. borted first
// notes it, once no order for theirs runs, so none replaces it; the pages'
// certificate is renewed as before. Then borte-proxy gets the files, and
// reads them now if it runs, or when it starts.
func runPlacesOwn(c command, stdout io.Writer) error {
	s, err := loadSettings()
	if err != nil {
		return err
	}
	uid, gid, err := lookupUser("borte-proxy")
	if err != nil {
		return err
	}
	systemctl, err := program("systemctl")
	if err != nil {
		return err
	}
	return placesOwn(s.Name, c.chain, c.key, install.ProxyDir, uid, gid, askRoot,
		func(args ...string) error { return run(systemctl, args...) }, time.Now(), stdout)
}

// placesOwn is runPlacesOwn past what it looks up: the wildcard for
// *.name, from the two files root named, goes to borte-proxy's user in dir
// once borted has noted it, and root reads where things stand.
func placesOwn(name, chainPath, keyPath, dir string, uid, gid uint32, ask func(rootwire.Request) (rootwire.Reply, error),
	systemctl func(args ...string) error, now time.Time, stdout io.Writer) error {
	wildcard := "*." + name
	chain, key, leaf, err := readCertificate(wildcard, chainPath, keyPath, now)
	if err != nil {
		return err
	}
	serving := false
	if err := placeOwnWildcard(ask, func() error {
		if err := proxyDir(dir, uid, gid); err != nil {
			return err
		}
		return giveCertificate(dir, uid, gid, keypair.PlacesFiles, "borte-proxy", chain, key)
	}, func() error {
		// borte-proxy reads its files when it starts; only a running one
		// is asked to read them again.
		if systemctl("is-active", "--quiet", install.ProxyUnit) != nil {
			return nil
		}
		serving = true
		return systemctl("try-reload-or-restart", install.ProxyUnit)
	}); err != nil {
		return err
	}
	sum := sha256.Sum256(leaf.Raw)
	fmt.Fprintf(stdout, "The web places' certificate for %s is in place.\n\n", wildcard)
	fmt.Fprintf(stdout, "  Valid until   %s\n", leaf.NotAfter.UTC().Format("2 January 2006, 15:04 UTC"))
	fmt.Fprintf(stdout, "  SHA-256       %s\n\n", fingerprint(sum[:]))
	if serving {
		fmt.Fprintln(stdout, "borte-proxy serves it from now on. It keeps its own copy of the key, so the file you gave can be deleted.")
	} else {
		fmt.Fprintln(stdout, "borte-proxy serves it once it runs. It keeps its own copy of the key, so the file you gave can be deleted.")
	}
	fmt.Fprintln(stdout, "Borte gets no certificate for the web places from Let's Encrypt now, so none replaces yours: give a new one before this one ends.")
	fmt.Fprintln(stdout, "These pages' certificate stays as it is.")
	fmt.Fprintln(stdout, "To have Let's Encrypt's again: borte certificate --lets-encrypt")
	return nil
}

// placeOwnWildcard puts root's own wildcard where no order can replace it.
// borted first notes it, once no order for the web places runs and while
// none can start, and then orders none for them. Only then is the wildcard
// given and borte-proxy asked to read it. No step runs after one that
// fails.
func placeOwnWildcard(ask func(rootwire.Request) (rootwire.Reply, error), give, reload func() error) error {
	if _, err := ask(rootwire.Request{Verb: rootwire.CertPlacesOwn}); err != nil {
		return fmt.Errorf("borted did not note that the web places get a certificate of yours, so nothing was changed: %w", err)
	}
	if err := give(); err != nil {
		return fmt.Errorf("no certificate for the web places comes from Let's Encrypt now, but yours was not put in place: %w\nGive it again, or have Let's Encrypt's again: borte certificate --lets-encrypt", err)
	}
	if err := reload(); err != nil {
		return fmt.Errorf("the certificate is in place, but borte-proxy was not asked to read it: %w\nborte-proxy reads it when it starts: systemctl restart borte-proxy", err)
	}
	return nil
}

// proxyDir makes borte-proxy's directory, its alone, when it is not there
// yet, as before borte-proxy has first run; its unit keeps it from then on.
// One that is there is held to privfile's rules when the files are given.
func proxyDir(dir string, owner, group uint32) error {
	uid, gid, err := privfile.IDs(owner, group)
	if err != nil {
		return fmt.Errorf("handing borte-proxy its directory %s: %w", dir, err)
	}
	err = os.Mkdir(dir, 0o700)
	if errors.Is(err, fs.ErrExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("making borte-proxy's directory %s: %w", dir, err)
	}
	if err := os.Lchown(dir, uid, gid); err != nil {
		_ = os.Remove(dir)
		return fmt.Errorf("handing borte-proxy its directory %s: %w", dir, err)
	}
	return nil
}

// placeCertificate reads the two files root named and checks them as
// borted would, then hands them to borted's user in dir.
func placeCertificate(dir string, uid, gid uint32, name, chainPath, keyPath string, now time.Time) (*x509.Certificate, error) {
	chain, key, leaf, err := readCertificate(name, chainPath, keyPath, now)
	if err != nil {
		return nil, err
	}
	if err := giveCertificate(dir, uid, gid, keypair.PagesFiles, "borted", chain, key); err != nil {
		return nil, err
	}
	return leaf, nil
}

// readCertificate reads the two files root named and holds them to
// exactly the rules borted holds them to, for the name chosen at install,
// so what this takes borted takes too. Nothing is changed.
func readCertificate(name, chainPath, keyPath string, now time.Time) (chain, key []byte, leaf *x509.Certificate, err error) {
	if chain, err = readGiven(chainPath); err != nil {
		return nil, nil, nil, fmt.Errorf("--chain %s: %w", chainPath, err)
	}
	if key, err = readGiven(keyPath); err != nil {
		return nil, nil, nil, fmt.Errorf("--key %s: %w", keyPath, err)
	}
	cert, err := keypair.ParseCertificate(chain, key, name, now)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("nothing was changed: %w", err)
	}
	return chain, key, cert.Leaf, nil
}

// giveCertificate hands the chain and key to holder's user in holder's own
// directory, as files names them: the key first, then the chain. The
// holder reads them only when asked, once both are there.
func giveCertificate(dir string, uid, gid uint32, files keypair.Files, holder string, chain, key []byte) error {
	for _, f := range []struct {
		name string
		data []byte
	}{{files.Key, key}, {files.Cert, chain}} {
		if err := privfile.Give(dir, f.name, uid, gid, f.data); err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return fmt.Errorf("%s's directory %s is missing: has %s started? See: systemctl status %s", holder, dir, holder, holder)
			}
			return fmt.Errorf("writing %s for %s: %w", f.name, holder, err)
		}
	}
	return nil
}

// readGiven reads a file root named: a regular file of at most
// keypair.MaxFile bytes. It is opened without waiting, so a pipe cannot
// hold the command.
func readGiven(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0) // #nosec G304 -- root names its own file.
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("it is not a regular file")
	}
	data, err := io.ReadAll(io.LimitReader(f, keypair.MaxFile+1))
	if err != nil {
		return nil, err
	}
	if len(data) > keypair.MaxFile {
		return nil, fmt.Errorf("it is larger than %d KiB, more than a certificate and its chain", keypair.MaxFile>>10)
	}
	return data, nil
}

// fingerprint writes a SHA-256 sum as browsers show it: pairs of capital
// hex digits joined by colons.
func fingerprint(sum []byte) string {
	pairs := make([]string, len(sum))
	for i, b := range sum {
		pairs[i] = fmt.Sprintf("%02X", b)
	}
	return strings.Join(pairs, ":")
}
