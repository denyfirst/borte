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
		return giveCertificate(install.BortedDir, uid, gid, chain, key)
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

// placeCertificate reads the two files root named and checks them as
// borted would, then hands them to borted's user in dir.
func placeCertificate(dir string, uid, gid uint32, name, chainPath, keyPath string, now time.Time) (*x509.Certificate, error) {
	chain, key, leaf, err := readCertificate(name, chainPath, keyPath, now)
	if err != nil {
		return nil, err
	}
	if err := giveCertificate(dir, uid, gid, chain, key); err != nil {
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

// giveCertificate hands the chain and key to borted's user in borted's own
// directory: the key first, then the chain. borted reads them only when
// asked, once both are there.
func giveCertificate(dir string, uid, gid uint32, chain, key []byte) error {
	for _, f := range []struct {
		name string
		data []byte
	}{{keypair.PagesFiles.Key, key}, {keypair.PagesFiles.Cert, chain}} {
		if err := privfile.Give(dir, f.name, uid, gid, f.data); err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return fmt.Errorf("borted's directory %s is missing: has borted started? See: systemctl status borted", dir)
			}
			return fmt.Errorf("writing %s for borted: %w", f.name, err)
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
