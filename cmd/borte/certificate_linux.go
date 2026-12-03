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
	"github.com/denyfirst/borte/internal/pages"
	"github.com/denyfirst/borte/internal/privfile"
)

// runCertificate puts the pages' certificate in place and has borted read
// it again.
func runCertificate(c command, stdout io.Writer) error {
	s, err := loadSettings()
	if err != nil {
		return err
	}
	uid, gid, err := lookupUser("borted")
	if err != nil {
		return err
	}
	leaf, err := placeCertificate(install.BortedDir, uid, gid, s.Name, c.chain, c.key, time.Now())
	if err != nil {
		return err
	}
	systemctl, err := program("systemctl")
	if err != nil {
		return err
	}
	if err := run(systemctl, "reload", install.BortedUnit); err != nil {
		return fmt.Errorf("the certificate is in place, but borted was not asked to read it: %w\nborted reads it when it starts: systemctl restart borted", err)
	}
	sum := sha256.Sum256(leaf.Raw)
	fmt.Fprintf(stdout, "The pages' certificate for %s is in place.\n\n", s.Name)
	fmt.Fprintf(stdout, "  Valid until   %s\n", leaf.NotAfter.UTC().Format("2 January 2006, 15:04 UTC"))
	fmt.Fprintf(stdout, "  SHA-256       %s\n\n", fingerprint(sum[:]))
	fmt.Fprintln(stdout, "borted serves it from now on. It keeps its own copy of the key, so the file you gave can be deleted.")
	return nil
}

// placeCertificate reads the two files root named and holds them to
// exactly the rules borted holds them to, for the name chosen at install,
// so what this takes borted takes too. Only then are they handed to
// borted's user in borted's own directory: the key first, then the chain.
// borted reads them only when asked, once both are there.
func placeCertificate(dir string, uid, gid uint32, name, chainPath, keyPath string, now time.Time) (*x509.Certificate, error) {
	chain, err := readGiven(chainPath)
	if err != nil {
		return nil, fmt.Errorf("--chain %s: %w", chainPath, err)
	}
	key, err := readGiven(keyPath)
	if err != nil {
		return nil, fmt.Errorf("--key %s: %w", keyPath, err)
	}
	cert, err := pages.ParseCertificate(chain, key, name, now)
	if err != nil {
		return nil, fmt.Errorf("nothing was changed: %w", err)
	}
	for _, f := range []struct {
		name string
		data []byte
	}{{pages.KeyFile, key}, {pages.CertFile, chain}} {
		if err := privfile.Give(dir, f.name, uid, gid, f.data); err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return nil, fmt.Errorf("borted's directory %s is missing: has borted started? See: systemctl status borted", dir)
			}
			return nil, fmt.Errorf("writing %s for borted: %w", f.name, err)
		}
	}
	return cert.Leaf, nil
}

// readGiven reads a file root named: a regular file of at most
// pages.MaxCertFile bytes. It is opened without waiting, so a pipe cannot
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
	data, err := io.ReadAll(io.LimitReader(f, pages.MaxCertFile+1))
	if err != nil {
		return nil, err
	}
	if len(data) > pages.MaxCertFile {
		return nil, fmt.Errorf("it is larger than %d KiB, more than a certificate and its chain", pages.MaxCertFile>>10)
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
