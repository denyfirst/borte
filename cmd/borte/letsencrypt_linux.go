//go:build linux

package main

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/denyfirst/borte/internal/desec"
	"github.com/denyfirst/borte/internal/install"
	"github.com/denyfirst/borte/internal/issuer"
	"github.com/denyfirst/borte/internal/renew"
	"github.com/denyfirst/borte/internal/rootwire"
)

// How long root's terminal waits for borted while it reads the CA's
// agreement, and while it orders: borted bounds both itself, a little
// sooner.
const (
	termsFor = 3 * time.Minute
	orderFor = 33 * time.Minute
)

// errStopped is root pressing Ctrl+C while an order runs.
var errStopped = errors.New("stopped")

// runLetsEncrypt gets the pages' certificate from Let's Encrypt
// ([ADR 0009]): root reads what borte-certd will reach and the CA's
// subscriber agreement, says yes, and types a deSEC token with no echo.
// The token goes to systemd-creds alone; borted keeps root's yes and
// orders at once, and root follows each stage until the pages serve the
// certificate. Nothing is ordered without root's yes.
//
// [ADR 0009]: https://github.com/denyfirst/borte/blob/main/docs/adr/0009-borte-certd.md
func runLetsEncrypt(c command, stdout io.Writer) error {
	s, err := loadSettings()
	if err != nil {
		return err
	}
	if _, err := unix.IoctlGetTermios(int(os.Stdin.Fd()), unix.TCGETS); err != nil { // #nosec G115 -- a file descriptor fits in int.
		return errors.New("run it in a terminal: you read and accept Let's Encrypt's agreement, and type the DNS token, here")
	}
	systemctl, err := program("systemctl")
	if err != nil {
		return err
	}
	creds, err := program("systemd-creds")
	if err != nil {
		return err
	}

	// Which CA borte-certd orders from, and its socket on: a certificate
	// of root's own turned it off.
	want := install.LetsEncrypt
	if c.staging {
		want = install.LetsEncryptStaging
	}
	changed, err := chooseCA("/", c.staging)
	if err != nil {
		return fmt.Errorf("choosing the CA: %w", err)
	}
	if changed {
		if err := run(systemctl, "daemon-reload"); err != nil {
			return err
		}
	}
	if err := run(systemctl, "enable", "--now", install.CertdSocketUnit); err != nil {
		return err
	}
	if changed {
		if err := run(systemctl, "try-restart", install.CertdUnit); err != nil {
			return err
		}
	}

	in := newConsole()
	defer in.close()
	sayReach(stdout, s.Name, want)
	fmt.Fprintf(stdout, "Reading %s's subscriber agreement…\n", renew.CAName(want))
	terms, err := askRootFor(install.RootSocket, rootwire.Request{Verb: rootwire.CertTerms}, termsFor, in.stop, nil)
	if err != nil {
		return fmt.Errorf("the agreement could not be read: %w", err)
	}
	if err := sameCA(stdout, terms.Directory, want); err != nil {
		return err
	}
	ca := renew.CAName(terms.Directory)
	fmt.Fprintf(stdout, "\n%s's subscriber agreement:\n\n  %s\n\n", ca, terms.Terms)
	fmt.Fprintf(stdout, "Read it. Type yes to accept it, so Borte may get certificates from %s for you: ", ca)
	answer, w := in.line(typeFor)
	if w != waitScanned {
		return stopped(w)
	}
	if strings.TrimSpace(answer) != "yes" {
		return errors.New("you did not type yes: nothing changed, and no certificate is ordered")
	}

	_, err = os.Lstat(install.TokenPath)
	given, err := takeToken(stdout, in, s.Name, err == nil)
	if err != nil {
		return err
	}
	if given != nil {
		err := keepToken(creds, given)
		clear(given)
		if err != nil {
			return err
		}
		// borte-certd reads the token when it starts.
		if err := run(systemctl, "try-restart", install.CertdUnit); err != nil {
			return fmt.Errorf("the token is kept, but borte-certd did not start again to read it: %w", err)
		}
	}

	fmt.Fprintf(stdout, "\nGetting the certificate for %s from %s:\n", s.Name, ca)
	req := rootwire.Request{Verb: rootwire.CertOrder, Terms: terms.Terms}
	done, err := askRootFor(install.RootSocket, req, orderFor, in.stop, func(st issuer.Stage) {
		fmt.Fprintf(stdout, "  %s…\n", st)
	})
	switch {
	case errors.Is(err, errStopped):
		return errors.New("stopped: borte-certd removes the challenge record it wrote. Your yes is kept, so Borte tries again on its own." +
			"\nTo stop that, give the pages a certificate of your own: borte certificate --chain FILE --key FILE")
	case err != nil:
		return fmt.Errorf("no certificate yet: %w\nTo try again now, also with a new token: borte certificate --lets-encrypt", err)
	}
	fmt.Fprintf(stdout, "\nThe pages serve their certificate from %s.\n\n", ca)
	fmt.Fprintf(stdout, "  Valid until   %s\n", time.Unix(done.Until, 0).UTC().Format("2 January 2006, 15:04 UTC"))
	fmt.Fprintf(stdout, "  SHA-256       %s\n\n", fingerprint(done.SHA256))
	if terms.Directory == install.LetsEncryptStaging {
		fmt.Fprintln(stdout, "It comes from Let's Encrypt's staging service, so browsers do not trust it. Once the DNS step works, get one they do:\n    borte certificate --lets-encrypt")
		return nil
	}
	fmt.Fprintln(stdout, "Borte renews it on its own before it ends, when the CA suggests.")
	return nil
}

// sayReach tells root what borte-certd reaches, and that it reaches
// nothing inside.
func sayReach(w io.Writer, name, directory string) {
	ca := "acme-v02.api.letsencrypt.org"
	if u, err := url.Parse(directory); err == nil {
		ca = u.Host
	}
	api := "desec.io"
	if u, err := url.Parse(desec.Endpoint); err == nil {
		api = u.Host
	}
	fmt.Fprintf(w, "borte-certd gets the pages' certificate for %s from %s, and renews it.\n", name, renew.CAName(directory))
	fmt.Fprintf(w, "It reaches these, and nothing else:\n\n")
	fmt.Fprintf(w, "  %-28s %s, on port 443\n", renew.CAName(directory), ca)
	fmt.Fprintf(w, "  %-28s %s, on port 443\n", "deSEC", api)
	fmt.Fprintf(w, "  %-28s on port 53, to see the challenge record there\n", "the zone's name servers")
	fmt.Fprintf(w, "  %-28s to find them\n\n", "this host's resolvers")
	fmt.Fprintf(w, "It reaches no network inside and no device: systemd and the gate's firewall each keep it out.\n\n")
}

// sameCA checks that borte-certd orders from the CA root chose. One that
// is neither of Let's Encrypt's was set in its unit by root, as the lab
// does, and is named.
func sameCA(w io.Writer, got, want string) error {
	switch got {
	case want:
		return nil
	case install.LetsEncrypt, install.LetsEncryptStaging:
		return fmt.Errorf("borte-certd orders from %s, not %s: see systemctl cat %s", renew.CAName(got), renew.CAName(want), install.CertdUnit)
	}
	fmt.Fprintf(w, "borte-certd orders from %s, as its unit says.\n", renew.CAName(got))
	return nil
}

// chooseCA writes the staging drop-in under top when staging, and removes
// it when not. It reports whether that changed anything.
func chooseCA(top string, staging bool) (bool, error) {
	path := filepath.Join(top, filepath.FromSlash(install.StagingDropIn))
	have, err := os.ReadFile(path) // #nosec G304 -- a fixed path under root's own unit directory.
	switch {
	case err != nil && !errors.Is(err, fs.ErrNotExist):
		return false, err
	case err != nil && !staging:
		return false, nil
	case err == nil && staging && string(have) == install.Staging():
		return false, nil
	case !staging:
		return true, os.Remove(path)
	}
	ids := install.IDs{Users: map[string]uint32{"root": 0}, Groups: map[string]uint32{"root": 0}}
	return true, install.Write(top, []install.File{{Path: install.StagingDropIn, Owner: "root", Group: "root", Mode: 0o644, Content: install.Staging()}}, ids)
}

// takeToken tells root how to make the narrow deSEC token and reads it
// with the terminal's echo off. With a token kept already, Enter keeps it,
// and takeToken returns nil.
func takeToken(w io.Writer, in *console, name string, kept bool) ([]byte, error) {
	fmt.Fprintf(w, "\nborte-certd proves the name with one DNS record, which it writes at deSEC and removes again:\n\n")
	fmt.Fprintf(w, "  _acme-challenge.%s  TXT\n\n", name)
	fmt.Fprintf(w, "Make a deSEC token that can write that record and nothing else. In deSEC's token\n")
	fmt.Fprintf(w, "management, give it the default policy, which may not write, and one more for that\n")
	fmt.Fprintf(w, "name and type TXT, which may; leave \"can manage tokens\" off. You may also limit it\n")
	fmt.Fprintf(w, "to this gate's own address.\n\n")
	fmt.Fprintf(w, "Is the name's zone not at deSEC? Add this record there once, and make the token for\n")
	fmt.Fprintf(w, "the name it points to, in a zone of yours at deSEC:\n\n")
	fmt.Fprintf(w, "  _acme-challenge.%s  CNAME  a name in your zone at deSEC\n\n", name)
	for range codeTries {
		if kept {
			fmt.Fprint(w, "A token was given before. Type a new one, or press Enter to keep it (not shown as you type): ")
		} else {
			fmt.Fprint(w, "deSEC token (not shown as you type): ")
		}
		line, got, err := secretLine(in, typeFor)
		if err != nil {
			return nil, err
		}
		if got != waitScanned {
			return nil, stopped(got)
		}
		switch {
		case line == "" && kept:
			return nil, nil
		case desec.ValidToken(line):
			return []byte(line), nil
		}
		fmt.Fprintln(w, "That is not a deSEC token: one is a line of letters and digits, with no spaces.")
	}
	return nil, errors.New("no token was taken: nothing changed")
}

// secretLine reads one line with the terminal's echo off, and turns it
// back on whatever happens. Lines and Ctrl+C still work.
func secretLine(in *console, d time.Duration) (string, waited, error) {
	fd := int(os.Stdin.Fd()) // #nosec G115 -- a file descriptor fits in int.
	was, err := unix.IoctlGetTermios(fd, unix.TCGETS)
	if err != nil {
		return "", waitCancelled, errors.New("the terminal's echo cannot be turned off, so the token is not read")
	}
	quiet := *was
	quiet.Lflag &^= unix.ECHO
	quiet.Lflag |= unix.ICANON | unix.ISIG | unix.ECHONL
	if err := unix.IoctlSetTermios(fd, unix.TCSETS, &quiet); err != nil {
		return "", waitCancelled, errors.New("the terminal's echo cannot be turned off, so the token is not read")
	}
	defer func() { _ = unix.IoctlSetTermios(fd, unix.TCSETS, was) }()
	line, w := in.line(d)
	return line, w, nil
}

// keepToken has systemd encrypt the token for borte-certd alone, and keeps
// it where borte-certd's unit loads it by name.
func keepToken(creds string, token []byte) error {
	sealed, err := encrypt(creds, install.TokenCredential, token, "the deSEC token")
	if err != nil {
		return err
	}
	if err := credentialDir(); err != nil {
		return err
	}
	ids := install.IDs{Users: map[string]uint32{"root": 0}, Groups: map[string]uint32{"root": 0}}
	return install.Write("/", []install.File{{Path: install.TokenPath, Owner: "root", Group: "root", Mode: 0o600, Content: sealed}}, ids)
}
