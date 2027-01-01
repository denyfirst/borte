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

// browseFor is how long root's terminal waits for what they do in a browser:
// someone new to deSEC makes an account there first.
const browseFor = 45 * time.Minute

// How long root's terminal waits for borted while it reads the CA's
// agreement, and while it orders: borted bounds both itself, a little
// sooner.
const (
	termsFor  = 3 * time.Minute
	orderFor  = 33 * time.Minute
	recordFor = 6 * time.Minute
)

// errStopped is root pressing Ctrl+C while an order runs.
var errStopped = errors.New("stopped")

// runLetsEncrypt gets the pages' certificate from Let's Encrypt, in four steps
// ([ADR 0021]).
//
// [ADR 0021]: https://github.com/denyfirst/borte/blob/main/docs/adr/0021-the-certificate-step.md
func runLetsEncrypt(c command, stdout io.Writer) error {
	s, err := loadSettings()
	if err != nil {
		return err
	}
	if _, err := unix.IoctlGetTermios(int(os.Stdin.Fd()), unix.TCGETS); err != nil { // #nosec G115 -- a file descriptor fits in int.
		return errors.New("run it in a terminal: you read and accept Let's Encrypt's agreement, and paste the DNS token, here")
	}
	in := newConsole()
	defer in.close()
	return letsEncrypt(stdout, in, s, c.staging, "an admin's device")
}

// letsEncrypt has Borte look at the DNS, root read the CA's agreement and make
// a token or write the record by hand, and borted order the certificate, which
// root follows until the pages serve it. The token is kept once deSEC says that
// it is as narrow as it has to be, and goes to systemd-creds alone. Nothing is
// ordered without root's yes, and until root's order goes to borted, or the
// question for the record, nothing stays changed but such a token: leaving
// before puts borte-certd's CA and socket back as they were. device is where
// the pages can be opened.
func letsEncrypt(stdout io.Writer, in *console, s install.Settings, staging bool, device string) (err error) {
	systemctl, err := program("systemctl")
	if err != nil {
		return err
	}
	creds, err := program("systemd-creds")
	if err != nil {
		return err
	}
	unit, err := output(time.Minute, systemctl, "show", "--property=ExecStart", "--value", install.CertdUnit)
	if err != nil {
		return err
	}

	// Which CA borte-certd orders from, and its socket on: a certificate
	// of root's own turned it off. Both go back as they were unless root's
	// order goes to borted.
	want := install.LetsEncrypt
	if staging {
		want = install.LetsEncryptStaging
	}
	back, err := turnCA("/", staging, func(args ...string) error { return run(systemctl, args...) })
	if err != nil {
		return err
	}
	ordered := false
	defer func() {
		if ordered {
			return
		}
		if e := back(); e != nil {
			err = fmt.Errorf("%w\nborte-certd's CA and socket could not all be put back as they were: %w", err, e)
		}
	}()

	fmt.Fprint(stdout, "\n"+painted(stdout, faint, "Asking "+renew.CAName(want)+" and your DNS…")+"\n")
	terms, err := askRootFor(install.RootSocket, rootwire.Request{Verb: rootwire.CertTerms}, termsFor, in.stop, nil)
	switch {
	case errors.Is(err, errStopped):
		return errCancelled
	case err != nil:
		return fmt.Errorf("%s's agreement could not be read: %w", renew.CAName(want), err)
	}
	if err := sameCA(stdout, terms.Directory, want); err != nil {
		return err
	}
	ca := renew.CAName(terms.Directory)

	asks := certdAsks(unit)
	if len(asks.Resolvers) == 0 {
		if asks.Resolvers, err = hostResolvers(); err != nil {
			return err
		}
	}
	g := &certGuide{w: stdout, name: s.Name, account: accountAt(terms.Directory, terms.Account), hand: terms.ByHand,
		ask: func(q outsideAsked) (outsideAnswer, error) {
			q.Resolvers, q.API, q.Roots = asks.Resolvers, asks.API, asks.Roots
			return askOutside(q, in.stop)
		},
		line: func() (string, error) {
			typed, w := in.line(browseFor)
			if w != waitScanned {
				fmt.Fprintln(stdout)
				return "", stopped(w)
			}
			return typed, nil
		},
		hidden: func(prompt string) (string, error) { return in.hidden(stdout, prompt) },
	}
	step := steps{of: 4}
	title := func(text string) { fmt.Fprint(stdout, "\n"+painted(stdout, strong, step.next()+text)+"\n") }

	title("Your DNS")
	if err := g.dns(); err != nil {
		return err
	}

	title(ca + "'s agreement")
	fmt.Fprint(stdout, indented+painted(stdout, strong, terms.Terms)+"\n"+indented+question(stdout, "Read it. Type yes to accept it:")+" ")
	answer, err := g.line()
	if err != nil {
		return err
	}
	if strings.TrimSpace(answer) != "yes" {
		return errors.New("you did not type yes: nothing changed, and no certificate is ordered")
	}

	places := false // the web places' certificate comes too
	if g.hand {
		title("The record, by hand")
		if places, err = writeByHand(g, in, terms, func() error {
			// borted has root's yes now, so what root chose stays from here.
			ordered = true
			return dropToken(g, "/", func(args ...string) error { return run(systemctl, args...) })
		}); err != nil {
			return err
		}
	} else {
		title("A token that may write that one record, and nothing else")
		if err := takeToken(g, creds, systemctl); err != nil {
			return err
		}
	}

	title("The certificate")
	takes, said := "This takes about seven minutes. "+ca+" looks from several places, so Borte waits until deSEC's copies everywhere have the record.", stageSaid
	if g.hand {
		takes, said = "This takes about five minutes. "+ca+" looks from several places, so Borte waits until copies of the record everywhere are new.", handStageSaid
	}
	fmt.Fprint(stdout, wrapped(indented, takes))
	// borted keeps root's yes as it takes the order, so what root chose
	// stays from here.
	ordered = true
	done, err := askRootFor(install.RootSocket, orderOf(terms, g.hand), orderFor, in.stop, func(st issuer.Stage) {
		if s := said(st); s != "" {
			fmt.Fprint(stdout, indented+painted(stdout, faint, time.Now().Format("15:04")+"   "+s)+"\n")
		}
	})
	switch {
	case errors.Is(err, errStopped) && g.hand:
		return errors.New("stopped: your yes is kept and the record is good still, so Borte goes on with it on its own")
	case errors.Is(err, errStopped):
		return errors.New("stopped: borte-certd removes the challenge record it wrote. Your yes is kept, so Borte tries again on its own." +
			"\nTo stop that, give the pages a certificate of your own: borte certificate --chain FILE --key FILE")
	case err != nil:
		return fmt.Errorf("no certificate yet: %w\nTo try again now: %s", err, getCertificate)
	}
	const have = "The pages have their certificate."
	until := time.Unix(done.Until, 0).UTC().Format("2 January 2006")
	if terms.Directory == install.LetsEncryptStaging {
		fmt.Fprint(stdout, "\n"+wrapped("", have+" It comes from Let's Encrypt's staging service, so browsers do not trust it. The way to it works; now get one they do: "+uncut(getCertificate)))
		return nil
	}
	then := ", and Borte renews it by itself."
	if g.hand {
		then = ". Two weeks before, the gate's page asks for the next record."
	}
	if places {
		then += " The web places' certificate follows in a minute or two."
	}
	fmt.Fprint(stdout, "\n"+strings.Replace(wrapped("", have+" It holds until "+strings.ReplaceAll(until, " ", "\u00a0")+then), have, painted(stdout, good, have), 1))
	fmt.Fprint(stdout, "\n"+wrapped("", "Now open https://"+s.Name+" on "+device+", with the tunnel on. It asks for a code from the authenticator app."))
	return nil
}

// writeByHand has root write the records borted names, and looks for them until
// they are there. kept runs once borted has root's yes to this way. It reports
// whether the web places' record is one of them.
func writeByHand(g *certGuide, in *console, terms rootwire.Reply, kept func() error) (places bool, err error) {
	until := time.Time{} // when the first value is forgotten; zero while none was shown
	err = g.write(func() ([]issuer.Hand, error) {
		r, err := askRootFor(install.RootSocket, rootwire.Request{Verb: rootwire.CertHand, Terms: terms.Terms, Directory: terms.Directory}, recordFor, in.stop, nil)
		if errors.Is(err, errStopped) {
			err = errCancelled
		}
		if err != nil {
			return nil, err
		}
		if until.IsZero() {
			if err := kept(); err != nil {
				return nil, err
			}
		}
		places, until = len(r.Records) > 1, r.Records[0].Until
		return r.Records, nil
	})
	if !until.IsZero() && (errors.Is(err, errCancelled) || errors.Is(err, errTooLong)) {
		return places, handLater(until)
	}
	return places, err
}

// dropToken takes away the deSEC token borte-certd has under top, if it has
// one: with records written by hand the gate keeps no key to anybody's DNS.
func dropToken(g *certGuide, top string, systemctl func(args ...string) error) error {
	switch err := os.Remove(filepath.Join(top, filepath.FromSlash(install.TokenPath))); {
	case errors.Is(err, fs.ErrNotExist):
		return nil
	case err != nil:
		return fmt.Errorf("the deSEC token Borte kept could not be taken away: %w", err)
	}
	g.say(fine, "The deSEC token Borte kept is gone from this server. Delete it at "+tokensPage+" too: it is called "+uncut(tokenName(g.name))+", if you took the name Borte gave.")
	// borte-certd read the token when it started.
	if err := systemctl("try-restart", install.CertdUnit); err != nil {
		return fmt.Errorf("borte-certd did not start again without the token: %w", err)
	}
	return nil
}

// takeToken leaves borte-certd with a token that may write the one record: the
// one it has, or one root makes now.
func takeToken(g *certGuide, creds, systemctl string) error {
	id, token, err := keptToken(creds)
	if err != nil {
		g.say(look, "The token Borte keeps cannot be opened on this server. A new one takes its place.")
	}
	if token != "" {
		if ok, err := g.kept(id, token); err != nil || ok {
			return err
		}
	}
	if id, token, err = g.token(); err != nil {
		return err
	}
	given, err := desec.Credential(id, token)
	if err != nil {
		return err
	}
	defer clear(given)
	if err := keepToken(creds, given); err != nil {
		return err
	}
	g.say(fine, "It may write that one record and nothing else. Borte keeps it, sealed.")
	// borte-certd reads the token when it starts.
	if err := run(systemctl, "try-restart", install.CertdUnit); err != nil {
		return fmt.Errorf("the token is kept, but borte-certd did not start again to read it: %w", err)
	}
	return nil
}

// accountAt is account when it is one at the CA with that directory, and ""
// when it is another CA's, such as the staging service's: at this one
// borte-certd has none yet.
func accountAt(directory, account string) string {
	ca, err := url.Parse(directory)
	if err != nil {
		return ""
	}
	if a, err := url.Parse(account); err != nil || a.Host != ca.Host {
		return ""
	}
	return account
}

// orderOf is root's order under the agreement root read: it names the CA
// that agreement came from, so borted keeps the yes for that CA alone. hand is
// that root writes the records.
func orderOf(read rootwire.Reply, hand bool) rootwire.Request {
	return rootwire.Request{Verb: rootwire.CertOrder, Terms: read.Terms, Directory: read.Directory, Hand: hand}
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

// turnCA points borte-certd at the CA root chose, under top, and turns
// its sockets on, so root can read that CA's agreement. back puts all as
// they were: the staging drop-in as it was, or gone, and the sockets off
// when borted's was off. When turnCA fails, it has put them back itself.
func turnCA(top string, staging bool, systemctl func(args ...string) error) (back func() error, err error) {
	path := filepath.Join(top, filepath.FromSlash(install.StagingDropIn))
	was, err := os.ReadFile(path) // #nosec G304 -- a fixed path under root's own unit directory.
	had := err == nil
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("choosing the CA: %w", err)
	}
	on := systemctl("is-enabled", "--quiet", install.CertdSocketUnit) == nil
	changed, err := chooseCA(top, staging)
	if err != nil {
		// install.Write fails after its rename when the directory will not
		// sync, so the drop-in may have changed all the same. systemd has
		// not read it yet: putting the file back is enough.
		if _, e := putDropIn(top, string(was), had); e != nil {
			err = errors.Join(err, e)
		}
		return nil, fmt.Errorf("choosing the CA: %w", err)
	}
	back = func() error {
		var errs []error
		if !on {
			errs = append(errs, systemctl(append([]string{"disable", "--now"}, install.CertdSockets...)...), systemctl("stop", install.CertdUnit))
		}
		if changed {
			_, err := putDropIn(top, string(was), had)
			errs = append(errs, err, systemctl("daemon-reload"))
			if on {
				errs = append(errs, systemctl("try-restart", install.CertdUnit))
			}
		}
		return errors.Join(errs...)
	}
	enable := append([]string{"enable", "--now"}, install.CertdSockets...)
	steps := [][]string{enable}
	if changed {
		steps = [][]string{{"daemon-reload"}, enable, {"try-restart", install.CertdUnit}}
	}
	for _, step := range steps {
		if err := systemctl(step...); err != nil {
			return nil, errors.Join(err, back())
		}
	}
	return back, nil
}

// chooseCA writes the staging drop-in under top when staging, and removes
// it when not. It reports whether that changed anything.
func chooseCA(top string, staging bool) (bool, error) {
	return putDropIn(top, install.Staging(), staging)
}

// putDropIn makes the staging drop-in under top hold content when there,
// and removes it when not. It reports whether that changed anything. A
// drop-in root wrote without its last line's end gets one: install.Write
// writes only whole lines, and systemd reads the two the same.
func putDropIn(top, content string, there bool) (bool, error) {
	if there && !strings.HasSuffix(content, "\n") {
		content += "\n"
	}
	path := filepath.Join(top, filepath.FromSlash(install.StagingDropIn))
	have, err := os.ReadFile(path) // #nosec G304 -- a fixed path under root's own unit directory.
	switch {
	case err != nil && !errors.Is(err, fs.ErrNotExist):
		return false, err
	case err != nil && !there:
		return false, nil
	case err == nil && there && string(have) == content:
		return false, nil
	case !there:
		return true, os.Remove(path)
	}
	ids := install.IDs{Users: map[string]uint32{"root": 0}, Groups: map[string]uint32{"root": 0}}
	return true, install.Write(top, []install.File{{Path: install.StagingDropIn, Owner: "root", Group: "root", Mode: 0o644, Content: content}}, ids)
}

// secretLine shows prompt once the terminal's echo is off, so nothing typed
// or pasted the moment it appears can show, reads one line, and turns the
// echo back on whatever happens. Lines and Ctrl+C still work.
func secretLine(in *console, w io.Writer, prompt string, d time.Duration) (string, waited, error) {
	fd := int(os.Stdin.Fd()) // #nosec G115 -- a file descriptor fits in int.
	was, err := unix.IoctlGetTermios(fd, unix.TCGETS)
	if err != nil {
		return "", waitCancelled, errors.New("the terminal's echo cannot be turned off, so nothing is read")
	}
	quiet := *was
	quiet.Lflag &^= unix.ECHO
	quiet.Lflag |= unix.ICANON | unix.ISIG | unix.ECHONL
	if err := unix.IoctlSetTermios(fd, unix.TCSETS, &quiet); err != nil {
		return "", waitCancelled, errors.New("the terminal's echo cannot be turned off, so nothing is read")
	}
	defer func() { _ = unix.IoctlSetTermios(fd, unix.TCSETS, was) }()
	fmt.Fprint(w, prompt)
	line, got := in.line(d)
	return line, got, nil
}

// hidden puts prompt to root and reads one line that does not show.
func (c *console) hidden(w io.Writer, prompt string) (string, error) {
	typed, got, err := secretLine(c, w, indented+question(w, prompt)+" ", browseFor)
	if err == nil && got != waitScanned {
		fmt.Fprintln(w)
		err = stopped(got)
	}
	return typed, err
}

// keepToken has systemd encrypt the token's credential, its ID and the
// token, for borte-certd alone, and keeps it where borte-certd's unit loads
// it by name.
func keepToken(creds string, token []byte) error {
	sealed, err := encrypt(creds, install.TokenCredential, token, "the deSEC token")
	if err != nil {
		return err
	}
	if err := credentialDir(filepath.Dir(install.TokenPath)); err != nil {
		return err
	}
	ids := install.IDs{Users: map[string]uint32{"root": 0}, Groups: map[string]uint32{"root": 0}}
	return install.Write("/", []install.File{{Path: install.TokenPath, Owner: "root", Group: "root", Mode: 0o600, Content: sealed}}, ids)
}

// keptToken returns the token borte-certd has, with its ID, or "" when there is
// none. What systemd opens is a secret, so no error says anything of it.
func keptToken(creds string) (id, token string, err error) {
	if _, err := os.Lstat(install.TokenPath); errors.Is(err, fs.ErrNotExist) {
		return "", "", nil
	}
	b, err := decrypt(creds, install.TokenCredential, install.TokenPath, "the token")
	if err != nil {
		return "", "", err
	}
	defer clear(b)
	return desec.FromCredential(b)
}
