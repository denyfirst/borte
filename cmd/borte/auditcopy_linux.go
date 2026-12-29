//go:build linux

package main

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/denyfirst/borte/internal/appcert"
	"github.com/denyfirst/borte/internal/audit"
	"github.com/denyfirst/borte/internal/install"
	"github.com/denyfirst/borte/internal/logserver"
	"github.com/denyfirst/borte/internal/pages"
	"github.com/denyfirst/borte/internal/rootwire"
)

// copying turns the audit log's copy on another machine on and off ([ADR
// 0018]). Root says yes to the log server's certificate here, and that goes
// into a file of root's that lets borte-log reach that server and no other.
// borted hears that there is one, sends the whole log, and says how far it is.
//
// [ADR 0018]: https://github.com/denyfirst/borte/blob/main/docs/adr/0018-a-copy-of-the-audit-log.md
type copying struct {
	block netip.Prefix // the devices'
	top   string       // borte-log's file is below it: "/" on a gate
	// The tests stand in for these.
	systemctl func(args ...string) error
	look      func(host string, port int) (looked, error)
	here      func() ([]netip.Addr, error) // this host's addresses
	borted    asker
	now       func() time.Time
	every     time.Duration // how often borted is asked how far it is
	stalls    time.Duration // how long that may stay the same
}

func runAudit(c command, stdout io.Writer) error {
	turnOn := c.host != ""
	if turnOn && (!isTerminal(os.Stdin) || !isTerminal(os.Stdout)) {
		return errors.New("the copy is turned on on a terminal, where you see the log server's certificate and say yes to it")
	}
	if turnOn || c.off {
		lock, err := takeLock(setupLock)
		if err != nil {
			return err
		}
		defer lock.Close()
	}
	s, err := loadSettings()
	if err != nil {
		return err
	}
	systemctl, err := program("systemctl")
	if err != nil {
		return err
	}
	g := &copying{block: s.Block, top: "/", systemctl: func(args ...string) error { return run(systemctl, args...) },
		look: lookAt, here: hostAddrs, borted: askRoot, now: time.Now, every: 300 * time.Millisecond, stalls: 3 * time.Minute}
	switch {
	case c.off:
		// It takes a second, and half of it helps nobody.
		signal.Ignore(syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
		return g.turnOff(stdout)
	case !turnOn:
		return g.show(stdout)
	}
	in := newConsole()
	defer in.close()
	return g.turnOn(stdout, in, c.host, c.port)
}

// stands asks borted how the copy stands, which is nil when there is none.
func (g *copying) stands() (*rootwire.Copy, error) {
	r, err := g.borted(rootwire.Request{Verb: rootwire.AuditCopy})
	return r.Copy, err
}

// tell has borted keep what root did.
func (g *copying) tell(n rootwire.Note) error {
	_, err := g.borted(rootwire.Request{Verb: rootwire.AuditCopy, Note: n})
	return err
}

const copyEnds = "Send it elsewhere   sudo borte audit --to HOST\nEnd it              sudo borte audit --off\n"

// show says how the copy stands.
func (g *copying) show(w io.Writer) error {
	c, err := g.stands()
	if err != nil {
		return err
	}
	if c == nil {
		fmt.Fprint(w, "There is no copy of the audit log on another machine. Whoever takes this server\nover could write the log anew, and nobody could tell.\n\n"+
			"Send one to your log server   sudo borte audit --to HOST\n")
		return nil
	}
	s, err := logserver.ParseServer(c.Server)
	if err != nil {
		return err
	}
	at := fmt.Sprintf("%s port %d", s.At.Addr(), s.At.Port())
	if s.Name != s.At.Addr().String() {
		at = s.Name + ", " + at
	}
	n, all := audit.Thousands(c.Sent), c.Sent >= c.Last
	if c.Trial {
		fmt.Fprintf(w, "The whole log is on its way to %s. The copy is on once it is there.\n%s of %s records arrived.\n", at, n, audit.Thousands(c.Last))
	} else {
		fmt.Fprintf(w, "The copy goes to %s, since %s.\n", at, time.Unix(c.Since, 0).UTC().Format("2 January 2006"))
		if all {
			fmt.Fprintf(w, "It has every record, up to %s. The last one arrived %s.\n", n, pages.Ago(time.Unix(c.Arrived, 0), g.now()))
		} else {
			fmt.Fprintf(w, "It has the records up to %s. The last one arrived %s.\n", n, pages.Ago(time.Unix(c.Arrived, 0), g.now()))
		}
	}
	if c.Tries != 0 {
		fmt.Fprint(w, "\n"+paragraph("It fails since "+time.Unix(c.Failing, 0).UTC().Format("2 January 2006, 15:04 UTC")+". "+c.Wrong+" "+c.Waiting))
	}
	if c.Unsure {
		fmt.Fprint(w, "\n"+paragraph(unsure(s)))
	}
	fmt.Fprint(w, "\n"+copyEnds)
	return nil
}

// unsure is what is not known of a log server that never ended TLS.
func unsure(s logserver.Server) string {
	return s.Host() + " closes each connection without saying that it read everything, as rsyslog does. So somebody who holds the network in between " +
		"could keep records from it. On the log server, borte audit --check FILE shows whether one is missing."
}

// turnOn has root say yes to the log server's certificate, and has the whole
// log go there. The copy is on once all of it arrived. Until then, and when
// that fails, all is as it was before.
func (g *copying) turnOn(w io.Writer, in *console, host string, port int) error {
	// borted sends it, so it answers before anything is asked.
	if _, err := g.stands(); err != nil {
		return err
	}
	fmt.Fprint(w, "Your log server gets every record of the audit log, from the first one on, and each new one within\n"+
		"seconds. They hold people's names, and when they signed in and unlocked.\n\n")
	to, err := g.agreed(w, in, host, port)
	if err != nil {
		return err
	}
	file, err := install.LogTo(to)
	if err != nil {
		return err
	}
	back, err := g.lead(file)
	if err != nil {
		return err
	}
	c, err := g.arrives(w, in, to)
	if err != nil {
		// The file first: borted follows it by itself.
		if e := errors.Join(back(), g.tell(rootwire.NoteCopyBack)); e != nil {
			return fmt.Errorf("%w\nNot all is as it was before: %w", err, e)
		}
		return fmt.Errorf("%w\nThe copy was not turned on: all is as it was before", err)
	}
	fmt.Fprint(w, "The copy is on. The audit log's page says when the last record arrived.\n")
	if c.Unsure {
		fmt.Fprint(w, "\n"+paragraph(unsure(to)))
	}
	return nil
}

// agreed shows the certificate of the log server at host, and returns the
// server once root said yes to it.
func (g *copying) agreed(w io.Writer, in *console, host string, port int) (logserver.Server, error) {
	found, err := g.look(host, port)
	if err != nil {
		return logserver.Server{}, fmt.Errorf("%w. Nothing changed", err)
	}
	at := found.At.Addr()
	own, err := g.here()
	switch {
	case err != nil:
		return logserver.Server{}, err
	case at.IsLoopback() || slices.Contains(own, at):
		return logserver.Server{}, fmt.Errorf("%s is this server. The copy belongs on another machine: whoever takes this one over can change both. Nothing changed", at)
	case g.block.Contains(at):
		return logserver.Server{}, fmt.Errorf("%s is one of the devices' addresses, and Borte sends the log to no device. Nothing changed", at)
	}
	to := logserver.Server{At: found.At, Name: host, Cert: found.Cert}
	if !to.Valid() || to.At.Port() != uint16(port) { // #nosec G115 -- parse held it to be a port.
		return logserver.Server{}, errors.New("what the log server showed cannot be read. Nothing changed")
	}

	if host == at.String() {
		fmt.Fprintf(w, "On port %d %s ", port, host)
	} else {
		fmt.Fprintf(w, "%s is %s. On port %d it ", host, at, port)
	}
	c, same := to.Cert, "that is your log server"
	if c.Public() {
		fmt.Fprintf(w, "shows a certificate that a public authority made for\n%s.", c.Name)
		if c.Name != host {
			fmt.Fprint(w, " That is another name than the one you gave.")
		}
		fmt.Fprint(w, "\nBorte sends the log there only while it shows a certificate for that name.\n\n")
	} else {
		of, by := c.For, c.By
		if of == "" {
			of = "nobody: it names none"
		}
		if by == "" {
			by = "itself"
		}
		sum := c.Fingerprint()
		fmt.Fprintf(w, "shows this certificate:\n\n    For       %s\n    Made by   %s\n    Until     %s\n    SHA-256   %s\n              %s\n\n",
			of, by, time.Unix(c.Until, 0).UTC().Format("2 January 2006"), sum[:48], sum[48:])
		fmt.Fprint(w, "See the same on the log server, with its own certificate's file:\n"+
			"    openssl x509 -in FILE -noout -fingerprint -sha256\n\n")
		same = "they are the same"
	}
	in.forget() // a yes typed before the certificate was on the screen is not one to it
	fmt.Fprintf(w, "Type yes if %s: ", same)
	typed, got := in.line(writeFor)
	if got != waitScanned {
		fmt.Fprintln(w)
		return logserver.Server{}, stopped(got)
	}
	if strings.TrimSpace(typed) != "yes" {
		return logserver.Server{}, errors.New("you did not type yes: nothing changed")
	}
	return to, nil
}

// lead has borte-log send where file says, from now on and after a boot, and
// returns what puts all of it back as it was. When it fails, it already is.
func (g *copying) lead(file install.File) (back func() error, err error) {
	path := filepath.Join(g.top, filepath.FromSlash(file.Path))
	was, err := os.ReadFile(path) // #nosec G304 -- a fixed path under root's own unit directory.
	had := err == nil
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	on := g.systemctl("is-enabled", "--quiet", install.LogSocketUnit) == nil
	back = func() error {
		if !had || !on {
			err := g.stop()
			if had { // root's own hand had it off
				old := file
				old.Content = string(was)
				err = errors.Join(err, install.Write(g.top, []install.File{old}, rootIDs()), g.systemctl("daemon-reload"))
			}
			return err
		}
		old := file
		old.Content = strings.TrimSuffix(string(was), "\n") + "\n"
		return errors.Join(install.Write(g.top, []install.File{old}, rootIDs()), g.systemctl("daemon-reload"), g.systemctl("restart", install.LogUnit))
	}
	if err := install.Write(g.top, []install.File{file}, rootIDs()); err != nil {
		return nil, errors.Join(err, back())
	}
	for _, step := range [][]string{{"daemon-reload"}, {"enable", "--now", install.LogSocketUnit}, {"restart", install.LogUnit}} {
		if err := g.systemctl(step...); err != nil {
			return nil, errors.Join(err, back())
		}
	}
	return back, nil
}

// stop has borte-log send nowhere any more: it does not run, nothing starts
// it, and the file that let it reach a log server is gone. One step that fails
// does not keep the others from being taken.
func (g *copying) stop() error {
	path := filepath.Join(g.top, install.LogDropIn)
	gone := os.Remove(path)
	if errors.Is(gone, fs.ErrNotExist) {
		gone = nil
	}
	_ = os.Remove(filepath.Dir(path)) // systemd's folder for it, unless root has a file of their own there
	return errors.Join(g.systemctl("disable", "--now", install.LogSocketUnit), g.systemctl("stop", install.LogUnit), gone, g.systemctl("daemon-reload"))
}

// arrives has borted send the whole log to to, and waits until it is there.
// One try that fails when nothing arrived yet is enough to give up, and two in
// a row later.
func (g *copying) arrives(w io.Writer, in *console, to logserver.Server) (*rootwire.Copy, error) {
	if err := g.tell(rootwire.NoteCopyTo); err != nil {
		return nil, err
	}
	fmt.Fprintln(w)
	line, since, sent := "", time.Now(), uint64(0)
	say := func(text string) { // on the same line of the terminal
		pad := strings.Repeat(" ", max(0, len(line)-len(text)))
		line = text
		fmt.Fprint(w, "\r"+text+pad)
	}
	for {
		c, err := g.stands()
		switch {
		case err != nil:
		case c == nil || c.Server != to.String():
			err = errors.New("borted does not send the log there any more. See: journalctl -u borted")
		case !c.Trial:
			say("   " + audit.Thousands(c.Sent) + " records arrived")
			fmt.Fprintln(w)
			return c, nil
		case c.Tries > 1 || c.Tries == 1 && c.Sent == 0:
			err = errors.New(strings.TrimSuffix(c.Wrong, "."))
		case c.Sent != sent:
			sent, since = c.Sent, time.Now()
		case time.Since(since) > g.stalls:
			err = errors.New("no record went out for some minutes. See: journalctl -u borted -u borte-log")
		}
		if err == nil {
			say(fmt.Sprintf("   %s of %s records arrived", audit.Thousands(c.Sent), audit.Thousands(c.Last)))
			select {
			case <-in.stop:
				err = errors.New("cancelled")
			case <-time.After(g.every):
			}
		}
		if err != nil {
			if line != "" {
				fmt.Fprintln(w)
			}
			return nil, err
		}
	}
}

// turnOff ends the copy. borted hears of it last, and when a step failed too:
// root wants it off.
func (g *copying) turnOff(w io.Writer) error {
	c, stands := g.stands()
	if err := g.stop(); err != nil {
		return errors.Join(err, g.tell(rootwire.NoteCopyOff))
	}
	if err := g.tell(rootwire.NoteCopyOff); err != nil {
		return fmt.Errorf("no copy goes out any more, but the audit log does not say so. Run this once more when borted runs: %w", err)
	}
	if stands == nil && c == nil {
		fmt.Fprintln(w, "There is no copy of the audit log: nothing changed.")
		return nil
	}
	fmt.Fprint(w, "The copy is off. What the log server has stays there.\n")
	return nil
}

// lookCommand is how borte runs itself as nobody, to look at a log server.
// What the network says is read there: a fault in reading it gives whoever
// sent it nothing on this host.
const lookCommand = "look-as-nobody"

// lookFor bounds a look, the name's lookup included.
const lookFor = 30 * time.Second

// looked is what the child says it saw.
type looked struct {
	At   netip.AddrPort `json:"at,omitzero"`
	Cert appcert.Cert   `json:"cert"`
	Why  unseen         `json:"why,omitempty"` // when it saw no certificate
}

// unseen is why the child saw no certificate.
type unseen string

const (
	noName   unseen = "no-name"
	noAnswer unseen = "no-answer"
	noTLS    unseen = "no-tls"
)

// lookAt looks at the certificate of the log server at host.
func lookAt(host string, port int) (looked, error) {
	exe, err := os.Executable()
	if err != nil {
		return looked{}, err
	}
	return lookWith(exe, host, port)
}

func lookWith(exe, host string, port int) (looked, error) {
	uid, gid, err := lookupUser("nobody")
	if err != nil {
		return looked{}, err
	}
	// The child runs this file as nobody; only root may have written it.
	if err := install.RootOnly(exe); err != nil {
		return looked{}, fmt.Errorf("borte must be installed where only root can change it, such as /usr/local/bin: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), lookFor)
	defer cancel()
	out := &capped{max: 4096}
	cmd := exec.CommandContext(ctx, exe, lookCommand) // #nosec G204 -- this binary, checked to be root's alone, with a fixed argument.
	cmd.Env = []string{}
	cmd.Dir = "/"
	cmd.Stdin = strings.NewReader(net.JoinHostPort(host, fmt.Sprint(port)))
	cmd.Stdout = out
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Credential: &syscall.Credential{Uid: uid, Gid: gid}, // no supplementary groups
		Pdeathsig:  syscall.SIGKILL,
	}
	if err := cmd.Run(); err != nil {
		return looked{}, fmt.Errorf("looking at the log server: %w", err)
	}
	return readLooked(out.Bytes(), host, port)
}

// readLooked reads what the child says. Nothing in it is shown that is not one
// of the forms here.
func readLooked(b []byte, host string, port int) (looked, error) {
	var l looked
	d := json.NewDecoder(strings.NewReader(string(b)))
	d.DisallowUnknownFields()
	err := d.Decode(&l)
	where := fmt.Sprintf("%s port %d", host, port)
	if a := l.At.Addr(); l.At.IsValid() && a.Zone() == "" && a.String() != host {
		where = fmt.Sprintf("%s, which is %s, port %d", host, a, port)
	}
	switch {
	case err != nil || d.More():
	case l.Why == noName:
		return looked{}, fmt.Errorf("%s has no address that this server can find", host)
	case l.Why == noAnswer:
		return looked{}, fmt.Errorf("nothing answers at %s", where)
	case l.Why == noTLS:
		return looked{}, fmt.Errorf("what answers at %s does not speak TLS 1.2 or newer", where)
	case l.Why == "" && l.At.IsValid() && l.Cert.Valid():
		return l, nil
	}
	return looked{}, errors.New("what the log server showed cannot be read")
}

// lookAsNobody is the child: it holds nobody's UID and no privilege, looks host
// up, and writes the certificate that the first of its addresses shows that
// answers.
func lookAsNobody(stdin io.Reader, stdout, stderr io.Writer) int {
	if os.Geteuid() == 0 || os.Getuid() == 0 {
		fmt.Fprintln(stderr, "borte runs this part only as nobody")
		return 1
	}
	if err := errors.Join(unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0), unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)); err != nil {
		return 1
	}
	b, err := io.ReadAll(io.LimitReader(stdin, 512))
	if err != nil {
		return 1
	}
	host, port, err := logHost(string(b))
	if err != nil {
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), lookFor-5*time.Second)
	defer cancel()
	if err := json.NewEncoder(stdout).Encode(see(ctx, host, uint16(port))); err != nil { // #nosec G115 -- logHost held it to be a port.
		return 1
	}
	return 0
}

// triedAt is how many of a log server's addresses are tried.
const triedAt = 4

// see looks at the certificate of the log server at host.
func see(ctx context.Context, host string, port uint16) looked {
	addrs := []netip.Addr{}
	if a, err := netip.ParseAddr(host); err == nil {
		addrs = append(addrs, a)
	} else if addrs, err = (&net.Resolver{PreferGo: true}).LookupNetIP(ctx, "ip", host+"."); err != nil || len(addrs) == 0 {
		return looked{Why: noName}
	}
	return seeAt(ctx, host, addrs, port)
}

// seeAt looks at host's certificate at the first of its addresses that shows
// one. Where none does, it says how the first of them ended, or the first that
// answered at all.
func seeAt(ctx context.Context, host string, addrs []netip.Addr, port uint16) looked {
	roots, err := x509.SystemCertPool()
	if err != nil {
		roots = nil // every certificate is then known by its SHA-256
	}
	first := looked{}
	for _, a := range addrs[:min(len(addrs), triedAt)] {
		at := netip.AddrPortFrom(a.Unmap(), port)
		c, err := appcert.Look(ctx, (&net.Dialer{}).DialContext, at, host, roots, time.Now())
		l := looked{At: at, Cert: c}
		switch {
		case errors.Is(err, appcert.ErrNoAnswer):
			l.Why = noAnswer
		case err != nil:
			l.Why = noTLS
		default:
			return l
		}
		if first.Why == "" || first.Why == noAnswer && l.Why == noTLS {
			first = l
		}
	}
	return first
}
