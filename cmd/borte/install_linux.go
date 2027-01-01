//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/denyfirst/borte/internal/install"
	"github.com/denyfirst/borte/internal/seal"
)

// Where the installer looks for the programs it runs. Each must be root's
// alone; no PATH from the caller is used.
var programDirs = []string{"/usr/sbin", "/usr/bin", "/sbin", "/bin"}

func runInstall(c command, stdout io.Writer) error {
	missing := c.missing()
	if len(missing) != 0 && (!isTerminal(os.Stdin) || !isTerminal(os.Stdout)) {
		return errNotTold(missing)
	}
	h, err := lookAtHost(c, stdout)
	if err != nil {
		return err
	}
	l, err := newLookout()
	if err != nil {
		return err
	}
	var in *console
	if len(missing) != 0 {
		in = newConsole()
		defer in.close()
		if err := askMissing(&c, in, stdout, l); err != nil {
			return err
		}
	}
	// The tunnel block: clear of every network this host is on, of the
	// ceiling and of its resolvers, so no device address hides a real one.
	block := c.block
	if !block.IsValid() {
		avoid := slices.Clone(h.networks)
		for _, r := range c.allow {
			avoid = append(avoid, r.Network)
		}
		for _, u := range h.upstreams {
			avoid = append(avoid, netip.PrefixFrom(u.Addr(), u.Addr().BitLen()))
		}
		if block, err = install.RandomBlock(avoid); err != nil {
			return err
		}
	}
	if err := h.clashes(block, c.port); err != nil {
		return err
	}
	// The key borted seals admins' sign-in keys with. It never touches the
	// disk as it is.
	sealing := make([]byte, seal.KeySize)
	defer clear(sealing)
	if _, err := rand.Read(sealing); err != nil {
		return err
	}
	ctx, cancel := stopContext()
	defer cancel()
	fmt.Fprintln(stdout)
	_, err = h.setUp(ctx, stdout, plan{sealing: sealing, answers: install.Answers{
		Endpoint: c.endpoint, Name: c.pagesName, Port: c.port, Ceiling: c.allow, Block: block,
		Binary: c.netd, Borted: c.borted, Lookup: c.lookup, Certd: c.certd, Notice: c.notice, Log: c.log, Updates: c.updates, Proxy: c.proxy, Installed: time.Now(),
	}})
	if err != nil {
		return err
	}

	s, err := loadSettings()
	if err != nil {
		return err
	}
	fmt.Fprint(stdout, "\n"+painted(stdout, strong, "Borte is installed.")+"\n\n")
	l.server(ctx, stdout, s, false)
	mark, text := sealed(h.tpm)
	fmt.Fprint(stdout, marked(stdout, mark, text))
	l.strangers(stdout)
	fmt.Fprint(stdout, "\n"+wrapped("", fmt.Sprintf(onlyYou, s.Port)))
	cancel() // from here on Ctrl+C is the console's alone
	if in == nil {
		fmt.Fprint(stdout, nextSteps)
		return nil
	}
	return firstAdmin(in, stdout, s)
}

// What install says once Borte stands.
const (
	onlyYou = "One thing only you can do: open UDP port %d in your provider's firewall, if it has one. Nothing else needs to be open for Borte."

	adminNow   = "Now the first admin, in four steps."
	twoApps    = " Have a phone at hand, with two\napps from its store: WireGuard, and an authenticator app.\n"
	adminLater = "The gate is installed. Add the first admin when you are ready:\n\n    sudo borte admin add\n"

	certificateThen  = "\nThe pages need a certificate too, whether or not the device is connected yet:\n\n    " + getCertificate + "\n"
	certificateNow   = "What is left is the pages' certificate."
	certificateTakes = " Without one, browsers refuse the pages. You need a browser, and an account at deSEC, a DNS host that costs nothing. Nobody else who uses the gate needs one. It takes about a quarter of an hour, and seven minutes of it are waiting."
	certificateLater = "No certificate yet. When you are ready:\n\n    " + getCertificate + "\n"

	nextSteps = "\nNext, the first admin, with the device they sign in from:\n\n    sudo borte admin add\n" +
		"\nThen the pages' certificate, from Let's Encrypt or one of your own:\n\n    " + getCertificate + "\n    sudo borte certificate --chain FILE --key FILE\n"
)

// sealed says what admins' sign-in keys are sealed with on this server.
func sealed(tpm bool) (mark, text string) {
	if tpm {
		return fine, "Admins' sign-in keys are sealed with a key bound to this server's TPM2."
	}
	return also, "Admins' sign-in keys are sealed, but this server has no TPM2 to bind that to: a copy of its whole disk can open them."
}

// askMissing puts install's questions to root on in, and leaves c whole.
func askMissing(c *command, in *console, stdout io.Writer, l lookout) error {
	here, err := around(l)
	if err != nil {
		return err
	}
	a := questioner{w: stdout, here: here, line: func() (string, error) {
		typed, w := in.line(writeFor)
		if w != waitScanned {
			return "", stopped(w)
		}
		return typed, nil
	}}
	if l.docker() {
		fmt.Fprint(stdout, "\n"+marked(stdout, look, dockerHere)+"\n"+question(stdout, "Enter: go on all the same.   Ctrl+C: stop; nothing changed. "))
		if _, err := a.line(); err != nil {
			fmt.Fprintln(stdout)
			return err
		}
	}
	if err := a.install(c); err != nil {
		return err
	}
	return c.fits()
}

// firstAdmin goes on to the first admin. The gate stands whatever becomes of
// that.
func firstAdmin(in *console, stdout io.Writer, s install.Settings) error {
	in.forget() // what was typed while the gate was set up is no answer
	fmt.Fprint(stdout, "\n"+painted(stdout, strong, adminNow)+twoApps+question(stdout, "Enter: go on.   Ctrl+C: later, with sudo borte admin add "))
	if _, w := in.line(writeFor); w != waitScanned {
		fmt.Fprint(stdout, "\n"+adminLater)
		return nil
	}
	fmt.Fprintln(stdout)
	var c command
	switch got, err := addAdmin(&c, stdout, in, s); {
	case errors.Is(err, errCancelled), errors.Is(err, errTooLong), err == nil && got == notAdded:
		fmt.Fprint(stdout, "\n"+adminLater)
	case err != nil:
		if got == notAdded {
			fmt.Fprint(stdout, "\n"+adminLater)
		}
		return fmt.Errorf("the first admin: %w", err)
	case got == adminAdded:
		fmt.Fprint(stdout, certificateThen)
	case got == adminWithoutPages:
		return thenCertificate(in, stdout, s, c.adminName)
	}
	return nil
}

// thenCertificate goes on to the pages' certificate, once the first admin's
// device is connected. The admin stands whatever becomes of that.
func thenCertificate(in *console, stdout io.Writer, s install.Settings, admin string) error {
	in.forget() // what was typed while the device was waited for is no answer
	fmt.Fprint(stdout, "\n"+strings.Replace(wrapped("", certificateNow+certificateTakes), certificateNow, painted(stdout, strong, certificateNow), 1)+
		question(stdout, "Enter: get it now.   Ctrl+C: later, with "+getCertificate+" "))
	if _, w := in.line(writeFor); w != waitScanned {
		fmt.Fprint(stdout, "\n"+certificateLater)
		return nil
	}
	err := letsEncrypt(stdout, in, s, false, admin+"'s admin device")
	if errors.Is(err, errCancelled) || errors.Is(err, errTooLong) {
		fmt.Fprint(stdout, "\n"+certificateLater)
		return nil
	}
	return err
}

// encrypt has systemd encrypt secret as the credential name, bound to the
// TPM2 when the host has one and to no PCR. The secret goes to
// systemd-creds on its standard input, never in an argument or the
// environment, which other users can read from /proc. what names it in an
// error.
func encrypt(creds, name string, secret []byte, what string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	out := &capped{max: 64 << 10}
	errOut := &capped{max: 4096}
	cmd := exec.CommandContext(ctx, creds, "encrypt", "--with-key=auto", "--tpm2-pcrs=", "--name="+name, "-", "-") // #nosec G204 -- a root-owned system program found in fixed directories, with fixed arguments.
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "SYSTEMD_PAGER=", "SYSTEMD_COLORS=0"}
	cmd.Dir = "/"
	cmd.Stdin = bytes.NewReader(secret)
	cmd.Stdout, cmd.Stderr = out, errOut
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("systemd-creds could not seal %s: %w\n%s", what, err, strings.TrimSpace(errOut.String()))
	}
	text := out.String()
	if text == "" || !strings.HasSuffix(text, "\n") {
		return "", fmt.Errorf("systemd-creds gave nothing for %s", what)
	}
	return text, nil
}

// program finds a system program in the fixed directories and checks that
// only root can have written it.
func program(name string) (string, error) {
	for _, dir := range programDirs {
		p := dir + "/" + name
		if _, err := os.Lstat(p); errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err := install.RootOnly(p); err != nil {
			continue // a link, such as /sbin on a merged /usr: the real one is found under /usr
		}
		return p, nil
	}
	return "", fmt.Errorf("%s was not found in %s", name, strings.Join(programDirs, ", "))
}

// run runs a system program with fixed arguments and an empty environment,
// and on failure returns what it printed.
func run(name string, args ...string) error { return runWithin(2*time.Minute, name, args...) }

// runWithin is run with a limit of its own.
func runWithin(limit time.Duration, name string, args ...string) error {
	_, err := output(limit, name, args...)
	return err
}

// startTries is how often a program is started whose start the terminal ends.
const startTries = 5

// output is runWithin, and returns what the program printed.
func output(limit time.Duration, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	var out bytes.Buffer
	var err error
	for range startTries {
		out.Reset()
		cmd := exec.CommandContext(ctx, name, args...) // #nosec G204 -- a root-owned system program found in fixed directories, with arguments from the plan.
		cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "SYSTEMD_PAGER=", "SYSTEMD_COLORS=0"}
		cmd.Dir = "/"
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true} // Ctrl+C is borte's to answer, between two steps
		cmd.Stdout, cmd.Stderr = &out, &out
		if err = cmd.Run(); !unbegun(err) {
			break
		}
	}
	if err != nil {
		text := strings.TrimSpace(out.String())
		if len(text) > 2000 {
			text = text[:2000] + "…"
		}
		return "", fmt.Errorf("%s %s: %w\n%s", name, strings.Join(args, " "), err, text)
	}
	return out.String(), nil
}

// unbegun reports whether err is of a program that Ctrl+C or a hang-up ended
// before it began. For a moment after its start it is still in the terminal's
// process group, and has not become the program yet; from then on neither
// reaches it.
func unbegun(err error) bool {
	exit, ok := errors.AsType[*exec.ExitError](err)
	if !ok {
		return false
	}
	w, ok := exit.Sys().(syscall.WaitStatus)
	return ok && w.Signaled() && (w.Signal() == syscall.SIGINT || w.Signal() == syscall.SIGHUP)
}

// hostResolvers reads the resolvers this host names in /etc/resolv.conf,
// which on most hosts is a link into /run that systemd-resolved keeps.
func hostResolvers() ([]netip.AddrPort, error) {
	f, err := os.Open(install.ResolvConf)
	if err != nil {
		return nil, fmt.Errorf("reading this host's resolvers: %w", err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, install.MaxResolvConf+1))
	if err != nil {
		return nil, fmt.Errorf("reading this host's resolvers: %w", err)
	}
	ups, err := install.Resolvers(data)
	if err != nil {
		return nil, errors.New(strings.TrimPrefix(err.Error(), "install: ") + ". Name one there with a nameserver line")
	}
	return ups, nil
}

// hostNetworks returns every network an interface of this host is on.
func hostNetworks() ([]netip.Prefix, error) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	var out []netip.Prefix
	for _, a := range addrs {
		n, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		p, err := netip.ParsePrefix(n.String())
		if err != nil {
			continue
		}
		out = append(out, p.Masked())
	}
	return out, nil
}
