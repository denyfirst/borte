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

	"github.com/denyfirst/borte/internal/ceiling"
	"github.com/denyfirst/borte/internal/install"
	"github.com/denyfirst/borte/internal/seal"
)

// Where the installer looks for the programs it runs. Each must be root's
// alone; no PATH from the caller is used.
var programDirs = []string{"/usr/sbin", "/usr/bin", "/sbin", "/bin"}

func runInstall(c command, stdout io.Writer) error {
	h, err := lookAtHost(c, stdout)
	if err != nil {
		return err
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
	onlyTunnel, err := h.setUp(ctx, stdout, plan{sealing: sealing, answers: install.Answers{
		Endpoint: c.endpoint, Name: c.pagesName, Port: c.port, Ceiling: c.allow, Block: block,
		Binary: c.netd, Borted: c.borted, Lookup: c.lookup, Certd: c.certd, Notice: c.notice, Log: c.log, Updates: c.updates, Proxy: c.proxy, Installed: time.Now(),
	}})
	if err != nil {
		return err
	}

	pagesAddr, admin, places := install.Gateway(block)
	fmt.Fprintf(stdout, "\nBorte is installed.\n\n")
	fmt.Fprintf(stdout, "  Devices reach the gate at   %s, UDP port %d (open only this port to the internet)\n", c.endpoint, c.port)
	fmt.Fprintf(stdout, "  Devices' addresses          %s (the gate is %s)\n", block, pagesAddr)
	fmt.Fprintf(stdout, "  Devices may ever reach      ")
	for i, r := range c.allow {
		if i > 0 {
			fmt.Fprintf(stdout, "\n                              ")
		}
		fmt.Fprintf(stdout, "%s %s %s", r.Network, r.Proto, portsText(r))
	}
	fmt.Fprintln(stdout)
	if onlyTunnel {
		fmt.Fprintln(stdout, "  This host forwarded nothing before, and still forwards nothing but the tunnel's traffic.")
	}
	fmt.Fprintf(stdout, "  The pages' name             %s (the pages at %s, the admin page at %s)\n", c.pagesName, pagesAddr, admin)
	fmt.Fprintf(stdout, "  Web places' names           under it, such as wiki.%s (at %s)\n", c.pagesName, places)
	names := make([]string, len(h.upstreams))
	for i, u := range h.upstreams {
		names[i] = u.Addr().String()
	}
	fmt.Fprintf(stdout, "  Devices ask for names at    %s, which passes other names to %s\n", pagesAddr, strings.Join(names, ", "))
	if h.tpm {
		fmt.Fprintf(stdout, "  Admins' sign-in keys        sealed with a key systemd keeps, bound to this host's TPM2\n")
	} else {
		fmt.Fprintf(stdout, "  Admins' sign-in keys        sealed with a key systemd keeps; this host has no TPM2, so a copy of its whole disk can open them\n")
	}
	fmt.Fprintf(stdout, "\nNext:\n")
	fmt.Fprintf(stdout, "  Get the pages' certificate for %s from Let's Encrypt:\n      borte certificate --lets-encrypt\n", c.pagesName)
	fmt.Fprintf(stdout, "    or give them one of your own:\n      borte certificate --chain FILE --key FILE\n")
	fmt.Fprintf(stdout, "  Add the first admin, with the device they sign in from:\n      borte admin add\n")
	fmt.Fprintf(stdout, "  Enrol a device in front of you:\n      borte device add\n")
	return nil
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

func portsText(r ceiling.Rule) string {
	ports := make([]string, len(r.Ports))
	for i, p := range r.Ports {
		ports[i] = p.String()
	}
	return strings.Join(ports, ",")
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
