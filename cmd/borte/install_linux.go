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
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/denyfirst/borte/internal/ceiling"
	"github.com/denyfirst/borte/internal/install"
	"github.com/denyfirst/borte/internal/seal"
)

// Where the installer looks for the programs it runs. Each must be root's
// alone; no PATH from the caller is used.
var programDirs = []string{"/usr/sbin", "/usr/bin", "/sbin", "/bin"}

func runInstall(c command, stdout io.Writer) error {
	if _, err := os.Lstat(install.SettingsPath); err == nil {
		return fmt.Errorf("this host already has Borte installed (%s)", install.SettingsPath)
	}
	if info, err := os.Stat("/run/systemd/system"); err != nil || !info.IsDir() {
		return errors.New("systemd must be the init system: Borte needs it")
	}
	if err := install.RootOnly(c.netd); err != nil {
		return fmt.Errorf("borte-netd at %s: %w. Install it with: install -m 0755 -o root -g root borte-netd /usr/local/bin/", c.netd, err)
	}
	if err := install.RootOnly(c.borted); err != nil {
		return fmt.Errorf("borted at %s: %w. Install it with: install -m 0755 -o root -g root borted /usr/local/bin/", c.borted, err)
	}
	if err := install.RootOnly(c.lookup); err != nil {
		return fmt.Errorf("borte-lookup at %s: %w. Install it with: install -m 0755 -o root -g root borte-lookup /usr/local/bin/", c.lookup, err)
	}
	if err := install.RootOnly(c.certd); err != nil {
		return fmt.Errorf("borte-certd at %s: %w. Install it with: install -m 0755 -o root -g root borte-certd /usr/local/bin/", c.certd, err)
	}
	if err := install.RootOnly(c.proxy); err != nil {
		return fmt.Errorf("borte-proxy at %s: %w. Install it with: install -m 0755 -o root -g root borte-proxy /usr/local/bin/", c.proxy, err)
	}
	if exe, err := os.Executable(); err != nil {
		return err
	} else if err := install.RootOnly(exe); err != nil {
		return fmt.Errorf("borte itself: %w. Install it with: install -m 0755 -o root -g root borte /usr/local/bin/", err)
	}
	sysusers, err := program("systemd-sysusers")
	if err != nil {
		return err
	}
	systemctl, err := program("systemctl")
	if err != nil {
		return err
	}
	sysctl, err := program("sysctl")
	if err != nil {
		return err
	}
	kill, err := program("kill")
	if err != nil {
		return err
	}
	creds, err := program("systemd-creds")
	if err != nil {
		return err
	}

	// The resolvers borte-lookup passes devices' queries to: the host's
	// own. On a host with systemd-resolved, its stub, which follows the
	// host's network changes.
	upstreams, err := hostResolvers()
	if err != nil {
		return err
	}

	// The tunnel block: clear of every network this host is on, of the
	// ceiling and of its resolvers, so no device address hides a real one.
	hostNets, err := hostNetworks()
	if err != nil {
		return err
	}
	block := c.block
	avoid := slices.Clone(hostNets)
	for _, r := range c.allow {
		avoid = append(avoid, r.Network)
	}
	for _, u := range upstreams {
		avoid = append(avoid, netip.PrefixFrom(u.Addr(), u.Addr().BitLen()))
	}
	if !block.IsValid() {
		if block, err = install.RandomBlock(avoid); err != nil {
			return err
		}
	} else if slices.ContainsFunc(hostNets, block.Overlaps) {
		return fmt.Errorf("--block %s overlaps a network this host is on", block)
	} else if i := slices.IndexFunc(upstreams, func(u netip.AddrPort) bool { return block.Contains(u.Addr()) }); i >= 0 {
		return fmt.Errorf("--block %s holds this host's resolver %s", block, upstreams[i].Addr())
	}

	// Whether the host forwarded packets before Borte: if not, borte-netd
	// keeps forwarding to the tunnel's own traffic.
	forwarding := "/proc/sys/net/ipv4/ip_forward"
	if block.Addr().Is6() {
		forwarding = "/proc/sys/net/ipv6/conf/all/forwarding"
	}
	before, err := os.ReadFile(forwarding) // #nosec G304 -- one of two fixed kernel paths.
	if err != nil {
		return err
	}
	onlyTunnel := strings.TrimSpace(string(before)) == "0"

	fmt.Fprintln(stdout, "Creating Borte's system users…")
	ids := install.IDs{Users: map[string]uint32{"root": 0}, Groups: map[string]uint32{"root": 0}}
	if err := install.Write("/", []install.File{install.SysusersFile()}, ids); err != nil {
		return err
	}
	if err := run(sysusers, install.SysusersPath); err != nil {
		return err
	}
	for _, name := range install.Users {
		uid, _, err := lookupUser(name)
		if err != nil {
			return err
		}
		gid, err := lookupGroup(name)
		if err != nil {
			return err
		}
		ids.Users[name], ids.Groups[name] = uid, gid
	}

	files, err := install.Plan(install.Answers{
		Endpoint: c.endpoint, Name: c.pagesName, Port: c.port, Ceiling: c.allow, Block: block,
		BortedUID: ids.Users["borted"], ProxyUID: ids.Users["borte-proxy"], CertdUID: ids.Users["borte-certd"],
		Binary: c.netd, Borted: c.borted, Kill: kill, Sysctl: sysctl, ForwardOnlyTunnel: onlyTunnel,
		Lookup: c.lookup, Certd: c.certd, Proxy: c.proxy, Directory: install.LetsEncrypt, Upstreams: upstreams, Installed: time.Now(),
	})
	if err != nil {
		return err
	}
	// Everything but the settings, which mark a finished installation: they
	// go in just before the services start, and go again if one does not.
	settings := files[len(files)-1]
	if settings.Path != install.SettingsPath {
		return errors.New("the plan does not end with its settings")
	}
	fmt.Fprintln(stdout, "Writing the ceiling and the services' units…")
	if err := install.Write("/", files[:len(files)-1], ids); err != nil {
		return err
	}
	fmt.Fprintln(stdout, "Sealing the key that keeps admins' sign-in keys…")
	tpm := run(creds, "has-tpm2", "--quiet") == nil
	sealed, err := sealKey(creds)
	if err != nil {
		return err
	}
	if err := credentialDir(); err != nil {
		return err
	}
	if err := install.Write("/", []install.File{{Path: install.SealCredential, Owner: "root", Group: "root", Mode: 0o600, Content: sealed}}, ids); err != nil {
		return err
	}
	fmt.Fprintln(stdout, "Starting Borte's services…")
	if err := run(systemctl, "daemon-reload"); err != nil {
		return err
	}
	// The kernel's WireGuard module, from the file just written, as at every boot.
	if err := run(systemctl, "restart", "systemd-modules-load.service"); err != nil {
		return fmt.Errorf("loading the kernel's WireGuard module: %w", err)
	}
	// Enabled, then started apart: systemd 255's "enable --now" reports
	// success even when a unit fails to start. borte-netd is ready only once
	// its firewall is in the kernel, and the forwarding unit is ordered
	// after it.
	if err := run(systemctl, append([]string{"enable"}, install.Units...)...); err != nil {
		return err
	}
	// borted takes its copy of the settings at each start, so they go in
	// first.
	if err := install.Write("/", []install.File{settings}, ids); err != nil {
		return err
	}
	notStarted := func(err error) error {
		if gone := os.Remove(install.SettingsPath); gone != nil {
			return errors.Join(err, gone)
		}
		return err
	}
	startErr := run(systemctl, append([]string{"start"}, install.Units...)...)
	for _, unit := range install.Units {
		if run(systemctl, "is-active", "--quiet", unit) != nil {
			return notStarted(fmt.Errorf("%s did not start. See why: journalctl -u %s -b", unit, strings.TrimSuffix(unit, ".service")))
		}
	}
	if startErr != nil {
		return notStarted(startErr)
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
	names := make([]string, len(upstreams))
	for i, u := range upstreams {
		names[i] = u.Addr().String()
	}
	fmt.Fprintf(stdout, "  Devices ask for names at    %s, which passes other names to %s\n", pagesAddr, strings.Join(names, ", "))
	if tpm {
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

// sealKey makes borted's sealing key and has systemd encrypt it, bound to
// the TPM2 when the host has one. It binds to no PCR, so a firmware or boot
// update does not lock the admins out. The key itself never touches the
// disk: it goes to systemd-creds on its standard input.
func sealKey(creds string) (string, error) {
	secret := make([]byte, seal.KeySize)
	defer clear(secret)
	if _, err := rand.Read(secret); err != nil {
		return "", err
	}
	return encrypt(creds, seal.Credential, secret, "borted's key")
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

// credentialDir makes systemd's directory of encrypted credentials if the
// host has none yet: root's alone, as systemd makes it.
func credentialDir() error {
	dir := filepath.Dir(install.SealCredential)
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	return nil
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
func run(name string, args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	var out bytes.Buffer
	cmd := exec.CommandContext(ctx, name, args...) // #nosec G204 -- a root-owned system program found in fixed directories, with arguments from the plan.
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "SYSTEMD_PAGER=", "SYSTEMD_COLORS=0"}
	cmd.Dir = "/"
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Run(); err != nil {
		text := strings.TrimSpace(out.String())
		if len(text) > 2000 {
			text = text[:2000] + "…"
		}
		return fmt.Errorf("%s %s: %w\n%s", name, strings.Join(args, " "), err, text)
	}
	return nil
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
