//go:build linux

package main

import (
	"context"
	"io"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"slices"
	"syscall"
	"time"

	"github.com/denyfirst/borte/internal/firewall"
	"github.com/denyfirst/borte/internal/install"
	"github.com/denyfirst/borte/internal/issuer"
	"github.com/denyfirst/borte/internal/wireguard"
)

// runCheck says how the gate stands and how far its devices get, and watches
// them for two minutes when somebody looks at a terminal.
func runCheck(stdout io.Writer) error {
	s, err := loadSettings()
	if err != nil {
		return err
	}
	l, err := newLookout()
	if err != nil {
		return err
	}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	defer cancel()
	l.check(ctx, stdout, s, isTerminal(os.Stdout))
	return nil
}

func newLookout() (lookout, error) {
	systemctl, err := program("systemctl")
	if err != nil {
		return lookout{}, err
	}
	return lookout{
		units: func() (string, error) {
			return output(30*time.Second, systemctl, slices.Concat([]string{"show", "--property=Id,ActiveState,UnitFileState"}, shownUnits())...)
		},
		listens: func() (int, error) { return wireguard.Listens(wireguard.Interface) },
		itself:  answersItself,
		leads: func(ctx context.Context, name string) ([]netip.Addr, error) {
			ups, err := hostResolvers()
			if err != nil {
				return nil, err
			}
			r, err := issuer.NewResolvers(ups)
			if err != nil {
				return nil, err
			}
			return r.Addrs(ctx, name)
		},
		here: hostAddrs, stands: firewall.Stands, limit: ceilingRules, clock: clockSet, ufw: hostUFW, docker: hasDocker, others: hostStrangers,
		ask: askRoot, now: time.Now, every: lookEvery,
	}, nil
}

// hostAddrs returns every address of this host's interfaces.
func hostAddrs() ([]netip.Addr, error) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	var out []netip.Addr
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok {
			if ip, ok := netip.AddrFromSlice(n.IP); ok {
				out = append(out, ip.Unmap())
			}
		}
	}
	return out, nil
}

// answersItself reports whether this host may answer for name without asking
// DNS. A resolver on the host itself, such as systemd-resolved, gives the
// host's own name and what /etc/hosts holds as if DNS had said so.
func answersItself(name string) bool {
	ups, err := hostResolvers()
	if err != nil || !slices.ContainsFunc(ups, func(u netip.AddrPort) bool { return u.Addr().IsLoopback() }) {
		return false
	}
	own, _ := os.Hostname()
	hosts, _ := os.ReadFile("/etc/hosts")
	return ownName(name, own, string(hosts))
}

// arriveFor is how long borte waits for a device it has just enrolled.
const arriveFor = 5 * time.Minute

// waitFor waits until the device at addr is connected, whose QR code was just
// scanned, and says how far it gets. Enter, or Ctrl+C, goes on without it: it
// stays enrolled.
func (c *console) waitFor(stdout io.Writer, s install.Settings, addr netip.Addr, called string, admin bool) (connected, bare bool) {
	c.forget()
	ctx, done := c.untilTyped(arriveFor)
	defer done()
	return lookout{ask: askRoot, now: time.Now, every: lookEvery}.arrives(ctx, stdout, s, addr, called, admin)
}

// untilTyped returns a context that ends with Enter, with Ctrl+C, and after d.
// After done, what root types is for whoever asks next.
func (c *console) untilTyped(d time.Duration) (ctx context.Context, done func()) {
	ctx, cancel := context.WithTimeout(context.Background(), d)
	heard := make(chan struct{})
	go func() {
		defer close(heard)
		defer cancel()
		select {
		case <-c.lines:
		case <-c.stop:
		case <-ctx.Done():
		}
	}()
	return ctx, func() { cancel(); <-heard }
}
