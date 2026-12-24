//go:build linux

// Command borte-proxy serves web places inside the tunnel ([ADR 0012]):
// each at its own name under the pages' name, over HTTPS, to the devices
// borte-netd says may open it. It runs as its own user with no capability.
// systemd binds its listeners on the web places' address and hands them
// over, with the socket borted asks on. It holds the web places' wildcard,
// whose key it makes itself and never gives away.
//
// It asks borte-netd one read-only question for every request, and
// borte-certd for a new certificate when borted says so. Nothing else is
// within its reach but the apps borte-netd's output rule lets it connect
// to.
//
// [ADR 0012]: https://github.com/denyfirst/borte/blob/main/docs/adr/0012-borte-proxy.md
package main

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	stdlog "log"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/denyfirst/borte/internal/activation"
	"github.com/denyfirst/borte/internal/appcert"
	"github.com/denyfirst/borte/internal/certclient"
	"github.com/denyfirst/borte/internal/install"
	"github.com/denyfirst/borte/internal/keypair"
	"github.com/denyfirst/borte/internal/logsafe"
	"github.com/denyfirst/borte/internal/netclient"
	"github.com/denyfirst/borte/internal/proxy"
	"github.com/denyfirst/borte/internal/version"
)

func main() {
	if version.Print(os.Stdout, "borte-proxy", os.Args[1:]) {
		return
	}
	cfg, err := parseConfig(os.Args[1:], os.Stderr)
	if err != nil {
		fmt.Fprintln(os.Stderr, "borte-proxy:", err)
		os.Exit(2)
	}
	log := slog.New(logsafe.NewHandler(slog.NewTextHandler(os.Stderr, nil)))
	if err := run(cfg, log); err != nil {
		log.Error("borte-proxy stopped", "error", err.Error())
		os.Exit(1)
	}
}

// Only this package's tests change these; nothing at run time can.
var (
	// netdUID and certdUID are the users that made borte-netd's and
	// borte-certd's sockets: systemd, as root.
	netdUID, certdUID uint32
	// httpsPort and httpPort are the ports the web places' listeners must
	// be bound to.
	httpsPort uint16 = install.HTTPSPort
	httpPort  uint16 = install.HTTPPort
)

func run(cfg config, log *slog.Logger) error {
	if os.Geteuid() == 0 || os.Getuid() == 0 {
		return errors.New("borte-proxy must run as its own user with no privilege, not as root")
	}
	me := uint32(os.Geteuid()) // #nosec G115 -- a Linux UID fits in uint32.
	if me == cfg.BortedUID {
		return errors.New("borte-proxy must run as a user of its own, not as borted's")
	}
	// Go's HTTP client says what it finds odd, an app's own bytes among it,
	// through the standard logger. borte-proxy never writes through it.
	stdlog.SetOutput(io.Discard)
	// No other process of this user may read the wildcard's key from
	// memory or trace borte-proxy.
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		return fmt.Errorf("protecting borte-proxy's memory: %w", err)
	}

	wildcard := "*." + cfg.Name
	certs := keypair.NewHolder(wildcard, cfg.StateDir, me, keypair.PlacesFiles, log)
	certs.Load()
	roots, err := x509.SystemCertPool()
	if err != nil {
		log.Warn("this server's list of public authorities cannot be read, so every app's certificate is taken for the app's own, and no app with a public one opens", "error", err.Error())
		roots = nil
	}
	dial := (&net.Dialer{}).DialContext

	sockets, err := activation.Take(
		activation.Want{Name: install.ProxyHTTPSListener, Kind: activation.TCP, At: netip.AddrPortFrom(cfg.Places, httpsPort)},
		activation.Want{Name: install.ProxyHTTPListener, Kind: activation.TCP, At: netip.AddrPortFrom(cfg.Places, httpPort)},
		activation.Want{Name: install.ProxyBortedListener, Kind: activation.Seqpacket, Path: cfg.Borted},
	)
	if err != nil {
		return fmt.Errorf("the sockets: %w", err)
	}
	defer sockets.Close()
	netd := netclient.NewQuestions(cfg.Netd, netdUID)
	defer netd.Close()
	get := keypair.Getter{Name: wildcard, Certd: certclient.New(cfg.Certd, certdUID), Keep: certs.Keep}
	places := proxy.NewPlaces()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	reload := make(chan os.Signal, 1)
	signal.Notify(reload, syscall.SIGHUP)
	defer signal.Stop(reload)

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stopped := make(chan error, 2)
	go func() {
		stopped <- proxy.Serve(ctx, proxy.Config{
			BortedUID: cfg.BortedUID, Name: cfg.Name, Places: places, Get: get.Get,
			Held: func() *x509.Certificate {
				if c := certs.Current(); c != nil {
					return c.Leaf
				}
				return nil
			},
			Look: func(ctx context.Context, at netip.AddrPort, name string) (appcert.Cert, error) {
				return appcert.Look(ctx, dial, at, name, roots, time.Now())
			},
			Log: log.With("part", "borted"),
		}, sockets.Unix[install.ProxyBortedListener])
	}()
	go func() {
		stopped <- proxy.ServeWeb(ctx, proxy.Web{
			Name: cfg.Name, Places: places, Certs: certs.Certificates, May: netd.May, Dial: dial, Roots: roots, Log: log.With("part", "web places"),
		}, sockets.TCP[install.ProxyHTTPSListener], sockets.TCP[install.ProxyHTTPListener])
	}()
	if err := activation.Notify("READY=1"); err != nil {
		cancel()
		return errors.Join(fmt.Errorf("telling systemd it is ready: %w", err), <-stopped, <-stopped)
	}
	log.Info("borte-proxy is ready", "name", cfg.Name, "places", cfg.Places.String())
	for {
		select {
		case <-reload:
			certs.Load()
		case err := <-stopped:
			ending := ctx.Err() != nil
			cancel()
			err = errors.Join(err, <-stopped)
			if ending {
				log.Info("borte-proxy is stopping")
				return nil
			}
			return fmt.Errorf("a listener stopped: %w", err)
		}
	}
}
