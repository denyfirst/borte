//go:build linux

// Command borte-netd is Borte's network helper: the only process that
// touches WireGuard and nftables. It runs as its own user with
// CAP_NET_ADMIN and nothing else, reads the ceiling root wrote, restores
// its saved state into the kernel, and then answers borted and borte-proxy
// on the two sockets systemd hands it.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/denyfirst/borte/internal/activation"
	"github.com/denyfirst/borte/internal/ceiling"
	"github.com/denyfirst/borte/internal/firewall"
	"github.com/denyfirst/borte/internal/kernel"
	"github.com/denyfirst/borte/internal/logsafe"
	"github.com/denyfirst/borte/internal/netd"
	"github.com/denyfirst/borte/internal/version"
	"github.com/denyfirst/borte/internal/wireguard"
)

func main() {
	if version.Print(os.Stdout, "borte-netd", os.Args[1:]) {
		return
	}
	cfg, err := parseConfig(os.Args[1:], os.Stderr)
	if err != nil {
		fmt.Fprintln(os.Stderr, "borte-netd:", err)
		os.Exit(2)
	}
	log := slog.New(logsafe.NewHandler(slog.NewTextHandler(os.Stderr, nil)))
	if err := run(cfg, log); err != nil {
		log.Error("borte-netd stopped", "error", err.Error())
		os.Exit(1)
	}
}

func run(cfg config, log *slog.Logger) error {
	if os.Geteuid() == 0 {
		return fmt.Errorf("borte-netd must run as its own user with CAP_NET_ADMIN, not as root")
	}
	limit, err := ceiling.Load()
	if err != nil {
		return fmt.Errorf("the ceiling: %w", err)
	}
	fw, err := firewall.New(firewall.Config{Interface: cfg.Interface, MTU: cfg.MTU, Block: cfg.Block, Pages: cfg.Pages, Admin: cfg.Admin,
		Places: cfg.Places, ProxyUID: cfg.ProxyUID, CertdUID: cfg.CertdUID, NoticeUID: cfg.NoticeUID, UpdatesUID: cfg.UpdatesUID, Resolvers: cfg.Resolvers,
		ForwardOnlyTunnel: cfg.ForwardOnlyTunnel}, time.Now)
	if err != nil {
		return fmt.Errorf("the firewall: %w", err)
	}
	defer fw.Close()
	wg, err := wireguard.Open(wireguard.Config{Interface: cfg.Interface, ListenPort: cfg.ListenPort, MTU: cfg.MTU,
		Block: cfg.Block, Addresses: gateway(cfg), KeyDir: cfg.StateDir})
	if err != nil {
		return fmt.Errorf("the tunnel: %w", err)
	}
	defer wg.Close()
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	kept := make(chan error, 1)
	go func() {
		kept <- keep(ctx, fw, wg)
		stop()
	}()
	err = serve(ctx, cfg, limit, fw, wg, log)
	stop()
	// With an error systemd starts borte-netd anew, which brings back what
	// devices may reach.
	return errors.Join(err, <-kept)
}

// keep watches Borte's table until ctx ends or the table was lost.
func keep(ctx context.Context, fw *firewall.Firewall, wg *wireguard.Device) error {
	lost, err := fw.Keep(ctx)
	if err != nil {
		// Perhaps no table of Borte's stands, and without one the kernel
		// holds no device to anything. So the tunnel ends until the next
		// start has made both.
		return errors.Join(err, wg.Down())
	}
	if lost {
		return errors.New("somebody cleared this host's nftables rules, Borte's among them: devices reach no place until borte-netd has started anew")
	}
	return nil
}

// serve restores the saved state into the kernel and answers on both sockets
// until ctx ends.
func serve(ctx context.Context, cfg config, limit *ceiling.Ceiling, fw *firewall.Firewall, wg *wireguard.Device, log *slog.Logger) error {
	engine, err := netd.NewEngine(limit, netd.Tunnel{Block: cfg.Block, Gateway: gateway(cfg)}, wg.PublicKey(),
		&kernel.Kernel{Firewall: fw, WireGuard: wg}, time.Now, log)
	if err != nil {
		// The tunnel kept the last run's peers; with nothing to restore
		// them against, none stays.
		return fmt.Errorf("the engine: %w", errors.Join(err, wg.RemovePeers()))
	}
	owner := uint32(os.Geteuid()) // #nosec G115 -- a Linux UID fits in uint32.
	store := netd.FileStore{Dir: cfg.StateDir, Owner: owner}
	if err := engine.Resume(store); err != nil {
		return fmt.Errorf("restoring the saved state: %w", err)
	}
	engine.SetStore(store)

	sockets, err := activation.SeqpacketListeners("main", "question")
	if err != nil {
		return fmt.Errorf("the sockets: %w", err)
	}
	go sweep(ctx, engine, time.Duration(cfg.SweepPeriod)*time.Second, log)
	// The kernel holds the saved state and the sockets are taken: systemd
	// may now let `systemctl start` return. Requests already wait in the
	// sockets' queues.
	if err := activation.Notify("READY=1"); err != nil {
		return fmt.Errorf("telling systemd it is ready: %w", err)
	}
	log.Info("borte-netd is ready", "interface", cfg.Interface, "port", cfg.ListenPort, "block", cfg.Block.String(),
		"forward_only_tunnel", cfg.ForwardOnlyTunnel)
	return netd.Serve(ctx, netd.Config{MainUID: cfg.BortedUID, QuestionUID: cfg.ProxyUID, Handler: engine, Log: log},
		sockets["main"], sockets["question"])
}

// gateway is the tunnel addresses that are Borte's own.
func gateway(cfg config) []netip.Addr { return []netip.Addr{cfg.Pages, cfg.Admin, cfg.Places} }

// sweep ends what has expired, every period. The kernel's own timeouts end
// grants and unlocks without it; sweeping removes expired devices, which
// the kernel cannot time out, and keeps the saved state in step.
func sweep(ctx context.Context, e *netd.Engine, period time.Duration, log *slog.Logger) {
	t := time.NewTicker(period)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := e.Sweep(); err != nil {
				log.Error("netd: a sweep failed; the next one retries")
			}
		}
	}
}
