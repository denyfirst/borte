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
	owner := uint32(os.Geteuid()) // #nosec G115 -- a Linux UID fits in uint32.
	limit, err := ceiling.Load()
	if err != nil {
		return fmt.Errorf("the ceiling: %w", err)
	}
	gateway := []netip.Addr{cfg.Pages, cfg.Admin, cfg.Places}
	fw, err := firewall.New(firewall.Config{Interface: cfg.Interface, MTU: cfg.MTU, Block: cfg.Block, Pages: cfg.Pages, Admin: cfg.Admin,
		Places: cfg.Places, ProxyUID: cfg.ProxyUID, CertdUID: cfg.CertdUID, NoticeUID: cfg.NoticeUID, UpdatesUID: cfg.UpdatesUID, Resolvers: cfg.Resolvers,
		ForwardOnlyTunnel: cfg.ForwardOnlyTunnel}, time.Now)
	if err != nil {
		return fmt.Errorf("the firewall: %w", err)
	}
	defer fw.Close()
	wg, err := wireguard.Open(wireguard.Config{Interface: cfg.Interface, ListenPort: cfg.ListenPort, MTU: cfg.MTU,
		Block: cfg.Block, Addresses: gateway, KeyDir: cfg.StateDir})
	if err != nil {
		return fmt.Errorf("the tunnel: %w", err)
	}
	defer wg.Close()
	engine, err := netd.NewEngine(limit, netd.Tunnel{Block: cfg.Block, Gateway: gateway}, wg.PublicKey(),
		&kernel.Kernel{Firewall: fw, WireGuard: wg}, time.Now, log)
	if err != nil {
		// The tunnel kept the last run's peers; with nothing to restore
		// them against, none stays.
		return fmt.Errorf("the engine: %w", errors.Join(err, wg.RemovePeers()))
	}
	store := netd.FileStore{Dir: cfg.StateDir, Owner: owner}
	if err := engine.Resume(store); err != nil {
		return fmt.Errorf("restoring the saved state: %w", err)
	}
	engine.SetStore(store)

	sockets, err := activation.SeqpacketListeners("main", "question")
	if err != nil {
		return fmt.Errorf("the sockets: %w", err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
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
