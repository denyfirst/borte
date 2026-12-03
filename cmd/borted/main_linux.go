//go:build linux

// Command borted serves Borte's pages inside the tunnel: the admin page and,
// in later steps, the unlock page and the resolver. It runs as its own user
// with no capability. systemd binds its listeners on the gateway's tunnel
// addresses and hands them over, and its only way to the kernel is
// borte-netd's main socket.
package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	bolt "go.etcd.io/bbolt"
	"golang.org/x/sys/unix"

	"github.com/denyfirst/borte/internal/activation"
	"github.com/denyfirst/borte/internal/audit"
	"github.com/denyfirst/borte/internal/install"
	"github.com/denyfirst/borte/internal/logsafe"
	"github.com/denyfirst/borte/internal/netclient"
	"github.com/denyfirst/borte/internal/netwire"
	"github.com/denyfirst/borte/internal/pages"
	"github.com/denyfirst/borte/internal/store"
)

func main() {
	cfg, err := parseConfig(os.Args[1:], os.Stderr)
	if err != nil {
		fmt.Fprintln(os.Stderr, "borted:", err)
		os.Exit(2)
	}
	log := slog.New(logsafe.NewHandler(slog.NewTextHandler(os.Stderr, nil)))
	if err := run(cfg, log); err != nil {
		log.Error("borted stopped", "error", err.Error())
		os.Exit(1)
	}
}

// Only this package's tests change these; nothing at run time can.
var (
	// netdUID is the user that made borte-netd's main socket: systemd, as
	// root.
	netdUID uint32
	// httpsPort is the port both listeners must be bound to.
	httpsPort uint16 = install.HTTPSPort
)

func run(cfg config, log *slog.Logger) error {
	if os.Geteuid() == 0 || os.Getuid() == 0 {
		return errors.New("borted must run as its own user with no privilege, not as root")
	}
	// No other process of borted's user, such as root's relay, may read
	// borted's memory or trace it.
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		return fmt.Errorf("protecting borted's memory: %w", err)
	}
	owner := uint32(os.Geteuid()) // #nosec G115 -- a Linux UID fits in uint32.

	db, err := store.Open(cfg.StateDir)
	if err != nil {
		return fmt.Errorf("the store: %w", err)
	}
	defer db.Close()
	checkAudit(db, log)

	certs := pages.NewCertificates(cfg.Name)
	loadCertificate(cfg, owner, certs, log)

	sockets, err := activation.InetSockets(
		activation.Want{Name: install.AdminListener, Kind: activation.TCP, At: netip.AddrPortFrom(cfg.Admin, httpsPort)},
		activation.Want{Name: install.PagesListener, Kind: activation.TCP, At: netip.AddrPortFrom(cfg.Pages, httpsPort)},
	)
	if err != nil {
		return fmt.Errorf("the sockets: %w", err)
	}
	defer sockets.Close()
	netd := netclient.New(cfg.Netd, netdUID)
	defer netd.Close()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	reload := make(chan os.Signal, 1)
	signal.Notify(reload, syscall.SIGHUP)
	defer signal.Stop(reload)

	handler := pages.Guard(cfg.Name, pages.Routes())
	var servers []*http.Server
	stopped := make(chan error, 2)
	for _, listener := range []string{install.AdminListener, install.PagesListener} {
		srv := pages.NewServer(handler, certs, log.With("listener", listener))
		servers = append(servers, srv)
		ln := sockets.TCP[listener]
		go func() { stopped <- srv.ServeTLS(ln, "", "") }()
	}
	if err := activation.Notify("READY=1"); err != nil {
		shutdown(servers)
		return fmt.Errorf("telling systemd it is ready: %w", err)
	}
	log.Info("borted is ready", "name", cfg.Name, "admin", cfg.Admin.String(), "pages", cfg.Pages.String())
	go greetNetd(ctx, netd, log)

	for {
		select {
		case <-reload:
			loadCertificate(cfg, owner, certs, log)
		case err := <-stopped:
			shutdown(servers)
			return fmt.Errorf("a listener stopped: %w", err)
		case <-ctx.Done():
			log.Info("borted is stopping")
			shutdown(servers)
			return nil
		}
	}
}

// checkAudit walks the audit log's chain at start. A broken chain is said
// loudly but does not stop borted: the audit page shows where it breaks.
func checkAudit(db *store.Store, log *slog.Logger) {
	var c audit.Check
	_ = db.View(func(tx *bolt.Tx) error { c = audit.Verify(tx); return nil })
	if c.Whole {
		log.Info("the audit log is whole", "records", c.Records)
		return
	}
	log.Error("the audit log is broken", "records_that_hold", c.Records, "why", c.Why)
}

// loadCertificate reads the pages' certificate at start and on SIGHUP. A
// certificate that is refused never replaces the one in use.
func loadCertificate(cfg config, owner uint32, certs *pages.Certificates, log *slog.Logger) {
	cert, err := pages.ReadCertificate(cfg.StateDir, owner, cfg.Name, time.Now())
	switch {
	case errors.Is(err, fs.ErrNotExist) && certs.Current() == nil:
		log.Warn("borted has no certificate yet, so every handshake is refused until one is in place",
			"certificate", filepath.Join(cfg.StateDir, pages.CertFile), "key", filepath.Join(cfg.StateDir, pages.KeyFile))
	case err != nil:
		log.Error("the certificate was not taken; the one in use, if any, stays", "why", err.Error())
	default:
		certs.Set(cert)
		log.Info("serving the certificate", "name", cfg.Name, "until", cert.Leaf.NotAfter.UTC().Format(time.RFC3339))
	}
}

// greetNetd asks borte-netd once, at start, whether it answers.
func greetNetd(ctx context.Context, netd *netclient.Client, log *slog.Logger) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	reply, err := netd.Ask(ctx, netwire.Request{Verb: netwire.Peers})
	if err != nil || reply.Status != netwire.OK {
		log.Warn("borte-netd does not answer yet; the next request tries again", "status", int(reply.Status))
		return
	}
	log.Info("borte-netd answers", "devices_on_first_page", len(reply.Peers), "more", reply.More)
}

func shutdown(servers []*http.Server) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, s := range servers {
		_ = s.Shutdown(ctx)
	}
}
