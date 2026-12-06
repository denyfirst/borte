//go:build linux

// Command borted serves Borte inside the tunnel: the admin page, the pages
// and, on the pages address, the devices' resolver. It runs as its own user
// with no capability and no network of its own. systemd binds its listeners
// on the gateway's tunnel addresses and hands them over; borte-netd's main
// socket is its only way to the kernel, and borte-lookup's socket its only
// way to the host's resolvers.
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
	"github.com/denyfirst/borte/internal/ceiling"
	"github.com/denyfirst/borte/internal/credential"
	"github.com/denyfirst/borte/internal/grants"
	"github.com/denyfirst/borte/internal/install"
	"github.com/denyfirst/borte/internal/logsafe"
	"github.com/denyfirst/borte/internal/lookup"
	"github.com/denyfirst/borte/internal/netclient"
	"github.com/denyfirst/borte/internal/netwire"
	"github.com/denyfirst/borte/internal/pages"
	"github.com/denyfirst/borte/internal/resolver"
	"github.com/denyfirst/borte/internal/seal"
	"github.com/denyfirst/borte/internal/session"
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
	// netdUID and lookupUID are the users that made borte-netd's main
	// socket and borte-lookup's socket: systemd, as root.
	netdUID, lookupUID uint32
	// httpsPort is the port both pages' listeners must be bound to, and
	// dnsPort the resolver's.
	httpsPort uint16 = install.HTTPSPort
	dnsPort   uint16 = install.DNSPort
	// peersEvery is how often the admin-device set is read again, so an
	// admin device's answer follows the set within a minute.
	peersEvery = 30 * time.Second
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

	// The sealing key, which systemd decrypted for borted alone. No child
	// may inherit where it is.
	creds := os.Getenv("CREDENTIALS_DIRECTORY")
	_ = os.Unsetenv("CREDENTIALS_DIRECTORY")
	if creds == "" {
		return errors.New("borted has no sealing key: its unit must load it with LoadCredentialEncrypted=" + seal.Credential + ":" + install.SealCredential)
	}
	keys, err := seal.Load(creds)
	if err != nil {
		return fmt.Errorf("the sealing key systemd passed: %w", err)
	}
	// systemd's copy of the ceiling, for the Places page. borte-netd checks
	// every grant against its own.
	ceil, err := ceiling.FromCredential(creds)
	if err != nil {
		return fmt.Errorf("the ceiling systemd passed (its unit must load it with LoadCredential=%s:%s): %w", ceiling.Credential, ceiling.Path, err)
	}
	// systemd's copy of the settings, for new devices' configurations.
	settings, err := loadSettings(creds, cfg)
	if err != nil {
		return fmt.Errorf("the settings systemd passed (its unit must load them with LoadCredential=%s:%s): %w", install.SettingsCredential, install.SettingsPath, err)
	}

	db, err := store.Open(cfg.StateDir)
	if err != nil {
		return fmt.Errorf("the store: %w", err)
	}
	defer db.Close()
	checkAudit(db, log)

	certs := pages.NewCertificates(cfg.Name)
	loadCertificate(cfg, owner, certs, log)

	sockets, err := activation.Take(
		activation.Want{Name: install.AdminListener, Kind: activation.TCP, At: netip.AddrPortFrom(cfg.Admin, httpsPort)},
		activation.Want{Name: install.PagesListener, Kind: activation.TCP, At: netip.AddrPortFrom(cfg.Pages, httpsPort)},
		activation.Want{Name: install.DNSDatagram, Kind: activation.UDP, At: netip.AddrPortFrom(cfg.Pages, dnsPort)},
		activation.Want{Name: install.DNSStream, Kind: activation.TCP, At: netip.AddrPortFrom(cfg.Pages, dnsPort)},
		activation.Want{Name: install.RootListener, Kind: activation.Seqpacket, Path: cfg.Root},
	)
	if err != nil {
		return fmt.Errorf("the sockets: %w", err)
	}
	defer sockets.Close()
	netd := netclient.New(cfg.Netd, netdUID)
	defer netd.Close()
	sessions := &session.Store{}
	adminSet := &adminDevices{sessions: sessions}
	// borted is the only writer of grants: after each whole read of
	// borte-netd's devices it adopts them and sends what each one lacks.
	syncer := &grants.Syncer{Store: db, Ceiling: ceil, Netd: netd, Now: time.Now, Log: log.With("part", "grants")}
	adminSet.mark = syncer.Mark
	adminSet.seen = func(ctx context.Context, peers []netwire.PeerInfo, mark uint64) {
		keepGrants(ctx, syncer, peers, mark, log)
	}
	dns, err := resolver.New(resolver.Config{
		Names: cfg.names(), IsAdmin: adminSet.has, Lookup: lookup.NewClient(cfg.Lookup, lookupUID), Log: log.With("part", "resolver"),
	})
	if err != nil {
		return fmt.Errorf("the resolver: %w", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	reload := make(chan os.Signal, 1)
	signal.Notify(reload, syscall.SIGHUP)
	defer signal.Stop(reload)

	// The admin listener serves the admin pages and their sessions; the
	// pages' listener never reads a session.
	adminPages := pages.AdminRoutes(pages.AdminConfig{Name: cfg.Name, Store: db, Keys: keys, Sessions: sessions,
		InSet: adminSet.holds, Revoked: adminSet.drop, Ceiling: ceil, Grants: syncer,
		Enrol: pages.Enrolment{Endpoint: settings.Peer(), DNS: settings.Pages, AllowedIPs: settings.AllowedIPs, Addrs: install.DeviceAddrs(settings.Block)},
		Gate:  pages.Gate{Block: settings.Block, Installed: settings.Installed},
		Peers: adminSet.peers, Now: time.Now, Log: log.With("part", "admin pages")})
	handlers := []struct {
		listener string
		h        http.Handler
	}{{install.AdminListener, pages.Guard(cfg.Name, adminPages)}, {install.PagesListener, pages.Guard(cfg.Name, pages.Routes())}}
	var servers []*http.Server
	stopped := make(chan error, 5)
	for _, l := range handlers {
		srv := pages.NewServer(l.h, certs, log.With("listener", l.listener))
		servers = append(servers, srv)
		ln := sockets.TCP[l.listener]
		go func() { stopped <- srv.ServeTLS(ln, "", "") }()
	}
	// The resolver stops with ctx; before that, its stopping is a failure.
	go func() { stopped <- dns.ServeUDP(ctx, sockets.UDP[install.DNSDatagram]) }()
	go func() { stopped <- dns.ServeTCP(ctx, sockets.TCP[install.DNSStream]) }()
	// Root's socket stops with ctx too.
	rootSide := &root{cfg: cfg, db: db, keys: keys, netd: netd, set: adminSet, sessions: sessions, log: log.With("part", "root"), now: time.Now}
	go func() { stopped <- rootSide.serve(ctx, sockets.Unix[install.RootListener]) }()
	if err := activation.Notify("READY=1"); err != nil {
		shutdown(servers)
		return fmt.Errorf("telling systemd it is ready: %w", err)
	}
	log.Info("borted is ready", "name", cfg.Name, "admin", cfg.Admin.String(), "pages", cfg.Pages.String(), "places", cfg.Places.String())
	go adminSet.keep(ctx, netd, peersEvery, log)

	for {
		select {
		case <-reload:
			loadCertificate(cfg, owner, certs, log)
		case err := <-stopped:
			shutdown(servers)
			if ctx.Err() != nil {
				log.Info("borted is stopping")
				return nil
			}
			return fmt.Errorf("a listener stopped: %w", err)
		case <-ctx.Done():
			log.Info("borted is stopping")
			shutdown(servers)
			return nil
		}
	}
}

// loadSettings reads systemd's copy of the settings, which must name the
// gateway as borted's flags do.
func loadSettings(creds string, cfg config) (install.Settings, error) {
	data, err := credential.Read(creds, install.SettingsCredential, install.MaxSettings)
	if err != nil {
		return install.Settings{}, err
	}
	s, err := install.DecodeSettings(data)
	if err != nil {
		return install.Settings{}, err
	}
	if s.Name != cfg.Name || s.Block != cfg.Block || s.Pages != cfg.Pages || s.Admin != cfg.Admin || s.Places != cfg.Places {
		return install.Settings{}, errors.New("they name another gateway than borted's flags")
	}
	return s, nil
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

func shutdown(servers []*http.Server) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, s := range servers {
		_ = s.Shutdown(ctx)
	}
}
