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
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	bolt "go.etcd.io/bbolt"
	"golang.org/x/sys/unix"

	"github.com/denyfirst/borte/internal/activation"
	"github.com/denyfirst/borte/internal/audit"
	"github.com/denyfirst/borte/internal/ceiling"
	"github.com/denyfirst/borte/internal/certclient"
	"github.com/denyfirst/borte/internal/credential"
	"github.com/denyfirst/borte/internal/grants"
	"github.com/denyfirst/borte/internal/install"
	"github.com/denyfirst/borte/internal/issuer"
	"github.com/denyfirst/borte/internal/logsafe"
	"github.com/denyfirst/borte/internal/lookup"
	"github.com/denyfirst/borte/internal/netclient"
	"github.com/denyfirst/borte/internal/netwire"
	"github.com/denyfirst/borte/internal/pages"
	"github.com/denyfirst/borte/internal/passkey"
	"github.com/denyfirst/borte/internal/privfile"
	"github.com/denyfirst/borte/internal/renew"
	"github.com/denyfirst/borte/internal/resolver"
	"github.com/denyfirst/borte/internal/seal"
	"github.com/denyfirst/borte/internal/session"
	"github.com/denyfirst/borte/internal/store"
	"github.com/denyfirst/borte/internal/window"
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
	// netdUID, lookupUID and certdUID are the users that made borte-netd's
	// main socket, borte-lookup's socket and borte-certd's socket: systemd,
	// as root.
	netdUID, lookupUID, certdUID uint32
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
	if from := db.From(); from != store.SchemaVersion {
		log.Info("the store was converted, and an earlier borted cannot open it now", "from_version", from, "to_version", store.SchemaVersion)
	}
	checkAudit(db, log)
	// What runs beside the listeners ends before the store closes.
	var bg sync.WaitGroup
	defer bg.Wait()

	certs := &pagesCert{cfg: cfg, owner: owner, certs: pages.NewCertificates(cfg.Name), log: log}
	certs.load()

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
	// Each window borte-netd takes is said on the pages at once.
	windows := &window.Windows{Store: db, Ceiling: ceil, Netd: netd, Now: time.Now, Log: log.With("part", "windows"), Taken: adminSet.window}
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

	// borte-certd, when borted runs with it: the renewer and root's
	// certificate requests ask it.
	var renewer *renew.Renewer
	var certd *certclient.Client
	if cfg.Certd != "" {
		certd = certclient.New(cfg.Certd, certdUID)
		renewer = newRenewer(cfg, db, certd, certs, log)
	}
	// The gate's page asks the renewer only when there is one.
	var pictures pictured
	var renewing func(record func() error) error
	if renewer != nil {
		pictures = renewer
		renewing = func(record func() error) error { return renewNow(ctx, db.View, certs.certs.Current, renewer, record) }
	}
	// One set of passkey challenges for both listeners, so its bound holds
	// for all of them.
	passkeys := passkey.NewChallenges(time.Now)
	// The admin listener serves the admin pages and their sessions; the
	// pages' listener serves the unlock page, and never reads a session.
	adminPages := pages.AdminRoutes(pages.AdminConfig{Name: cfg.Name, Store: db, Keys: keys, Sessions: sessions,
		InSet: adminSet.holds, Revoked: adminSet.drop, Ceiling: ceil, Grants: syncer, Windows: windows,
		Enrol:       pages.Enrolment{Endpoint: settings.Peer(), DNS: settings.Pages, AllowedIPs: settings.AllowedIPs, Addrs: install.DeviceAddrs(settings.Block)},
		Gate:        pages.Gate{Block: settings.Block, Installed: settings.Installed},
		Certificate: func(tx *bolt.Tx) pages.Cert { return certCard(tx, certs.certs.Current, pictures) },
		RenewNow:    renewing,
		Peers:       adminSet.peers, Now: time.Now, Log: log.With("part", "admin pages"), Passkeys: passkeys})
	unlockPage := pages.DeviceRoutes(pages.DeviceConfig{Name: cfg.Name, Store: db, Keys: keys, Ceiling: ceil, Windows: windows,
		Peers: adminSet.peers, Now: time.Now, Log: log.With("part", "unlock page"), Passkeys: passkeys})
	handlers := []struct {
		listener string
		h        http.Handler
	}{{install.AdminListener, pages.Guard(cfg.Name, adminPages)}, {install.PagesListener, pages.Guard(cfg.Name, unlockPage)}}
	var servers []*http.Server
	stopped := make(chan error, 5)
	for _, l := range handlers {
		srv := pages.NewServer(l.h, certs.certs, log.With("listener", l.listener))
		servers = append(servers, srv)
		ln := sockets.TCP[l.listener]
		go func() { stopped <- srv.ServeTLS(ln, "", "") }()
	}
	// The resolver stops with ctx; before that, its stopping is a failure.
	go func() { stopped <- dns.ServeUDP(ctx, sockets.UDP[install.DNSDatagram]) }()
	go func() { stopped <- dns.ServeTCP(ctx, sockets.TCP[install.DNSStream]) }()
	// Root's socket stops with ctx too, after root's certificate requests.
	rootSide := &root{cfg: cfg, db: db, keys: keys, netd: netd, set: adminSet, grants: syncer, sessions: sessions, renewer: renewer, log: log.With("part", "root"), now: time.Now}
	if certd != nil {
		rootSide.certd = certd
	}
	bg.Go(func() { stopped <- rootSide.serve(ctx, sockets.Unix[install.RootListener]) })
	if err := activation.Notify("READY=1"); err != nil {
		shutdown(servers)
		return fmt.Errorf("telling systemd it is ready: %w", err)
	}
	log.Info("borted is ready", "name", cfg.Name, "admin", cfg.Admin.String(), "pages", cfg.Pages.String(), "places", cfg.Places.String())
	go adminSet.keep(ctx, netd, peersEvery, log)
	if renewer != nil {
		bg.Go(func() { renewer.Run(ctx) })
	}

	for {
		select {
		case <-reload:
			certs.load()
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

// pagesCert holds the pages' certificate and its files in borted's
// directory. Reading the files again and keeping a new certificate take
// turns, so a certificate read before a new one was kept never replaces
// it.
type pagesCert struct {
	mu    sync.Mutex
	cfg   config
	owner uint32
	certs *pages.Certificates
	log   *slog.Logger
}

// load reads the pages' certificate at start and on SIGHUP. A certificate
// that is refused never replaces the one in use.
func (p *pagesCert) load() {
	p.mu.Lock()
	defer p.mu.Unlock()
	cert, err := pages.ReadCertificate(p.cfg.StateDir, p.owner, p.cfg.Name, time.Now())
	switch {
	case errors.Is(err, fs.ErrNotExist) && p.certs.Current() == nil:
		p.log.Warn("borted has no certificate yet, so every handshake is refused until one is in place",
			"certificate", filepath.Join(p.cfg.StateDir, pages.CertFile), "key", filepath.Join(p.cfg.StateDir, pages.KeyFile))
	case err != nil:
		p.log.Error("the certificate was not taken; the one in use, if any, stays", "why", err.Error())
	default:
		p.certs.Set(cert)
		p.log.Info("serving the certificate", "name", p.cfg.Name, "until", cert.Leaf.NotAfter.UTC().Format(time.RFC3339))
	}
}

// keep writes a new certificate and its key in borted's directory, the key
// first, and serves it. If borted stops between the two, the files do not
// match at the next start; borted then has no certificate, and the
// renewer orders one at once.
func (p *pagesCert) keep(chainPEM, keyPEM []byte, cert *tls.Certificate) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := privfile.Write(p.cfg.StateDir, pages.KeyFile, p.owner, keyPEM); err != nil {
		return err
	}
	if err := privfile.Write(p.cfg.StateDir, pages.CertFile, p.owner, chainPEM); err != nil {
		return err
	}
	p.certs.Set(cert)
	p.log.Info("serving the certificate", "name", p.cfg.Name, "until", cert.Leaf.NotAfter.UTC().Format(time.RFC3339))
	return nil
}

// newRenewer keeps the pages' certificate from Let's Encrypt through
// borte-certd, under the agreement root said yes to.
func newRenewer(cfg config, db *store.Store, certd *certclient.Client, certs *pagesCert, log *slog.Logger) *renew.Renewer {
	return &renew.Renewer{
		Name:  cfg.Name,
		Certd: certd,
		Agreed: func() (issuer.Yes, error) {
			var yes issuer.Yes
			err := db.View(func(tx *bolt.Tx) error {
				var err error
				yes, err = renew.Agreed(tx)
				return err
			})
			return yes, err
		},
		Current: certs.certs.Current,
		Keep:    certs.keep,
		Kept: func(leaf *x509.Certificate) error {
			return db.Update(func(tx *bolt.Tx) error { return renew.Mark(tx, leaf) })
		},
		Record: func(r audit.Record) error {
			return db.Update(func(tx *bolt.Tx) error {
				_, err := audit.Append(tx, r)
				return err
			})
		},
		Now: time.Now,
		Log: log.With("part", "certificate"),
	}
}

func shutdown(servers []*http.Server) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, s := range servers {
		_ = s.Shutdown(ctx)
	}
}
