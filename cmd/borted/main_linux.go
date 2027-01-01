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
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	bolt "go.etcd.io/bbolt"
	"golang.org/x/sys/unix"

	"github.com/denyfirst/borte/internal/activation"
	"github.com/denyfirst/borte/internal/version"

	"github.com/denyfirst/borte/internal/audit"
	"github.com/denyfirst/borte/internal/auditcopy"
	"github.com/denyfirst/borte/internal/auditsend"
	"github.com/denyfirst/borte/internal/ceiling"
	"github.com/denyfirst/borte/internal/certclient"
	"github.com/denyfirst/borte/internal/credential"
	"github.com/denyfirst/borte/internal/grants"
	"github.com/denyfirst/borte/internal/install"
	"github.com/denyfirst/borte/internal/issuer"
	"github.com/denyfirst/borte/internal/keypair"
	"github.com/denyfirst/borte/internal/logsafe"
	"github.com/denyfirst/borte/internal/lookup"
	"github.com/denyfirst/borte/internal/netclient"
	"github.com/denyfirst/borte/internal/netwire"
	"github.com/denyfirst/borte/internal/newest"
	"github.com/denyfirst/borte/internal/noticeclient"
	"github.com/denyfirst/borte/internal/pages"
	"github.com/denyfirst/borte/internal/passkey"
	"github.com/denyfirst/borte/internal/proxyclient"
	"github.com/denyfirst/borte/internal/renew"
	"github.com/denyfirst/borte/internal/resolver"
	"github.com/denyfirst/borte/internal/seal"
	"github.com/denyfirst/borte/internal/session"
	"github.com/denyfirst/borte/internal/store"
	"github.com/denyfirst/borte/internal/updates"
	"github.com/denyfirst/borte/internal/window"
)

func main() {
	if version.Print(os.Stdout, "borted", os.Args[1:]) {
		return
	}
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
	// These are the users that made borte-netd's main socket, borte-lookup's
	// socket, borte-certd's, borte-proxy's, borte-notice's, borte-log's and
	// borte-updates': systemd, as root.
	netdUID, lookupUID, certdUID, proxyUID, noticeUID, logUID, updatesUID uint32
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
	if err := noteRelease(db, time.Now(), version.Release()); err != nil {
		log.Error("the audit log does not say which release runs", "why", err.Error())
	}
	if err := noteCeiling(db, ceil, settings.AllowedIPs, time.Now()); err != nil {
		log.Error("the audit log may not say that the ceiling changed", "why", err.Error())
	}
	// What runs beside the listeners ends before the store closes.
	var bg sync.WaitGroup
	defer bg.Wait()

	certs := keypair.NewHolder(cfg.Name, cfg.StateDir, owner, keypair.PagesFiles, log)
	certs.Load()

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
		Names: cfg.names(), IsAdmin: adminSet.has, Lookup: lookup.NewClient(cfg.Lookup, lookupUID), Asked: adminSet.asked, Log: log.With("part", "resolver"),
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
		get := keypair.Getter{Name: cfg.Name, Certd: certd, Keep: certs.Keep, Now: time.Now}
		renewer = newRenewer(issuer.Pages, cfg.Name, db, certd, log.With("part", "certificate"))
		renewer.Current = func(context.Context) (*x509.Certificate, error) { return leafOf(certs.Current()), nil }
		renewer.Get = get.Get
	}
	// borte-proxy, when borted runs with it, opens the web places: the
	// Places page offers them, and the gate's page shows their certificate.
	var web *webSide
	if cfg.Proxy != "" {
		web = newWebSide(cfg.Name, db, netd, proxyclient.New(cfg.Proxy, proxyUID, cfg.Name), certd, log)
		web.follow(renewer)
	}
	// The gate's page asks the renewer only when there is one.
	var pictures pictured
	var renewing func(record func() error) error
	if renewer != nil {
		pictures = renewer
		renewing = func(record func() error) error {
			return renewNow(ctx, db.View, issuer.Pages, func() *x509.Certificate { return leafOf(certs.Current()) }, renewer, record)
		}
	}
	pagesCard := func(tx *bolt.Tx) pages.Cert { return certCard(tx, issuer.Pages, leafOf(certs.Current()), pictures) }
	// What the gate tells outside the pages, while root has notices on.
	cards := certCards{func(tx *bolt.Tx) (pages.Cert, bool) { return pagesCard(tx), true }}
	hand := handAsker{{cards[0], renewer}}
	if web != nil {
		cards = append(cards, web.card)
		hand = append(hand, handAsker{{web.card, web.renewer}}...)
	}
	teller := tellerOf(db, noticeclient.New(cfg.Notice, noticeUID), cards, log)
	// The audit log's copy on another machine, while root has it on.
	copier := &auditcopy.Copier{Store: db, Sender: auditsend.NewClient(cfg.Log, logUID), Now: time.Now, Log: log.With("part", "audit copy")}
	// A look for a newer release each day, once an admin turned that on.
	looker := &newest.Looker{Store: db, Updates: updates.NewClient(cfg.Updates, updatesUID), Running: version.Release(), Now: time.Now, Log: log.With("part", "updates")}
	// Between borted's own reads of the devices, those for a page that
	// watches one. A read that fails is told by the next of borted's own.
	watching := &watch{read: func() { _, _, _ = adminSet.read(ctx, netd) }, now: time.Now}
	// One set of passkey challenges for both listeners, so its bound holds
	// for all of them.
	passkeys := passkey.NewChallenges(time.Now)
	// The admin listener serves the admin pages and their sessions; the
	// pages' listener serves the unlock page, and never reads a session.
	admin := pages.AdminConfig{Name: cfg.Name, Store: db, Keys: keys, Sessions: sessions,
		InSet: adminSet.holds, Revoked: adminSet.drop, Added: adminSet.add, Ceiling: ceil, Grants: syncer, Windows: windows,
		Enrol:       pages.Enrolment{Endpoint: settings.Peer(), DNS: settings.Pages, AllowedIPs: settings.AllowedIPs, Addrs: install.DeviceAddrs(settings.Block)},
		Gate:        pages.Gate{Block: settings.Block, Installed: settings.Installed},
		Release:     version.Release(),
		Certificate: pagesCard,
		RenewNow:    renewing,
		Signs:       adminSet.remembered, Fresh: watching.fresh,
		Peers: adminSet.peers, Now: time.Now, Log: log.With("part", "admin pages"), Passkeys: passkeys}
	device := pages.DeviceConfig{Name: cfg.Name, Store: db, Keys: keys, Ceiling: ceil, Windows: windows,
		Peers: adminSet.peers, Now: time.Now, Log: log.With("part", "unlock page"), Passkeys: passkeys}
	if web != nil {
		web.offer(ctx, &admin, &device)
	}
	if renewer != nil {
		admin.AskRecord = func(record func() error) error { return hand.ask(ctx, db.View, time.Now(), record) }
	}
	adminPages, unlockPage := pages.AdminRoutes(admin), pages.DeviceRoutes(device)
	handlers := []struct {
		listener string
		h        http.Handler
	}{{install.AdminListener, pages.Guard(cfg.Name, adminPages)}, {install.PagesListener, pages.Guard(cfg.Name, unlockPage)}}
	var servers []*http.Server
	stopped := make(chan error, 5)
	for _, l := range handlers {
		srv := pages.NewServer(l.h, certs.Certificates, log.With("listener", l.listener))
		servers = append(servers, srv)
		ln := sockets.TCP[l.listener]
		go func() { stopped <- srv.ServeTLS(ln, "", "") }()
	}
	// The resolver stops with ctx; before that, its stopping is a failure.
	go func() { stopped <- dns.ServeUDP(ctx, sockets.UDP[install.DNSDatagram]) }()
	go func() { stopped <- dns.ServeTCP(ctx, sockets.TCP[install.DNSStream]) }()
	// Root's socket stops with ctx too, after root's certificate requests.
	rootSide := &root{cfg: cfg, db: db, keys: keys, netd: netd, set: adminSet, grants: syncer, sessions: sessions, renewer: renewer,
		devices: admin, leaf: func() *x509.Certificate { return leafOf(certs.Current()) }, limit: ceil, copier: copier, log: log.With("part", "root"), now: time.Now}
	if certd != nil {
		rootSide.certd = certd
	}
	if web != nil {
		rootSide.placesRenewer = web.renewer
	}
	bg.Go(func() { stopped <- rootSide.serve(ctx, sockets.Unix[install.RootListener]) })
	if err := activation.Notify("READY=1"); err != nil {
		shutdown(servers)
		return fmt.Errorf("telling systemd it is ready: %w", err)
	}
	log.Info("borted is ready", "name", cfg.Name, "admin", cfg.Admin.String(), "pages", cfg.Pages.String(), "places", cfg.Places.String())
	go adminSet.keep(ctx, netd, peersEvery, log)
	bg.Go(func() { teller.Run(ctx) })
	bg.Go(func() { copier.Run(ctx) })
	bg.Go(func() { looker.Run(ctx) })
	if renewer != nil {
		bg.Go(func() { renewer.Run(ctx) })
	}
	if web != nil {
		bg.Go(func() { web.run(ctx) })
	}

	for {
		select {
		case <-reload:
			certs.Load()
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

func shutdown(servers []*http.Server) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, s := range servers {
		_ = s.Shutdown(ctx)
	}
}
