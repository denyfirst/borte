//go:build linux

// Command borte-certd gets the gate's two certificates from Let's Encrypt
// by DNS-01 ([ADR 0009]): the pages' and the web places'. It talks to the
// internet, as only borte-notice does besides: to the CA, to deSEC and to the
// name servers of the zone it writes in. It runs as its
// own user with no capability, holds the ACME account key and the DNS
// token, and never a certificate's key: borted sends it only a request for
// the pages', and borte-proxy one for the web places', each on a socket of
// its own that systemd hands over, from that one user alone.
//
// [ADR 0009]: https://github.com/denyfirst/borte/blob/main/docs/adr/0009-borte-certd.md
package main

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"

	"golang.org/x/crypto/acme"
	"golang.org/x/sys/unix"

	"github.com/denyfirst/borte/internal/activation"
	"github.com/denyfirst/borte/internal/certd"
	"github.com/denyfirst/borte/internal/credential"
	"github.com/denyfirst/borte/internal/desec"
	"github.com/denyfirst/borte/internal/install"
	"github.com/denyfirst/borte/internal/issuer"
	"github.com/denyfirst/borte/internal/logsafe"
	"github.com/denyfirst/borte/internal/version"
)

// maxRoots bounds the lab's file of CA certificates.
const maxRoots = 1 << 20

func main() {
	if version.Print(os.Stdout, "borte-certd", os.Args[1:]) {
		return
	}
	cfg, err := parseConfig(os.Args[1:], os.Stderr)
	if err != nil {
		fmt.Fprintln(os.Stderr, "borte-certd:", err)
		os.Exit(2)
	}
	log := slog.New(logsafe.NewHandler(slog.NewTextHandler(os.Stderr, nil)))
	if err := run(cfg, log); err != nil {
		log.Error("borte-certd stopped", "error", err.Error())
		os.Exit(1)
	}
}

func run(cfg config, log *slog.Logger) error {
	if os.Geteuid() == 0 || os.Getuid() == 0 {
		return errors.New("borte-certd must run as its own user with no privilege, not as root")
	}
	me := uint32(os.Geteuid()) // #nosec G115 -- a Linux UID fits in uint32.
	if me == cfg.BortedUID || me == cfg.ProxyUID {
		return errors.New("borte-certd must run as a user of its own, not as borted's or borte-proxy's")
	}
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		return fmt.Errorf("protecting borte-certd's memory: %w", err)
	}

	files := certd.Dir{Path: cfg.StateDir, Owner: me}
	key, err := certd.AccountKey(files)
	if err != nil {
		return fmt.Errorf("the account key: %w", err)
	}
	book, err := certd.OpenBook(files)
	if err != nil {
		log.Warn("borte-certd's book could not be read; it starts empty", "error", err.Error())
	}
	roots, err := labRoots(cfg.LabRoots)
	if err != nil {
		return err
	}
	hc := issuer.HTTPClient(roots)
	provider, err := tokenProvider(cfg.DeSEC, hc)
	if err != nil {
		log.Error("the deSEC token kept is not used; orders stop at the token until root gives it again", "error", err.Error())
	}
	if _, ok := provider.(issuer.NoToken); ok {
		log.Info("no deSEC token is kept: a certificate comes with a record written by hand, or once root gives a token")
	}
	dns, err := issuer.NewResolvers(cfg.Resolvers)
	if err != nil {
		return fmt.Errorf("the resolvers: %w", err)
	}
	iss := &issuer.Issuer{
		CA:       &acme.Client{Key: key, DirectoryURL: cfg.Directory, HTTPClient: hc, UserAgent: "borte-certd"},
		Provider: provider,
		DNS:      dns,
		Journal:  certd.Journal{Files: files},
		Waiting:  certd.Waiting{Files: files},
	}

	listeners, err := activation.SeqpacketListeners(install.CertdListener, install.CertdPlacesListener)
	if err != nil {
		return fmt.Errorf("the sockets: %w", err)
	}
	borted, proxy := listeners[install.CertdListener], listeners[install.CertdPlacesListener]
	defer borted.Close()
	defer proxy.Close()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	if err := activation.Notify("READY=1"); err != nil {
		return fmt.Errorf("telling systemd it is ready: %w", err)
	}
	log.Info("borte-certd is ready", "directory", cfg.Directory)
	// What a crash left at deSEC goes first; an order that comes meanwhile
	// waits for the next try, and one that came before it removes it itself.
	go func() {
		switch err := iss.Recover(ctx); {
		case err == nil, errors.Is(err, issuer.ErrBusy):
		case errors.Is(err, issuer.ErrNoToken):
			log.Warn("a challenge record an earlier order wrote stays until root gives a token")
		default:
			log.Warn("a challenge record an earlier order wrote could not be removed yet; the next order tries again")
		}
	}()
	return certd.Serve(ctx, certd.Config{BortedUID: cfg.BortedUID, ProxyUID: cfg.ProxyUID, Name: cfg.Name, Directory: cfg.Directory,
		Orders: iss, Book: book, Log: log}, borted, proxy)
}

// labRoots reads a lab's CA certificates, or returns nil, the system's,
// when there is no file.
func labRoots(file string) (*x509.CertPool, error) {
	if file == "" {
		return nil, nil
	}
	f, err := os.Open(file) // #nosec G304 -- root's unit names the file.
	if err != nil {
		return nil, fmt.Errorf("the lab's CA certificates: %w", err)
	}
	defer f.Close()
	pem, err := io.ReadAll(io.LimitReader(f, maxRoots+1))
	if err != nil || len(pem) > maxRoots {
		return nil, errors.New("the lab's CA certificates cannot be read")
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, errors.New("the lab's file holds no CA certificate")
	}
	return pool, nil
}

// tokenProvider is deSEC with the token systemd hands over, or NoToken
// when root has given none. A token kept that cannot be read is not used:
// the provider is Unreadable, and the error says why, for the journal.
// borte-certd still runs, so root can give the token again, and every
// order says what stopped it.
func tokenProvider(api string, hc *http.Client) (issuer.Provider, error) {
	dir := os.Getenv("CREDENTIALS_DIRECTORY")
	if dir == "" {
		return issuer.NoToken{}, nil
	}
	raw, err := credential.Read(dir, install.TokenCredential, desec.MaxCredential)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return issuer.NoToken{}, nil
	case err != nil:
		return issuer.Unreadable{}, fmt.Errorf("the deSEC token: %w", err)
	}
	id, token, err := desec.FromCredential(raw)
	clear(raw)
	if err != nil {
		return issuer.Unreadable{}, errors.New("the deSEC credential is not a token's ID and the token; give them again with sudo borte certificate --lets-encrypt")
	}
	p, err := desec.NewAt(api, id, token, hc)
	if err != nil {
		return issuer.Unreadable{}, errors.New("the deSEC credential is not a token's ID and the token; give them again with sudo borte certificate --lets-encrypt")
	}
	return p, nil
}
