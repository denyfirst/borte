//go:build linux

// Command borte-log sends the copy of the audit log to the organisation's own
// log server ([ADR 0018]). borted has no network of its own; this is the one
// process with a way to that server. It runs as its own user with no
// capability, no file and no secret, takes records only from borted's user on
// the socket systemd hands it, and systemd lets it reach only the address root
// named.
//
// [ADR 0018]: https://github.com/denyfirst/borte/blob/main/docs/adr/0018-a-copy-of-the-audit-log.md
package main

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/denyfirst/borte/internal/activation"
	"github.com/denyfirst/borte/internal/auditsend"
	"github.com/denyfirst/borte/internal/install"
	"github.com/denyfirst/borte/internal/logsafe"
	"github.com/denyfirst/borte/internal/logserver"
	"github.com/denyfirst/borte/internal/version"
)

func main() {
	if version.Print(os.Stdout, "borte-log", os.Args[1:]) {
		return
	}
	cfg, err := parseConfig(os.Args[1:], os.Getenv(install.LogServerVariable), os.Stderr)
	if err != nil {
		fmt.Fprintln(os.Stderr, "borte-log:", err)
		os.Exit(2)
	}
	log := slog.New(logsafe.NewHandler(slog.NewTextHandler(os.Stderr, nil)))
	if err := run(cfg, log); err != nil {
		log.Error("borte-log stopped", "error", err.Error())
		os.Exit(1)
	}
}

func run(cfg config, log *slog.Logger) error {
	if os.Geteuid() == 0 || os.Getuid() == 0 {
		return errors.New("borte-log must run as its own user with no privilege, not as root")
	}
	if uint32(os.Geteuid()) == cfg.BortedUID { // #nosec G115 -- a Linux UID fits in uint32.
		return errors.New("borte-log must run as a user of its own, not as borted's")
	}
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		return fmt.Errorf("protecting borte-log's memory: %w", err)
	}
	listeners, err := activation.SeqpacketListeners(install.LogListener)
	if err != nil {
		return fmt.Errorf("the socket: %w", err)
	}
	ln := listeners[install.LogListener]
	defer ln.Close()
	roots, err := x509.SystemCertPool()
	if err != nil {
		log.Error("this server's list of public authorities cannot be read, so no public certificate can be checked", "error", err.Error())
		roots = nil
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	if err := activation.Notify("READY=1"); err != nil {
		return fmt.Errorf("telling systemd it is ready: %w", err)
	}
	log.Info("borte-log is ready", "server", cfg.Server.At.String())
	return auditsend.Serve(ctx, auditsend.Config{BortedUID: cfg.BortedUID, Log: log,
		Sender: &logserver.Sender{Gate: cfg.Name, Server: cfg.Server, Roots: roots, Dial: (&net.Dialer{}).DialContext}}, ln)
}
