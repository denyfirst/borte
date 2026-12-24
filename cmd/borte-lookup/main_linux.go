//go:build linux

// Command borte-lookup passes devices' DNS queries from borted to the
// host's resolvers. borted has no network of its own; this is the one
// process with a way out for DNS. It runs as its own user with no
// capability, no file and no secret, takes queries only from borted's user
// on the socket systemd hands it, and systemd lets it reach only the
// resolvers named on its command line.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/denyfirst/borte/internal/activation"
	"github.com/denyfirst/borte/internal/install"
	"github.com/denyfirst/borte/internal/logsafe"
	"github.com/denyfirst/borte/internal/lookup"
	"github.com/denyfirst/borte/internal/version"
)

func main() {
	if version.Print(os.Stdout, "borte-lookup", os.Args[1:]) {
		return
	}
	cfg, err := parseConfig(os.Args[1:], os.Stderr)
	if err != nil {
		fmt.Fprintln(os.Stderr, "borte-lookup:", err)
		os.Exit(2)
	}
	log := slog.New(logsafe.NewHandler(slog.NewTextHandler(os.Stderr, nil)))
	if err := run(cfg, log); err != nil {
		log.Error("borte-lookup stopped", "error", err.Error())
		os.Exit(1)
	}
}

func run(cfg config, log *slog.Logger) error {
	if os.Geteuid() == 0 || os.Getuid() == 0 {
		return errors.New("borte-lookup must run as its own user with no privilege, not as root")
	}
	if uint32(os.Geteuid()) == cfg.BortedUID { // #nosec G115 -- a Linux UID fits in uint32.
		return errors.New("borte-lookup must run as a user of its own, not as borted's")
	}
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		return fmt.Errorf("protecting borte-lookup's memory: %w", err)
	}
	listeners, err := activation.SeqpacketListeners(install.LookupListener)
	if err != nil {
		return fmt.Errorf("the socket: %w", err)
	}
	ln := listeners[install.LookupListener]
	defer ln.Close()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	if err := activation.Notify("READY=1"); err != nil {
		return fmt.Errorf("telling systemd it is ready: %w", err)
	}
	log.Info("borte-lookup is ready", "resolvers", len(cfg.Upstreams))
	return lookup.Serve(ctx, lookup.Config{BortedUID: cfg.BortedUID, Upstreams: cfg.Upstreams, Log: log}, ln)
}
