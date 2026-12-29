//go:build linux

// Command borte-updates asks GitHub which Borte is the newest ([ADR 0019]),
// and checks that denyfirst signed the answer. It asks only when somebody on
// the gate does, once a minute at most, and says nothing of the gate. It runs
// as its own user with no capability, no file and no secret, answers borted
// and root alone on the socket systemd hands it, and ends when nobody asks for
// some minutes. It downloads and installs nothing.
//
// [ADR 0019]: https://github.com/denyfirst/borte/blob/main/docs/adr/0019-a-newer-release.md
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
	"github.com/denyfirst/borte/internal/github"
	"github.com/denyfirst/borte/internal/install"
	"github.com/denyfirst/borte/internal/logsafe"
	"github.com/denyfirst/borte/internal/updates"
	"github.com/denyfirst/borte/internal/version"
)

func main() {
	if version.Print(os.Stdout, "borte-updates", os.Args[1:]) {
		return
	}
	cfg, err := parseConfig(os.Args[1:], os.Stderr)
	if err != nil {
		fmt.Fprintln(os.Stderr, "borte-updates:", err)
		os.Exit(2)
	}
	log := slog.New(logsafe.NewHandler(slog.NewTextHandler(os.Stderr, nil)))
	if err := run(cfg, log); err != nil {
		log.Error("borte-updates stopped", "error", err.Error())
		os.Exit(1)
	}
}

func run(cfg config, log *slog.Logger) error {
	if os.Geteuid() == 0 || os.Getuid() == 0 {
		return errors.New("borte-updates must run as its own user with no privilege, not as root")
	}
	if uint32(os.Geteuid()) == cfg.BortedUID { // #nosec G115 -- a Linux UID fits in uint32.
		return errors.New("borte-updates must run as a user of its own, not as borted's")
	}
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		return fmt.Errorf("protecting borte-updates' memory: %w", err)
	}
	listeners, err := activation.SeqpacketListeners(install.UpdatesListener)
	if err != nil {
		return fmt.Errorf("the socket: %w", err)
	}
	ln := listeners[install.UpdatesListener]
	defer ln.Close()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	if err := activation.Notify("READY=1"); err != nil {
		return fmt.Errorf("telling systemd it is ready: %w", err)
	}
	log.Info("borte-updates is ready")
	return updates.Serve(ctx, updates.Config{BortedUID: cfg.BortedUID, Ask: github.New().Newest, Log: log}, ln)
}
