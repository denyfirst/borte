//go:build linux

// Command borte-notice sends Borte's notices by Telegram or the
// organisation's own mail server ([ADR 0016]). It is the one Borte process
// that holds the bot's token and the mail password. It runs as its own user
// with no capability, and writes every word it sends itself: borted tells it
// only which things happened, how often and when, on a socket of its own, and
// root's command alone asks on another.
//
// [ADR 0016]: https://github.com/denyfirst/borte/blob/main/docs/adr/0016-notices.md
package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/denyfirst/borte/internal/activation"
	"github.com/denyfirst/borte/internal/credential"
	"github.com/denyfirst/borte/internal/install"
	"github.com/denyfirst/borte/internal/logsafe"
	"github.com/denyfirst/borte/internal/notice"
	"github.com/denyfirst/borte/internal/noticed"
	"github.com/denyfirst/borte/internal/version"
)

func main() {
	if version.Print(os.Stdout, "borte-notice", os.Args[1:]) {
		return
	}
	cfg, err := parseConfig(os.Args[1:], os.Stderr)
	if err != nil {
		fmt.Fprintln(os.Stderr, "borte-notice:", err)
		os.Exit(2)
	}
	log := slog.New(logsafe.NewHandler(slog.NewTextHandler(os.Stderr, nil)))
	if err := run(cfg, log); err != nil {
		log.Error("borte-notice stopped", "error", err.Error())
		os.Exit(1)
	}
}

func run(cfg config, log *slog.Logger) error {
	if os.Geteuid() == 0 || os.Getuid() == 0 {
		return errors.New("borte-notice must run as its own user with no privilege, not as root")
	}
	if uint32(os.Geteuid()) == cfg.BortedUID { // #nosec G115 -- a Linux UID fits in uint32.
		return errors.New("borte-notice must run as a user of its own, not as borted's")
	}
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		return fmt.Errorf("protecting borte-notice's memory: %w", err)
	}

	listeners, err := activation.SeqpacketListeners(install.NoticeListener, install.NoticeRootListener)
	if err != nil {
		return fmt.Errorf("the sockets: %w", err)
	}
	borted, root := listeners[install.NoticeListener], listeners[install.NoticeRootListener]
	defer borted.Close()
	defer root.Close()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	if err := activation.Notify("READY=1"); err != nil {
		return fmt.Errorf("telling systemd it is ready: %w", err)
	}
	log.Info("borte-notice is ready")
	return noticed.Serve(ctx, noticed.Config{BortedUID: cfg.BortedUID, Name: cfg.Name,
		Telegram: kept(install.TelegramCredential, log), Mail: kept(install.MailCredential, log),
		Reach: noticed.NewSender(nil), Log: log}, borted, root)
}

// kept is a channel's settings as root's command kept them and systemd hands
// them over, or nil when the channel is off. Settings that cannot be read are
// off too, and the journal says so: borte-notice runs on, so root can give
// them again.
func kept(name string, log *slog.Logger) []byte {
	dir := os.Getenv("CREDENTIALS_DIRECTORY")
	if dir == "" {
		return nil
	}
	settings, err := credential.Read(dir, name, notice.MaxSettings)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		log.Error("a channel's settings cannot be read, so it is off", "credential", name, "error", err.Error())
		return nil
	}
	return settings
}
