//go:build linux

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os/signal"
	"path/filepath"
	"slices"
	"syscall"

	"github.com/denyfirst/borte/internal/install"
	"github.com/denyfirst/borte/internal/updates"
)

// runUpdates looks for a newer release ([ADR 0019]). It asks borte-updates, and
// not borted: a newer release may be what mends a borted that is broken, and
// one that was taken over cannot keep it from root. It changes nothing.
//
// [ADR 0019]: https://github.com/denyfirst/borte/blob/main/docs/adr/0019-a-newer-release.md
func runUpdates(stdout io.Writer) error {
	if _, err := loadSettings(); err != nil {
		return err
	}
	runs, err := (&host{top: "/"}).runs(says)
	if err != nil {
		return err
	}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	defer cancel()
	return lookForNewer(ctx, stdout, updates.NewClient(install.UpdatesSocket, rootSocketUID), runs)
}

// runs is the release on the host, which another borte than this one may be of:
// a newer one may lie unpacked beside it.
func (h *host) runs(says func(program string) (string, error)) (string, error) {
	programs := h.programs()
	i := slices.IndexFunc(programs, func(p string) bool { return filepath.Base(p) == "borte" })
	if i < 0 {
		return "", fmt.Errorf("%s names no borted, so which release runs here is not known", install.UnitDir+"/"+install.BortedUnit)
	}
	return says(h.path(programs[i]))
}

// lookForNewer has borte-updates look, and says what that means for a gate
// that runs release runs.
func lookForNewer(ctx context.Context, w io.Writer, borteUpdates *updates.Client, runs string) error {
	fmt.Fprint(w, "   Asking GitHub\n\n")
	a, err := borteUpdates.Newest(ctx)
	if errors.Is(ctx.Err(), context.Canceled) {
		return errors.New("cancelled")
	}
	if err != nil {
		return fmt.Errorf("borte-updates does not answer (%w). See: journalctl -u borte-updates", err)
	}
	return sayNewest(w, runs, a)
}
