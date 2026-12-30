//go:build linux

package main

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/denyfirst/borte/internal/install"
	"github.com/denyfirst/borte/internal/updates"
)

// Root's command asks borte-updates itself, and says what came of it. A
// borte-updates that is not there, or is not root's, is no answer, nor is
// Ctrl+C.
func TestRootsLookGoesToBorteUpdates(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("borte-updates does not serve a borted that is root")
	}
	path := filepath.Join(t.TempDir(), "updates.sock")
	ln, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: path, Net: "unixpacket"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error, 1)
	go func() {
		served <- updates.Serve(ctx, updates.Config{BortedUID: me(), Log: slog.New(slog.DiscardHandler),
			Ask: func(context.Context) updates.Answer { return updates.Answer{Result: updates.Found, Release: "v0.2.0"} }}, ln)
	}()
	look := func(ctx context.Context, path string, maker uint32) (string, error) {
		var out strings.Builder
		err := lookForNewer(ctx, &out, updates.NewClient(path, maker), "v0.2.0")
		return out.String(), err
	}
	if out, err := look(t.Context(), path, me()); err != nil || out != "   Asking GitHub\n\nThis gate runs v0.2.0, the newest release.\n" {
		t.Errorf("%q, %v", out, err)
	}
	for what, c := range map[string]struct {
		path  string
		maker uint32
	}{"not there": {path + "x", me()}, "another user's": {path, me() + 1}} {
		if _, err := look(t.Context(), c.path, c.maker); err == nil || !strings.HasPrefix(err.Error(), "borte-updates does not answer (") || !strings.HasSuffix(err.Error(), "See: journalctl -u borte-updates") {
			t.Errorf("one that is %s: %v", what, err)
		}
	}
	stopped, stop := context.WithCancel(t.Context())
	stop()
	if _, err := look(stopped, path, me()); err == nil || err.Error() != "cancelled" {
		t.Errorf("after Ctrl+C: %v", err)
	}
	if cancel(); <-served != nil {
		t.Error("borte-updates failed")
	}
}

// Which release the gate runs is asked of the borte that its units name, not
// of the one root typed.
func TestTheGatesOwnReleaseIsCompared(t *testing.T) {
	h := &host{top: t.TempDir()}
	if _, err := h.runs(func(string) (string, error) { return "v0.1.0", nil }); err == nil || !strings.Contains(err.Error(), install.BortedUnit) {
		t.Errorf("without a gate: %v", err)
	}
	unit := h.path(install.UnitDir + "/" + install.BortedUnit)
	if err := errors.Join(os.MkdirAll(filepath.Dir(unit), 0o755), os.WriteFile(unit, []byte("[Service]\nExecStart=/usr/local/sbin/borted -name gate.example.org\n"), 0o644)); err != nil { // #nosec G301 G306 -- a unit is no secret.
		t.Fatal(err)
	}
	asked := ""
	if runs, err := h.runs(func(p string) (string, error) { asked = p; return "v0.1.0", nil }); err != nil || runs != "v0.1.0" || asked != h.path("/usr/local/sbin/borte") {
		t.Errorf("%s says %q (%v)", asked, runs, err)
	}
	if _, err := h.runs(func(string) (string, error) { return "", os.ErrPermission }); !errors.Is(err, os.ErrPermission) {
		t.Errorf("a borte that does not say it: %v", err)
	}
}
