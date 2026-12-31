//go:build linux

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/denyfirst/borte/internal/ceiling"
	"github.com/denyfirst/borte/internal/devices"
	"github.com/denyfirst/borte/internal/install"
	"github.com/denyfirst/borte/internal/rootwire"
)

// runCeiling shows the ceiling, or changes it on a gate that runs ([ADR 0020]).
//
// [ADR 0020]: https://github.com/denyfirst/borte/blob/main/docs/adr/0020-the-first-ten-minutes.md
func runCeiling(c command, stdout io.Writer) error {
	s, err := loadSettings()
	if err != nil {
		return err
	}
	if len(c.add)+len(c.remove) == 0 {
		rules, err := ceilingRules()
		if err != nil {
			return err
		}
		fmt.Fprint(stdout, ceilingShown(rules))
		return nil
	}
	asks := isTerminal(os.Stdin) && isTerminal(os.Stdout)
	bare := slices.IndexFunc(c.add, func(r ceiling.Rule) bool { return r.Proto == 0 })
	if bare >= 0 && !asks {
		n := networkText(c.add[bare].Network)
		return fmt.Errorf("which services at %s? Say it in the same line, such as --add \"%s tcp 22,443\". On a terminal, borte ceiling asks for it", n, n)
	}

	h, err := thisHost()
	if err != nil {
		return err
	}
	if h.upstreams, err = hostResolvers(); err != nil {
		return err
	}
	g, err := h.present()
	if err != nil {
		return err
	}
	if err := h.isMine(g); err != nil {
		return err
	}
	l, err := newLookout()
	if err != nil {
		return err
	}
	own, err := l.here()
	if err != nil {
		return err
	}
	stands := func(within time.Duration) error {
		if err := l.runs(within); err != nil {
			return err
		}
		return tryGate(h.path(g.at["borte"]))
	}
	// Else what goes wrong could not be told from what was wrong before.
	if err := stands(0); err != nil {
		return fmt.Errorf("%w. Nothing changed: the gate has to run before its ceiling changes. See how it stands: sudo borte check", err)
	}
	was := g.answers.Ceiling

	var a questioner
	if asks {
		in := newConsole()
		defer in.close()
		a = questioner{w: stdout, line: func() (string, error) {
			typed, w := in.line(writeFor)
			if w != waitScanned {
				return "", stopped(w)
			}
			return typed, nil
		}}
	}
	if bare >= 0 {
		if err := a.askBare(&c, was, s.Block, own); err != nil {
			return err
		}
	}
	next, err := changeOf(was, c.remove, c.add, s.Block, own)
	if errors.Is(err, errHolds) {
		fmt.Fprintln(stdout, sentenceOf(err))
		return nil
	}
	if err != nil {
		return err
	}
	left, err := leftOutside(was, next)
	if err != nil {
		return err
	}
	if asks {
		fmt.Fprintln(stdout)
	}
	fmt.Fprint(stdout, changeShown(was, next, left))
	if asks {
		if yes, err := a.agreedToChange(); err != nil {
			return err
		} else if !yes {
			return errCancelled
		}
		fmt.Fprintln(stdout)
	}

	// Ctrl+C has the old ceiling put back. A lost terminal does not: root may
	// have come in through this very gate, which goes on without them.
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	lost := make(chan os.Signal, 1)
	signal.Notify(lost, syscall.SIGHUP, syscall.SIGPIPE)
	defer signal.Stop(lost)
	if err := h.changeCeiling(ctx, stdout, g, next, func() error { return stands(settleFor) }); err != nil {
		return err
	}
	fmt.Fprint(stdout, "\n"+painted(stdout, strong, "The ceiling is changed.")+"\n\n")
	fmt.Fprint(stdout, marked(stdout, fine, everyPart))
	mark, text := l.wall()
	fmt.Fprint(stdout, marked(stdout, mark, text))
	if networks := unsent(s.AllowedIPs, s.Block, next); len(networks) != 0 {
		state, err := loadState()
		if err != nil {
			return err
		}
		fmt.Fprint(stdout, notSent(stdout, len(devices.List(state)), networks))
	}
	return nil
}

// sentenceOf is err as a sentence of its own.
func sentenceOf(err error) string {
	s := err.Error()
	return strings.ToUpper(s[:1]) + s[1:] + "."
}

// isMine refuses a borte that is not the one on the gate: its units may not be
// those the gate's programs run by.
func (h *host) isMine(g present) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	return sameProgram(exe, h.path(g.at["borte"]))
}

func sameProgram(mine, theirs string) error {
	a, err := os.Stat(mine)
	if err != nil {
		return err
	}
	b, err := os.Stat(theirs)
	if err != nil {
		return err
	}
	if !os.SameFile(a, b) {
		return fmt.Errorf("this borte is not the one on the gate. Run that one: sudo %s ceiling", theirs)
	}
	return nil
}

// leftOutside asks borted which places next leaves outside. It returns nil when
// the ceiling is longer than a question to borted may be. A change that takes
// nothing out leaves none.
func leftOutside(was, next []ceiling.Rule) (*rootwire.Outside, error) {
	if !slices.ContainsFunc(ceiling.Compare(was, next), func(c ceiling.Change) bool { return c.Fate == ceiling.Went }) {
		return &rootwire.Outside{}, nil
	}
	c, err := limitOf(next)
	if err != nil {
		return nil, err
	}
	req := rootwire.Request{Verb: rootwire.CeilingTry, Ceiling: string(c.Marshal())}
	if _, err := rootwire.EncodeRequest(req); err != nil {
		return nil, nil
	}
	reply, err := askRoot(req)
	if err != nil {
		return nil, fmt.Errorf("which places that leaves outside is not known, so nothing changed: %w", err)
	}
	return reply.Outside, nil
}

// settleFor is how long the services have to run again after a change.
const settleFor = 15 * time.Second

// runs waits up to d until all that should run of Borte does, and says what
// does not.
func (l lookout) runs(d time.Duration) error {
	for end := time.Now().Add(d); ; time.Sleep(200 * time.Millisecond) {
		shown, err := l.units()
		if err != nil {
			return fmt.Errorf("systemd does not say which parts of Borte run: %w", err)
		}
		off := notRunning(shown)
		if len(off) == 0 {
			return nil
		}
		if !time.Now().Before(end) {
			return fmt.Errorf("%s does not run. See why: journalctl -b -u %s", off[0], strings.TrimSuffix(off[0], ".service"))
		}
	}
}

// maxPlanned is more than a unit, the settings or the ceiling ever holds.
const maxPlanned = 1 << 20

// byCeiling are the services that go by the ceiling and always run. What else
// does, such as borte-certd, starts when it is asked. borte-forwarding knows
// nothing of the ceiling, and starts again with borte-netd.
var byCeiling = []string{"borte-netd.service", "borte-forwarding.service", install.BortedUnit, install.ProxyUnit}

// changeCeiling gives the gate g the ceiling next: its file, the settings with
// the networks devices send to, and every unit that fences a service by it.
// Then the services start again. When that does not work, or look says so, or
// ctx ends, all is put back as it was.
func (h *host) changeCeiling(ctx context.Context, stdout io.Writer, g present, next []ceiling.Rule, look func() error) (err error) {
	now, err := h.whole(g, g.lacks)
	if err != nil {
		return err
	}
	g.answers.Ceiling = next
	then, err := h.whole(g, g.lacks)
	if err != nil {
		return err
	}
	var before, after []install.File
	for i, f := range then { // the same files, in the same order
		if f.Content == now[i].Content {
			continue // the ceiling is nothing to it
		}
		text, err := rootFile(h.path(f.Path), 0, maxPlanned)
		if errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("%s is not there, so this gate is not whole. Nothing changed", f.Path)
		}
		if err != nil {
			return err
		}
		after = append(after, f)
		f.Content = string(text) // as it is, whoever wrote it
		before = append(before, f)
	}
	// The ceiling goes last: until it is there the command, run once more, does
	// the whole of it again.
	slices.SortStableFunc(after, func(a, b install.File) int {
		last := func(f install.File) int {
			if f.Path == install.CeilingPath {
				return 1
			}
			return 0
		}
		return last(a) - last(b)
	})
	ids, err := h.ids(install.Users)
	if err != nil {
		return err
	}

	units := h.goBy(after)
	begun := false
	step := oneByOne(ctx, stdout, &err)
	step("   Writing the ceiling and the services' units", func() error {
		begun = true
		return install.Write(h.top, after, ids)
	})
	step("   Starting Borte's services again", func() error {
		if err := h.startAgain(units); err != nil {
			return err
		}
		return look()
	})
	step("", func() error { return nil }) // the last word on Ctrl+C
	if err == nil || !begun {
		return err
	}
	why := "   That did not work."
	if errors.Is(err, errStopped) {
		why = "\n   Stopped." // after the terminal's own ^C
	}
	fmt.Fprintln(stdout, why+" Putting the ceiling back…")
	back := h.asBefore(before, ids)
	up := h.startAgain(units)
	if up == nil {
		up = look()
	}
	if back != nil {
		return fmt.Errorf("%w\nThe ceiling could not be put back: %w. Run the command once more, or see how the gate stands: sudo borte check", err, back)
	}
	if up != nil {
		return fmt.Errorf("%w\nThe ceiling is as it was, but not all of the gate runs: %w", err, up)
	}
	return fmt.Errorf("%w\nThe ceiling is as it was, and the gate runs", err)
}

// asBefore writes what files held before, each by itself: one that cannot be
// written, on a full disk perhaps, keeps none of the others from it.
func (h *host) asBefore(files []install.File, ids install.IDs) error {
	var errs []error
	for _, f := range files {
		if text, err := rootFile(h.path(f.Path), 0, maxPlanned); err == nil && string(text) == f.Content {
			continue
		}
		errs = append(errs, install.Write(h.top, []install.File{f}, ids))
	}
	return errors.Join(errs...)
}

// goBy names the services that have to start again once files are written: those
// that go by the ceiling, and of the others whose unit is among files the ones
// that run now.
func (h *host) goBy(files []install.File) []string {
	units := slices.Clone(byCeiling)
	for _, f := range files {
		if u := filepath.Base(f.Path); strings.HasSuffix(u, ".service") && !slices.Contains(units, u) && h.run("systemctl", "is-active", "--quiet", u) == nil {
			units = append(units, u)
		}
	}
	return units
}

// startAgain starts units again, by what now stands in their files: all in one
// go, since most of them need borte-netd and start again with it.
func (h *host) startAgain(units []string) error {
	if err := h.run("systemctl", "daemon-reload"); err != nil {
		return err
	}
	// Else systemd refuses to start what started five times within ten seconds.
	_ = h.run("systemctl", append([]string{"reset-failed"}, units...)...)
	return h.begin("restart", units)
}
