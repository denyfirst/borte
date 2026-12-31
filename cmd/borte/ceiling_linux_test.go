//go:build linux

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/denyfirst/borte/internal/ceiling"
	"github.com/denyfirst/borte/internal/install"
)

// ceilingGate is a gate on the stand that root changed since: a drop-in, a
// comment in the ceiling and a line in a unit the ceiling is nothing to.
func ceilingGate(t *testing.T) *stand {
	t.Helper()
	s := newStand(t, "0")
	gateOn(t, s)
	s.running[install.NoticeUnit] = true // somebody asked it something
	unit := install.UnitDir + "/" + install.BortedUnit
	if err := os.Mkdir(s.path(unit)+".d", 0o755); err != nil { // #nosec G301 -- as root makes it.
		t.Fatal(err)
	}
	put(t, s.path(unit)+".d/mine.conf", []byte("[Service]\nMemoryMax=1G\n"), 0o644)
	for _, p := range []string{unit, install.CeilingPath} {
		b, err := os.ReadFile(s.path(p))
		if err != nil {
			t.Fatal(err)
		}
		put(t, s.path(p), append(b, "# root's own\n"...), 0o640)
	}
	return s
}

// startsAgain is how the services of ceilingGate start again: borte-updates,
// which nobody asked anything, does not run and is not started.
var startsAgain = []string{"systemctl daemon-reload",
	"systemctl reset-failed borte-netd.service borte-forwarding.service borted.service borte-proxy.service borte-certd.service borte-notice.service",
	"systemctl restart borte-netd.service borte-forwarding.service borted.service borte-proxy.service borte-certd.service borte-notice.service"}

// changed are the files that are not as was says, new ones too.
func (s *stand) changed(t *testing.T, was map[string]string) (paths []string) {
	t.Helper()
	now := s.asItWas(t)
	for _, p := range slices.Sorted(maps.Keys(now)) {
		if now[p] != was[p] {
			paths = append(paths, strings.TrimSuffix(p, "/"))
		}
	}
	for p := range was {
		if _, there := now[p]; !there {
			t.Errorf("%s is gone", p)
		}
	}
	return paths
}

func change(t *testing.T, s *stand, ctx context.Context, look func() error) (screen string, err error) {
	t.Helper()
	g, err := s.present()
	if err != nil {
		t.Fatal(err)
	}
	var w bytes.Buffer
	next := ceiling.With(g.answers.Ceiling, limits(t, "10.30.0.0/24 tcp 443,5432")[0])
	err = s.changeCeiling(ctx, &w, g, next, look)
	return w.String(), err
}

// A change writes what goes by the ceiling and nothing else, the ceiling
// itself last, and only then starts again, once, what goes by it and runs.
func TestKernelAChangeOfTheCeilingTouchesOnlyWhatGoesByIt(t *testing.T) {
	s := ceilingGate(t)
	was := s.asItWas(t)
	s.ran = nil
	looked := 0
	screen, err := change(t, s, t.Context(), func() error { looked++; return nil })
	if err != nil || looked != 1 || screen != "   Writing the ceiling and the services' units\n   Starting Borte's services again\n" {
		t.Fatalf("%v, %d looks\n%s", err, looked, screen)
	}
	units := []string{install.CertdUnit, install.NoticeUnit, install.ProxyUnit, install.UpdatesUnit}
	want := []string{install.CeilingPath, install.SettingsPath}
	for _, u := range units {
		want = append(want, install.UnitDir+"/"+u)
	}
	slices.Sort(want)
	if got := s.changed(t, was); !slices.Equal(got, want) {
		t.Errorf("changed: %q\nwant %q", got, want)
	}
	now := s.asItWas(t)
	for path, holds := range map[string]string{
		install.CeilingPath:                             "allow 10.20.0.0/16 tcp 22\nallow 10.30.0.0/24 tcp 443,5432\n",
		install.SettingsPath:                            "    \"10.20.0.0/16\",\n    \"10.30.0.0/24\"\n  ],\n",
		install.UnitDir + "/" + install.ProxyUnit:       "IPAddressAllow=10.20.0.0/16 10.30.0.0/24\n",
		install.UnitDir + "/" + install.NoticeUnit:      "10.30.0.0/24",
		install.UnitDir + "/" + install.UpdatesUnit:     "10.30.0.0/24",
		install.UnitDir + "/" + install.CertdUnit:       "10.30.0.0/24",
		install.UnitDir + "/" + install.BortedUnit:      "# root's own\n",
		install.UnitDir + "/borted.service.d/mine.conf": "MemoryMax=1G",
	} {
		if !strings.Contains(now[path+"/"], holds) {
			t.Errorf("%s lacks %q:\n%s", path, holds, now[path+"/"])
		}
	}
	// Who may read the ceiling stays as it was.
	owner := func(all map[string]string) string {
		f := strings.Fields(all[install.CeilingPath+"/"])
		return strings.Join(f[len(f)-2:], " ")
	}
	if owner(now) != "0:4100 100640" {
		t.Errorf("the ceiling is %s", owner(now))
	}
	if got, want := s.ran, append([]string{"ids", "ids", "ids"}, startsAgain...); !slices.Equal(got, want) {
		t.Errorf("ran %q\nwant %q", got, want)
	}
	// The same once more is no change.
	was = s.asItWas(t)
	if _, err := change(t, s, t.Context(), func() error { return nil }); err != nil {
		t.Error(err)
	}
	if got := s.changed(t, was); len(got) != 0 {
		t.Errorf("the same again changed %q", got)
	}
}

// Whatever fails on the way, the gate has the ceiling of before, to the
// letter, and runs.
func TestKernelAChangeOfTheCeilingThatFailsIsPutBack(t *testing.T) {
	bad := errors.New("it did not work")
	fails := func(part string) func(*stand) func() error {
		return func(s *stand) func() error {
			once := true
			s.fail = func(call string) error {
				if once && strings.Contains(call, part) {
					once = false
					return bad
				}
				return nil
			}
			return func() error { return nil }
		}
	}
	for name, breaks := range map[string]func(*stand) func() error{
		"systemd reads no units":   fails("daemon-reload"),
		"a service does not start": fails("systemctl restart"),
		"another does not": func(s *stand) func() error {
			run, restarts := s.run, 0
			s.run = func(name string, args ...string) error {
				if args[0] == "restart" {
					restarts++
				}
				if args[0] == "is-active" && args[len(args)-1] == install.NoticeUnit && restarts == 1 {
					return bad
				}
				return run(name, args...)
			}
			return func() error { return nil }
		},
		"the gate fails its look": func(*stand) func() error {
			looks := 0
			return func() error {
				if looks++; looks == 1 {
					return bad
				}
				return nil
			}
		},
		"a unit cannot be written":    nil,
		"the ceiling cannot be":       nil,
		"Ctrl+C while it is written":  nil,
		"Ctrl+C while the gate looks": nil,
	} {
		t.Run(name, func(t *testing.T) {
			s := ceilingGate(t)
			was := s.asItWas(t)
			ctx, stop := context.WithCancel(t.Context())
			defer stop()
			look, want := func() error { return nil }, bad.Error()
			inTheWay := ""
			switch name {
			case "a unit cannot be written":
				inTheWay, want = install.UnitDir+"/."+install.UpdatesUnit+".borte-new/x", "directory not empty"
			case "the ceiling cannot be":
				inTheWay, want = filepath.Dir(install.CeilingPath)+"/.ceiling.borte-new/x", "directory not empty"
			case "Ctrl+C while it is written":
				s.fail = func(call string) error {
					if strings.Contains(call, "daemon-reload") {
						stop()
					}
					return nil
				}
				want = errStopped.Error()
			case "Ctrl+C while the gate looks":
				look, want = func() error { stop(); return nil }, errStopped.Error()
			case "another does not":
				look, want = breaks(s), install.NoticeUnit+" did not start"
			default:
				look = breaks(s)
			}
			if inTheWay != "" { // a folder where the new file goes first
				if err := os.MkdirAll(s.path(inTheWay), 0o755); err != nil { // #nosec G301 -- the test's own.
					t.Fatal(err)
				}
			}
			s.ran = nil
			ceilingWas, err := os.Stat(s.path(install.CeilingPath))
			if err != nil {
				t.Fatal(err)
			}
			screen, err := change(t, s, ctx, look)
			said := "\n   That did not work. Putting the ceiling back…\n"
			if errors.Is(err, errStopped) {
				said = "\n\n   Stopped. Putting the ceiling back…\n"
			}
			if err == nil || !strings.Contains(err.Error(), want) || !strings.HasSuffix(screen, said) {
				t.Fatalf("%v\n%s", err, screen)
			}
			if inTheWay != "" {
				if err := os.RemoveAll(s.path(filepath.Dir(inTheWay))); err != nil {
					t.Fatal(err)
				}
			}
			if !strings.HasSuffix(err.Error(), "\nThe ceiling is as it was, and the gate runs") {
				t.Errorf("says %v", err)
			}
			if got := s.changed(t, was); len(got) != 0 {
				t.Errorf("not put back: %q", got)
			}
			if n := len(startsAgain); len(s.ran) < n || !slices.Equal(s.ran[len(s.ran)-n:], startsAgain) {
				t.Errorf("the services did not start with it again: %q", s.ran)
			}
			// The ceiling goes last: a unit that cannot be written leaves it alone.
			if now, err := os.Stat(s.path(install.CeilingPath)); err != nil || name == "a unit cannot be written" && !os.SameFile(now, ceilingWas) {
				t.Errorf("the ceiling was written before the units: %v", err)
			}
		})
	}
}

// A gate that cannot come back says so, and what to do.
func TestKernelACeilingThatCannotBePutBackIsSaidSo(t *testing.T) {
	bad := errors.New("it did not work")
	s := ceilingGate(t)
	was := s.asItWas(t)
	s.fail = func(call string) error {
		if strings.Contains(call, "systemctl restart") {
			return bad
		}
		return nil
	}
	_, err := change(t, s, t.Context(), func() error { return nil })
	if err == nil || !strings.Contains(err.Error(), "\nThe ceiling is as it was, but not all of the gate runs: ") {
		t.Errorf("says %v", err)
	}
	if got := s.changed(t, was); len(got) != 0 {
		t.Errorf("the files are not as they were: %q", got)
	}

	// Every service that is started again starts, and another does not run.
	s = ceilingGate(t)
	looks := 0
	_, err = change(t, s, t.Context(), func() error { looks++; return fmt.Errorf("look %d: %w", looks, bad) })
	if err == nil || err.Error() != "look 1: it did not work\nThe ceiling is as it was, but not all of the gate runs: look 2: it did not work" {
		t.Errorf("says %v", err)
	}

	// One file cannot be written back. The others are, and it is named.
	s = ceilingGate(t)
	was = s.asItWas(t)
	way := install.UnitDir + "/." + install.UpdatesUnit + ".borte-new"
	_, err = change(t, s, t.Context(), func() error {
		return errors.Join(bad, os.MkdirAll(s.path(way+"/x"), 0o755)) // #nosec G301 -- the test's own.
	})
	if err == nil || !strings.Contains(err.Error(), "\nThe ceiling could not be put back: "+install.UnitDir+"/"+install.UpdatesUnit+": ") ||
		!strings.HasSuffix(err.Error(), "Run the command once more, or see how the gate stands: sudo borte check") {
		t.Errorf("says %v", err)
	}
	if err := os.RemoveAll(s.path(way)); err != nil {
		t.Fatal(err)
	}
	if got := s.changed(t, was); !slices.Equal(got, []string{install.UnitDir + "/" + install.UpdatesUnit}) {
		t.Errorf("not as they were: %q", got)
	}
	if last := s.ran[len(s.ran)-1]; last != startsAgain[2] {
		t.Errorf("the services were left as they were: %q", s.ran)
	}
}

// Nothing is written on a gate that is not whole, or when Ctrl+C came first.
func TestKernelAChangeOfTheCeilingBeginsOnlyOnAWholeGate(t *testing.T) {
	s := ceilingGate(t)
	if err := os.Remove(s.path(install.UnitDir + "/" + install.NoticeUnit)); err != nil {
		t.Fatal(err)
	}
	was := s.asItWas(t)
	s.ran = nil
	if screen, err := change(t, s, t.Context(), func() error { return nil }); err == nil || screen != "" ||
		err.Error() != install.UnitDir+"/"+install.NoticeUnit+" is not there, so this gate is not whole. Nothing changed" {
		t.Errorf("%v\n%s", err, screen)
	}
	link := s.path(install.UnitDir + "/" + install.NoticeUnit)
	if err := os.Symlink("/etc/shadow", link); err != nil {
		t.Fatal(err)
	}
	if screen, err := change(t, s, t.Context(), func() error { return nil }); err == nil || screen != "" {
		t.Errorf("a link in a unit's place: %v\n%s", err, screen)
	}
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	if got := s.changed(t, was); len(got) != 0 || slices.ContainsFunc(s.ran, func(c string) bool { return strings.HasPrefix(c, "systemctl") }) {
		t.Errorf("changed %q, ran %q", got, s.ran)
	}

	s = ceilingGate(t)
	was = s.asItWas(t)
	ctx, stop := context.WithCancel(t.Context())
	stop()
	if screen, err := change(t, s, ctx, func() error { return nil }); !errors.Is(err, errStopped) || screen != "" {
		t.Errorf("Ctrl+C before it: %v\n%s", err, screen)
	}
	if got := s.changed(t, was); len(got) != 0 {
		t.Errorf("Ctrl+C before it changed %q", got)
	}
}

func TestOnlyTheGatesOwnBorteChangesItsCeiling(t *testing.T) {
	dir := t.TempDir()
	mine, other, link := filepath.Join(dir, "borte"), filepath.Join(dir, "other"), filepath.Join(dir, "link")
	for _, p := range []string{mine, other} {
		if err := os.WriteFile(p, []byte("the same bytes"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(mine, link); err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(sameProgram(mine, mine), sameProgram(link, mine)); err != nil {
		t.Error(err)
	}
	if err := sameProgram(other, mine); err == nil || err.Error() != "this borte is not the one on the gate. Run that one: sudo "+mine+" ceiling" {
		t.Error(err)
	}
	if err := sameProgram(mine, filepath.Join(dir, "gone")); err == nil {
		t.Error("a gate without its borte is taken")
	}
}

// The services have a while to run again, and no longer.
func TestAGateIsGivenAWhileToRunAgain(t *testing.T) {
	good := func(failed string) string {
		var b strings.Builder
		for _, u := range shownUnits() {
			state := "active"
			if u == failed {
				state = "failed"
			}
			b.WriteString("Id=" + u + "\nActiveState=" + state + "\nUnitFileState=enabled\n\n")
		}
		return b.String()
	}
	asked := 0
	l := lookout{units: func() (string, error) {
		if asked++; asked < 3 {
			return good("borted.service"), nil
		}
		return good(""), nil
	}}
	if err := l.runs(10 * time.Second); err != nil || asked != 3 {
		t.Errorf("%v after %d looks", err, asked)
	}
	l.units = func() (string, error) { return good("borted.service"), nil }
	if err := l.runs(0); err == nil || err.Error() != "borted.service does not run. See why: journalctl -b -u borted" {
		t.Error(err)
	}
	l.units = func() (string, error) { return "", errors.New("no bus") }
	if err := l.runs(time.Hour); err == nil || !strings.Contains(err.Error(), "no bus") {
		t.Error(err)
	}
}
