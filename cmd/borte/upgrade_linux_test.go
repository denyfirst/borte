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
	"syscall"
	"testing"

	"github.com/denyfirst/borte/internal/daily"
	"github.com/denyfirst/borte/internal/install"
)

const oldRelease, newRelease = "v0.1.0", "v0.2.0"

// theDB is borted's database on the stand.
const theDB = install.BortedDir + "/borted.db"

// oldGate puts a gate of an older release on the stand, that people use and
// root changed: another unit's text, one unit fewer, no borte-notice, no
// borte-log and no borte-updates, neither their programs nor their units nor
// their users, a certificate of root's own, a daily backup, a drop-in and a
// comment in the ceiling.
func oldGate(t *testing.T) *stand {
	t.Helper()
	s := newStand(t, "0")
	gateOn(t, s)
	ids, err := s.ids(install.Users)
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range []string{"borte-notice", "borte-updates"} {
		delete(s.people, u)
		delete(s.groups, u)
	}
	for _, p := range []string{"/usr/local/bin/borte-updates", install.UnitDir + "/" + install.UpdatesUnit, install.UnitDir + "/" + install.UpdatesSocketUnit, "/run/borte-updates",
		"/usr/local/bin/borte-notice", install.UnitDir + "/" + install.NoticeUnit,
		install.UnitDir + "/" + install.NoticeSocketUnit, install.UnitDir + "/" + install.NoticeRootSocketUnit,
		"/usr/local/bin/borte-log", install.UnitDir + "/" + install.LogUnit, install.UnitDir + "/" + install.LogSocketUnit} {
		if err := os.Remove(s.path(p)); err != nil {
			t.Fatal(err)
		}
	}
	for path, new := range map[string]string{install.SysusersPath: "u borte-notice - \"Borte notices\" - /usr/sbin/nologin\nu borte-updates - \"Borte updates\" - /usr/sbin/nologin\n",
		install.UnitDir + "/borte-netd.service": " -notice-uid 4104 -updates-uid 4105"} {
		b, err := os.ReadFile(s.path(path))
		if err != nil || strings.Count(string(b), new) != 1 {
			t.Fatalf("%s: %v\n%s", path, err, b)
		}
		put(t, s.path(path), []byte(strings.Replace(string(b), new, "", 1)), 0o644)
	}
	for dir, user := range map[string]string{install.NetdStateDir: "borte-netd", install.BortedDir: "borted", install.CertdDir: "borte-certd", install.BackupDir: "root"} {
		if err := errors.Join(os.Mkdir(s.path(dir), 0o700), os.Chown(s.path(dir), int(ids.Users[user]), int(ids.Groups[user]))); err != nil {
			t.Fatal(err)
		}
	}
	for path, user := range map[string]string{install.NetdStateDir + "/server.key": "borte-netd", theDB: "borted", install.BackupDir + "/" + backupKeys: "root"} {
		put(t, s.path(path), []byte("the old "+filepath.Base(path)), 0o600)
		if err := os.Chown(s.path(path), int(ids.Users[user]), int(ids.Groups[user])); err != nil {
			t.Fatal(err)
		}
	}
	unit := s.path(install.UnitDir + "/" + install.BortedUnit)
	text, err := os.ReadFile(unit) // #nosec G304 -- the test's own.
	if err != nil {
		t.Fatal(err)
	}
	put(t, unit, append([]byte("# as the older release wrote it\n"), text...), 0o644)
	if err := os.Mkdir(unit+".d", 0o755); err != nil { // #nosec G301 -- as root makes it.
		t.Fatal(err)
	}
	put(t, unit+".d/mine.conf", []byte("[Service]\nMemoryMax=1G\n"), 0o644)
	limit, err := os.ReadFile(s.path(install.CeilingPath))
	if err != nil {
		t.Fatal(err)
	}
	put(t, s.path(install.CeilingPath), append(limit, "# the wiki\nallow 10.21.0.0/16 tcp 443\n"...), 0o640)
	off := append(slices.Clone(install.CertdSockets), install.ProxyHTTPUnit, install.UpdatesSocketUnit)
	if err := errors.Join(os.Remove(s.path(install.UnitDir+"/"+install.ProxyHTTPUnit)), s.run("systemctl", append([]string{"disable"}, off...)...),
		s.run("systemctl", append([]string{"stop", install.CertdUnit}, off...)...),
		s.run("systemctl", "enable", install.BackupTimer), s.run("systemctl", "start", install.BackupTimer), s.run("systemctl", "stop", install.CertdUnit)); err != nil {
		t.Fatal(err)
	}
	s.ran = nil
	return s
}

// unpacked is the new release beside the gate on the stand. Trying the gate, it
// changes the database as a newer borted does, and answers with look.
func unpacked(t *testing.T, s *stand, look func() error) newer {
	t.Helper()
	dir := s.path("/root/borte-new")
	if err := os.MkdirAll(dir+"/share/doc/borte", 0o755); err != nil { // #nosec G301 -- as tar makes it.
		t.Fatal(err)
	}
	if err := os.Mkdir(dir+"/bin", 0o755); err != nil { // #nosec G301 -- as above.
		t.Fatal(err)
	}
	put(t, dir+"/share/doc/borte/LICENSE", []byte("AGPL, and more"), 0o644)
	for _, p := range install.Programs {
		put(t, dir+"/bin/"+p, []byte("new "+p), 0o700)
	}
	return newer{dir: dir + "/bin", release: newRelease, look: func(string) error {
		put(t, s.path(theDB), []byte("converted"), 0o600)
		return look()
	}, says: func(program string) (string, error) {
		b, err := os.ReadFile(program) // #nosec G304 -- the test's own.
		if err == nil && !strings.HasPrefix(string(b), "new ") {
			return oldRelease, nil
		}
		return newRelease, err
	}}
}

func works() error { return nil }

// asItWas is all below the stand's top, with each one's owner and mode, but
// the new release beside the gate, and the host's users and groups.
func (s *stand) asItWas(t *testing.T) map[string]string {
	t.Helper()
	out := s.everything(t)
	defer func() {
		for u := range s.people {
			out["the user "+u] = "there"
		}
		for g := range s.groups {
			out["the group "+g] = "there"
		}
	}()
	for p := range out {
		if strings.HasPrefix(p, "/root/") || p == "/root/" {
			delete(out, p)
			continue
		}
		var st syscall.Stat_t
		if err := syscall.Lstat(s.path(strings.TrimSuffix(p, "/")), &st); err != nil {
			t.Fatal(err)
		}
		out[p] += fmt.Sprintf(" %d:%d %o", st.Uid, st.Gid, st.Mode)
	}
	return out
}

func differs(t *testing.T, when string, got, want map[string]string) {
	t.Helper()
	for p := range want {
		if got[p] != want[p] {
			t.Errorf("%s: %s is %.200q, not %.200q", when, p, got[p], want[p])
		}
	}
	for p := range got {
		if _, there := want[p]; !there {
			t.Errorf("%s: %s is there: %.200q", when, p, got[p])
		}
	}
}

// upgraded is what the old gate must be once the new release runs it.
func upgraded(t *testing.T, was map[string]string) map[string]string {
	t.Helper()
	out := maps.Clone(was)
	for _, p := range install.Programs {
		out["/usr/local/bin/"+p+"/"] = "new " + p + " 0:0 100755"
	}
	for _, u := range []string{"borte-notice", "borte-updates"} {
		out["the user "+u], out["the group "+u] = "there", "there"
	}
	out[install.DocDir+"/LICENSE/"] = "AGPL, and more 0:0 100644"
	unit := install.UnitDir + "/" + install.BortedUnit + "/"
	out[unit] = strings.TrimPrefix(out[unit], "# as the older release wrote it\n")
	out[theDB+"/"] = strings.Replace(out[theDB+"/"], "the old borted.db", "converted", 1)
	return out
}

// newUnit fills in the units the old release did not have, those that name the
// new user, and the two that go by the ceiling, which root changed since.
func newUnit(t *testing.T, want, got map[string]string) {
	t.Helper()
	for _, c := range []struct{ path, holds string }{
		{install.SysusersPath, "\nu borte-notice "},
		{install.SysusersPath, "\nu borte-updates "},
		{install.UnitDir + "/borte-netd.service", " -notice-uid 4104 -updates-uid 4105 "}, // the numbers they really have
		{install.UnitDir + "/" + install.UpdatesUnit, "ExecStart=/usr/local/bin/borte-updates -borted-uid 4101\n"},
		{install.UnitDir + "/" + install.UpdatesSocketUnit, "SocketGroup=borted\n"},
		{install.UnitDir + "/" + install.NoticeUnit, "ExecStart=/usr/local/bin/borte-notice -borted-uid 4101 -name " + theGate + "\n"},
		{install.UnitDir + "/" + install.NoticeSocketUnit, "SocketGroup=borted\n"},
		{install.UnitDir + "/" + install.NoticeRootSocketUnit, "SocketMode=0600\n"},
		{install.UnitDir + "/" + install.LogUnit, "ExecStart=/usr/local/bin/borte-log -borted-uid 4101 -name " + theGate + "\n"},
		{install.UnitDir + "/" + install.LogSocketUnit, "SocketGroup=borted\n"},
	} {
		p := c.path + "/"
		if !strings.Contains(got[p], c.holds) || !strings.HasSuffix(got[p], " 0:0 100644") {
			t.Errorf("%s holds no %q: %q", p, c.holds, got[p])
		}
		want[p] = got[p]
	}
	for _, u := range []string{install.CertdUnit, install.ProxyUnit} {
		u = install.UnitDir + "/" + u + "/"
		if strings.Contains(want[u], "10.21.0.0/16") || !strings.Contains(got[u], "10.21.0.0/16") {
			t.Errorf("%s does not go by the ceiling: %q", u, got[u])
		}
		want[u] = got[u]
	}
	p := install.UnitDir + "/" + install.ProxyHTTPUnit + "/"
	if !strings.Contains(got[p], "ListenStream=10.77.0.3:80\n") || !strings.HasSuffix(got[p], " 0:0 100644") {
		t.Errorf("the new release's unit is %q", got[p])
	}
	want[p] = got[p]
	want["/run/borte-updates/"] = got["/run/borte-updates/"]
}

func TestKernelAnUpgradeKeepsTheGate(t *testing.T) {
	s := oldGate(t)
	was, enabled, running := s.asItWas(t), maps.Clone(s.enabled), maps.Clone(s.running)
	var order []string
	next := unpacked(t, s, func() error {
		order = append(order, "look")
		if len(s.enabled) != 0 {
			t.Errorf("a power cut now would start %v", s.enabled)
		}
		if s.running[install.BackupTimer] || s.running[install.CertdSocketUnit] || !s.running[install.ProxyHTTPUnit] || !s.running[install.BortedUnit] ||
			!s.running[install.UpdatesSocketUnit] || !s.running[install.UpdatesUnit] { // nobody may ask it for weeks
			t.Errorf("on trial run %v", s.running)
		}
		if info, err := os.Stat(s.path(install.UpgradeDir)); err != nil || info.Mode().Perm() != 0o700 {
			t.Errorf("the copy: %v, %v", info, err)
		}
		return nil
	})
	next.backup = func(borte string) error {
		order = append(order, "backup")
		if borte != s.path("/usr/local/bin/borte") || !maps.Equal(s.running, running) {
			t.Errorf("a backup by %s, while %v run", borte, s.running)
		}
		return nil
	}
	var out bytes.Buffer
	if err := s.upgrade(context.Background(), &out, next); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(order, []string{"backup", "look"}) {
		t.Errorf("%v", order)
	}
	for _, want := range []string{"Upgrading " + theGate + " from Borte v0.1.0 to v0.2.0.", theGate + " runs Borte v0.2.0 now."} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("%q is not in:\n%s", want, out.String())
		}
	}
	got, want := s.asItWas(t), upgraded(t, was)
	newUnit(t, want, got)
	differs(t, "upgraded", got, want)
	for _, u := range []string{install.ProxyHTTPUnit, install.UpdatesSocketUnit} { // the old release had none
		enabled[u], running[u] = true, true
	}
	delete(s.running, install.CertdUnit)   // the stand's start has it run
	delete(s.running, install.UpdatesUnit) // it ends by itself when nobody asks
	if !maps.Equal(s.enabled, enabled) || !maps.Equal(s.running, running) {
		t.Errorf("enabled: %v\nrun: %v", s.enabled, s.running)
	}
	// Once more: there is nothing to do.
	s.ran = nil
	out.Reset()
	if err := s.upgrade(context.Background(), &out, next); err != nil || !strings.Contains(out.String(), "runs Borte v0.2.0 already") || !slices.Equal(s.ran, []string{"ids"}) {
		t.Errorf("%v, %q, %q", err, out.String(), s.ran)
	}
}

// What only its sockets start is tried too when root turned them on, for else
// nothing starts it before a certificate is due or something is to be told.
// Where they are off, they stay off.
func TestKernelAnUpgradeTriesWhatItsSocketsStart(t *testing.T) {
	for service, sockets := range map[string][]string{install.CertdUnit: install.CertdSockets, install.NoticeUnit: install.NoticeSockets, install.LogUnit: {install.LogSocketUnit}} {
		for _, on := range []bool{true, false} {
			s := oldGate(t)
			if on {
				if err := s.run("systemctl", append([]string{"enable"}, sockets...)...); err != nil {
					t.Fatal(err)
				}
			}
			s.ran = nil
			if err := s.upgrade(context.Background(), &bytes.Buffer{}, unpacked(t, s, works)); err != nil {
				t.Fatal(err)
			}
			if slices.Contains(s.ran, "systemctl start "+service) != on {
				t.Errorf("%s, with its sockets on: %t: %q", service, on, s.ran)
			}
			for _, u := range sockets {
				if s.enabled[u] != on {
					t.Errorf("%s was on: %t, and is after an upgrade: %t", u, on, s.enabled[u])
				}
			}
		}
	}
}

// Until the new release holds, borted finds no borte-log: what it writes in the
// audit log goes with the release if the old one comes back.
func TestKernelAnUpgradeSendsNothingBeforeItHolds(t *testing.T) {
	s := oldGate(t)
	if err := errors.Join(s.run("systemctl", "enable", install.LogSocketUnit), s.run("systemctl", "start", install.LogSocketUnit, install.LogUnit)); err != nil {
		t.Fatal(err)
	}
	next, looks := unpacked(t, s, works), 0
	s.fail = func(call string) error {
		if strings.HasPrefix(call, "systemctl start") && strings.Contains(call, "borted.") && (s.running[install.LogSocketUnit] || s.running[install.LogUnit]) {
			t.Errorf("borted is started with borte-log there: %s", call)
		}
		return nil
	}
	look := next.look
	next.look = func(borte string) error {
		if looks++; s.running[install.LogSocketUnit] || s.running[install.LogUnit] {
			t.Error("borte-log is there while the new release is tried")
		}
		return look(borte)
	}
	if err := s.upgrade(context.Background(), &bytes.Buffer{}, next); err != nil || looks != 1 {
		t.Fatalf("%v, after %d looks", err, looks)
	}
	if !s.enabled[install.LogSocketUnit] || !s.running[install.LogSocketUnit] {
		t.Errorf("the copy stays off: %v, %v", s.enabled, s.running)
	}
}

// Whichever step fails, once: the old release is back and runs, or the new one
// holds and the next upgrade ends what is left.
func TestKernelAnUpgradeThatFailsPutsTheOldReleaseBack(t *testing.T) {
	no := errors.New("no")
	backs, holds := 0, 0
	for at := 1; ; at++ {
		s := oldGate(t)
		was, enabled, running := s.asItWas(t), maps.Clone(s.enabled), maps.Clone(s.running)
		calls, failed := 0, ""
		s.fail = func(call string) error {
			if calls++; calls == at {
				failed = call
				return no
			}
			return nil
		}
		next := unpacked(t, s, works)
		var out bytes.Buffer
		err := s.upgrade(context.Background(), &out, next)
		if failed == "" {
			break // every call has failed once
		}
		delete(s.running, install.CertdUnit)
		when := fmt.Sprintf("call %d, %s", at, failed)
		switch {
		case at == 1: // the users' numbers, asked before anything begins
			if !errors.Is(err, no) || len(s.ran) != 1 {
				t.Errorf("%s: %v, %q", when, err, s.ran)
			}
		case strings.HasPrefix(failed, "systemctl stop"):
			if err != nil { // tried again by itself
				t.Errorf("%s: %v", when, err)
			}
			continue
		case strings.Contains(out.String(), "That did not work"):
			backs++
			if !errors.Is(err, no) && !strings.Contains(err.Error(), " did not start") || !strings.Contains(err.Error(), "Borte v0.1.0 is back and runs, as before") {
				t.Errorf("%s: %v", when, err)
			}
			if !maps.Equal(s.enabled, enabled) || !maps.Equal(s.running, running) {
				t.Errorf("%s: enabled %v\nrun %v", when, s.enabled, s.running)
			}
			differs(t, when, s.asItWas(t), was)
		default:
			holds++
			unready := strings.HasPrefix(failed, "systemctl enable")
			if err == nil || unready != strings.Contains(err.Error(), "runs Borte v0.2.0 now, but it does not start at a boot yet") || !unready && !strings.Contains(err.Error(), "runs Borte v0.2.0 now, but not all of it runs") {
				t.Errorf("%s: %v", when, err)
			}
			if cut, err := s.finishUpgrade(&out); err != nil || cut != unready {
				t.Errorf("%s: gone on with: %t, %v", when, cut, err)
			}
			got, want := s.asItWas(t), upgraded(t, was)
			newUnit(t, want, got)
			differs(t, when, got, want)
			if !s.enabled[install.BackupTimer] || !s.enabled[install.ProxyHTTPUnit] || s.enabled[install.CertdSocketUnit] {
				t.Errorf("%s: enabled %v", when, s.enabled)
			}
		}
	}
	if backs < 4 || holds != 2 {
		t.Errorf("%d put back, %d held", backs, holds)
	}
}

// What the new release's gate wrote on trial goes with it, and root is told.
func TestKernelAGateThatFailsItsTrialIsPutBack(t *testing.T) {
	for name, tt := range map[string]struct {
		stop bool
		look error
	}{"it does not answer": {false, errors.New("borted is silent")}, "Ctrl+C while it is tried": {true, nil}} {
		s := oldGate(t)
		was := s.asItWas(t)
		ctx, cancel := context.WithCancel(context.Background())
		looked := false
		next := unpacked(t, s, func() error {
			looked = true
			if tt.stop {
				cancel()
			}
			return tt.look
		})
		s.fail = func(call string) error {
			if looked && call == "systemctl daemon-reload" && len(s.running) != 0 {
				t.Errorf("%s: files were put back under units that run: %v", name, s.running)
			}
			return nil
		}
		var out bytes.Buffer
		err := s.upgrade(ctx, &out, next)
		cancel()
		if err == nil || !strings.Contains(err.Error(), "is back and runs, as before") || !strings.Contains(err.Error(), "in the last minute, that is undone too") {
			t.Errorf("%s: %v", name, err)
		}
		if want := tt.look; want == nil && !errors.Is(err, errStopped) || want != nil && !errors.Is(err, want) {
			t.Errorf("%s: %v", name, err)
		}
		if !slices.Contains(s.ran, "systemctl reset-failed borte* borted*") {
			t.Errorf("%s: a unit that failed too often would not start: %q", name, s.ran)
		}
		differs(t, name, s.asItWas(t), was)
	}
	// Ctrl+C before anything stopped, as during the backup, changes nothing.
	s := oldGate(t)
	was, running := s.asItWas(t), maps.Clone(s.running)
	ctx, cancel := context.WithCancel(context.Background())
	next := unpacked(t, s, works)
	next.backup = func(string) error { cancel(); return nil }
	if err := s.upgrade(ctx, &bytes.Buffer{}, next); !errors.Is(err, errStopped) || !slices.Equal(s.ran, []string{"ids"}) || !maps.Equal(s.running, running) {
		t.Errorf("%v, %q", err, s.ran)
	}
	differs(t, "stopped at the backup", s.asItWas(t), was)
}

// powerCut is what the stand's programs do at the cut.
type powerCut struct{}

// cutAt runs the upgrade until its call number at, where the power goes: what
// ran is gone, and at the next boot the enabled units start.
func (s *stand) cutAt(t *testing.T, at int, next newer) (cut bool, during string) {
	t.Helper()
	calls := 0
	s.fail = func(call string) error {
		if calls++; calls == at {
			during = call
			panic(powerCut{})
		}
		return nil
	}
	defer func() {
		if r := recover(); r != nil {
			if _, ok := r.(powerCut); !ok {
				panic(r)
			}
			cut = true
			s.running = maps.Clone(s.enabled)
		}
		s.fail = func(string) error { return nil }
	}()
	if err := s.upgrade(context.Background(), &bytes.Buffer{}, next); err != nil {
		t.Fatal(err)
	}
	return false, ""
}

// Wherever the power goes, no boot starts a gate that is part old, part new,
// and the next borte upgrade makes it whole: the gate's own borte alone, or
// the new release's, which then goes on with the upgrade.
func TestKernelAnUpgradeThatIsCutOffIsGoneOnWith(t *testing.T) {
	closed := 0
	for at := 1; ; at++ {
		var cut bool
		for _, own := range []bool{true, false} {
			s := oldGate(t)
			was, enabled := s.asItWas(t), maps.Clone(s.enabled)
			next := unpacked(t, s, works)
			var during string
			if cut, during = s.cutAt(t, at, next); !cut {
				break
			}
			when := fmt.Sprintf("cut at call %d, %s", at, during)
			now := s.asItWas(t)
			whole := now[theDB+"/"] == was[theDB+"/"] && now["/usr/local/bin/borted/"] == was["/usr/local/bin/borted/"]
			held := strings.HasPrefix(now["/usr/local/bin/borted/"], "new ") && strings.HasPrefix(now[theDB+"/"], "converted")
			if len(s.enabled) == 0 {
				closed++
			} else if !whole && !held {
				t.Errorf("%s: a boot starts %v", when, s.enabled)
			}
			if !whole && !held { // and the cut was among the files
				for _, p := range []string{"/usr/local/bin/borted", install.UnitDir + "/" + install.BortedUnit} {
					if err := os.Remove(s.path(p)); err != nil {
						t.Fatal(err)
					}
				}
			}
			var out bytes.Buffer
			if _, err := s.finishUpgrade(&out); err != nil {
				t.Fatalf("%s: %v", when, err)
			}
			if s.there(install.UpgradeDir) {
				t.Errorf("%s: the copy stays", when)
			}
			if own && !held {
				differs(t, when, s.asItWas(t), was)
				delete(s.running, install.CertdUnit)
				if !maps.Equal(s.enabled, enabled) || at != 1 && !maps.Equal(s.running, enabled) {
					t.Errorf("%s: enabled %v\nrun %v", when, s.enabled, s.running)
				}
				continue
			}
			if err := s.upgrade(context.Background(), &out, next); err != nil {
				t.Fatalf("%s: %v", when, err)
			}
			got, want := s.asItWas(t), upgraded(t, was)
			newUnit(t, want, got)
			differs(t, when, got, want)
			if !s.enabled[install.BackupTimer] || !s.enabled[install.ProxyHTTPUnit] || s.enabled[install.CertdSocketUnit] {
				t.Errorf("%s: enabled %v", when, s.enabled)
			}
		}
		if !cut {
			break
		}
	}
	if closed < 6 {
		t.Errorf("the power went only %d times while the gate was closed", closed)
	}
}

// When the old release cannot be put back at once, the copy stays, root is
// told, and the next upgrade goes on.
// A copy that is not whole is never put back: it would take away what it lacks.
func TestKernelACopyThatIsNotWholeIsNeverPutBack(t *testing.T) {
	s := oldGate(t)
	was, enabled := s.asItWas(t), maps.Clone(s.enabled)
	link := s.path(install.CertdDir + "/link")
	next := unpacked(t, s, works)
	next.backup = func(string) error { return os.Symlink("/etc/shadow", link) } // after the checks, before the copy
	err := s.upgrade(context.Background(), &bytes.Buffer{}, next)
	if !errors.Is(err, errNoFile) || !strings.Contains(err.Error(), "is back and runs, as before") {
		t.Errorf("%v", err)
	}
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	differs(t, "a copy that failed", s.asItWas(t), was)
	delete(s.running, install.CertdUnit) // the socket's, when it is asked
	if !maps.Equal(s.enabled, enabled) || !maps.Equal(s.running, enabled) || s.there(install.UpgradeDir) {
		t.Errorf("enabled %v, run %v, the copy is there: %t", s.enabled, s.running, s.there(install.UpgradeDir))
	}
}

func TestKernelAnUndoneUpgradeThatStopsIsGoneOnWith(t *testing.T) {
	s := oldGate(t)
	was := s.asItWas(t)
	no := errors.New("no")
	s.fail = func(call string) error {
		if strings.HasPrefix(call, "systemctl daemon-reload") {
			return no
		}
		return nil
	}
	err := s.upgrade(context.Background(), &bytes.Buffer{}, unpacked(t, s, works))
	if err == nil || !strings.Contains(err.Error(), "could not be put back") || !strings.Contains(err.Error(), "Run this command once more") || len(s.enabled) != 0 {
		t.Errorf("%v, enabled %v", err, s.enabled)
	}
	s.fail = func(string) error { return nil }
	if cut, err := s.finishUpgrade(&bytes.Buffer{}); err != nil || !cut {
		t.Fatalf("%t, %v", cut, err)
	}
	differs(t, "gone on with", s.asItWas(t), was)
	// And borte remove takes the copy too, with the secrets in it.
	s = oldGate(t)
	s.fail = func(call string) error {
		if strings.HasPrefix(call, "systemctl daemon-reload") {
			return no
		}
		return nil
	}
	if err := s.upgrade(context.Background(), &bytes.Buffer{}, unpacked(t, s, works)); err == nil || !s.there(install.UpgradeDir+"/copy"+theDB) {
		t.Fatalf("no copy: %v", err)
	}
	s.fail = func(string) error { return nil }
	in, out := person(t, types(theGate))
	if err := s.remove(out, in); err != nil || s.there(install.UpgradeDir) || s.there("/usr/local/bin/borte") {
		t.Errorf("%v: the copy is there: %t", err, s.there(install.UpgradeDir))
	}
}

func TestKernelAnUpgradeThatCannotBeIsRefusedBeforeItBegins(t *testing.T) {
	free := diskFree
	t.Cleanup(func() { diskFree = free })
	for name, tt := range map[string]struct {
		do   func(s *stand, n *newer)
		want string
	}{
		"an older release": {func(_ *stand, n *newer) {
			n.release = "v0.1.0-rc9"
			n.says = func(p string) (string, error) {
				return map[bool]string{true: n.release, false: oldRelease}[strings.HasPrefix(p, n.dir)], nil
			}
		}, "an older release would bring back what the newer one closed"},
		"programs of two releases": {func(s *stand, n *newer) { put(t, n.dir+"/borte-proxy", []byte("a program"), 0o700) }, "is of release v0.1.0, and borte beside it of v0.2.0"},
		"a program is missing": {func(_ *stand, n *newer) {
			if err := os.Remove(n.dir + "/borted"); err != nil {
				t.Fatal(err)
			}
		}, "borted: no such file"},
		"the borte on the gate": {func(s *stand, n *newer) { n.dir = s.path("/usr/local/bin") }, "this borte is the one on the gate"},
		"no gate": {func(s *stand, _ *newer) {
			if err := os.Remove(s.path(install.SettingsPath)); err != nil {
				t.Fatal(err)
			}
		}, "there is no gate on this host"},
		"settings that are damaged":      {func(s *stand, _ *newer) { put(t, s.path(install.SettingsPath), []byte("{}\n"), 0o644) }, "the settings file is damaged"},
		"a user of Borte's that is gone": {func(s *stand, _ *newer) { delete(s.people, "borted") }, "unknown user borted"},
		"no list of Borte's users": {func(s *stand, _ *newer) {
			if err := os.Remove(s.path(install.SysusersPath)); err != nil {
				t.Fatal(err)
			}
		}, "borte.conf: no such file"},
		"a ceiling others could write": {func(s *stand, _ *newer) { put(t, s.path(install.CeilingPath), []byte("borte-ceiling v1\n"), 0o666) }, "is not root's alone to write"},
		"a removal that was cut off": {func(s *stand, _ *newer) {
			put(t, s.path(install.UnfinishedPath), []byte(`{"forwarding":"","users":[]}`+"\n"), 0o600)
		}, "run: borte remove"},
		"a unit that names no program": {func(s *stand, _ *newer) {
			put(t, s.path(install.UnitDir+"/"+install.BortedUnit), []byte("[Service]\nExecStart=borted\n"), 0o644)
		}, "names no borted"},
		"a link a service made": {func(s *stand, _ *newer) {
			if err := os.Symlink("/etc/shadow", s.path(install.BortedDir+"/more")); err != nil {
				t.Fatal(err)
			}
		}, install.BortedDir + "/more: this is neither a file nor a folder"},
		"a full disk": {func(*stand, *newer) { diskFree = func(string) (int64, error) { return backupRoom + 100, nil } }, "too little room"},
		"no backup": {func(_ *stand, n *newer) {
			n.backup = func(string) error { return errors.New("the backup was not made") }
		}, "the backup was not made"},
	} {
		diskFree = free
		s := oldGate(t)
		next := unpacked(t, s, works)
		tt.do(s, &next)
		was, running, enabled := s.everything(t), maps.Clone(s.running), maps.Clone(s.enabled)
		err := s.upgrade(context.Background(), &bytes.Buffer{}, next)
		if err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: %v", name, err)
		}
		if !maps.Equal(was, s.everything(t)) || !maps.Equal(running, s.running) || !maps.Equal(enabled, s.enabled) {
			t.Errorf("%s: something changed: %q", name, s.ran)
		}
	}
}

func TestKernelAnUpgradesNoteIsRootsOwn(t *testing.T) {
	for name, tt := range map[string]struct {
		text string
		mode os.FileMode
		want string
	}{
		"written by others": {`{"from":"v0.1.0","to":"v0.2.0","units":[],"paths":["/etc"],"changed":true}`, 0o666, "is not root's alone to write"},
		"of a later borte":  {`{"from":"v0.1.0","to":"v0.2.0","units":[],"paths":["/etc"],"changed":true,"more":1}`, 0o600, "is not a note this borte wrote"},
		"cut short":         {`{"from":"v0.1.0","to"`, 0o600, "is not a note this borte wrote"},
	} {
		s := oldGate(t)
		if err := os.Mkdir(s.path(install.UpgradeDir), 0o700); err != nil {
			t.Fatal(err)
		}
		put(t, s.path(install.UpgradeDir+"/"+upgradeNote), []byte(tt.text), tt.mode)
		was := s.everything(t)
		if _, err := s.finishUpgrade(&bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), tt.want) || !maps.Equal(was, s.everything(t)) || len(s.ran) != 0 {
			t.Errorf("%s: %v, %q", name, err, s.ran)
		}
	}
	// A folder without a note is from before anything changed.
	s := oldGate(t)
	if err := os.MkdirAll(s.path(install.UpgradeDir+"/copy/etc"), 0o700); err != nil {
		t.Fatal(err)
	}
	if cut, err := s.finishUpgrade(&bytes.Buffer{}); cut || err != nil || s.there(install.UpgradeDir) || len(s.ran) != 0 {
		t.Errorf("%t, %v, %q", cut, err, s.ran)
	}
}

func TestKernelACopyKeepsOwnersAndFollowsNoLink(t *testing.T) {
	if os.Getenv("BORTE_KERNEL_TESTS") != "1" || os.Geteuid() != 0 {
		t.Skip("root-only tests run in CI's privileged step (BORTE_KERNEL_TESTS=1)")
	}
	top := t.TempDir()
	if err := os.MkdirAll(top+"/a/b", 0o750); err != nil {
		t.Fatal(err)
	}
	put(t, top+"/a/b/f", []byte("text"), 0o640)
	if err := errors.Join(os.Chown(top+"/a/b", 4101, 4102), os.Chown(top+"/a/b/f", 4103, 4104)); err != nil {
		t.Fatal(err)
	}
	if err := copyTree(top+"/a", top+"/c"); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]string{"/c": "0:0 40750", "/c/b": "4101:4102 40750", "/c/b/f": "4103:4104 100640"} {
		var st syscall.Stat_t
		if err := syscall.Lstat(top+path, &st); err != nil {
			t.Fatal(err)
		}
		if got := fmt.Sprintf("%d:%d %o", st.Uid, st.Gid, st.Mode); got != want {
			t.Errorf("%s is %s, not %s", path, got, want)
		}
	}
	if b, err := os.ReadFile(top + "/c/b/f"); err != nil || string(b) != "text" { // #nosec G304 -- the test's own.
		t.Errorf("%q, %v", b, err)
	}
	if err := copyTree(top+"/a/b/f", top+"/c/b/f"); !errors.Is(err, os.ErrExist) {
		t.Errorf("a file that was there was written over: %v", err)
	}
	for name, make := range map[string]func(path string) error{
		"a link": func(p string) error { return os.Symlink(top+"/a/b/f", p) },
		"a pipe": func(p string) error { return syscall.Mkfifo(p, 0o600) },
	} {
		p := top + "/a/odd"
		if err := make(p); err != nil {
			t.Fatal(err)
		}
		if err := copyTree(top+"/a", top+"/"+name); !errors.Is(err, errNoFile) {
			t.Errorf("%s: %v", name, err)
		}
		if err := copyTree(p, top+"/"+name+" alone"); !errors.Is(err, errNoFile) {
			t.Errorf("%s alone: %v", name, err)
		}
		if err := os.Remove(p); err != nil {
			t.Fatal(err)
		}
	}
}

// Root runs what it asks for its release, so only root may have written it.
func TestKernelAProgramIsAskedForItsReleaseOnlyWhenRoots(t *testing.T) {
	if os.Getenv("BORTE_KERNEL_TESTS") != "1" || os.Geteuid() != 0 {
		t.Skip("root-only tests run in CI's privileged step (BORTE_KERNEL_TESTS=1)")
	}
	dir, err := os.MkdirTemp("/root", "borte-test-") // below folders that are root's alone
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	borted := dir + "/borted"
	for name, tt := range map[string]struct {
		script string
		mode   os.FileMode
		want   string
	}{
		"a release":        {"echo borted v0.2.0", 0o755, "v0.2.0"},
		"another program":  {"echo borte-netd v0.2.0", 0o755, ""},
		"more than asked":  {"echo borted v0.2.0; echo more", 0o755, ""},
		"nothing":          {"echo 'borted '", 0o755, ""},
		"it fails":         {"echo borted v0.2.0; exit 1", 0o755, ""},
		"others may write": {"echo borted v0.2.0; touch " + dir + "/ran", 0o777, ""},
	} {
		put(t, borted, []byte("#!/bin/sh\n[ \"$*\" = --version ] || exit 3\n"+tt.script+"\n"), tt.mode)
		got, err := says(borted)
		if got != tt.want || (err == nil) != (tt.want != "") {
			t.Errorf("%s: %q, %v", name, got, err)
		}
	}
	if _, err := os.Lstat(dir + "/ran"); err == nil {
		t.Error("a program others may write ran as root")
	}
	if err := os.Symlink(borted, dir+"/borte"); err != nil {
		t.Fatal(err)
	}
	if _, err := says(dir + "/borte"); err == nil {
		t.Error("a link was followed")
	}
}

// The backups' folder is not the upgrade's to change.
func TestKernelTheBackupsStayAtAnUpgrade(t *testing.T) {
	s := oldGate(t)
	no := errors.New("no")
	if err := s.upgrade(context.Background(), &bytes.Buffer{}, unpacked(t, s, func() error { return no })); !errors.Is(err, no) {
		t.Fatal(err)
	}
	if !s.there(daily.Dir + "/" + dayName(1)) {
		t.Error("the backup is gone")
	}
}
