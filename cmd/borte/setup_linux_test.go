//go:build linux

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/denyfirst/borte/internal/ceiling"
	"github.com/denyfirst/borte/internal/daily"
	"github.com/denyfirst/borte/internal/install"
)

// stand is a host below a temporary directory. Its system programs are
// played: each call is written down, and the one that fail names fails.
type stand struct {
	*host
	ran      []string
	fail     func(call string) error
	running  map[string]bool // units
	enabled  map[string]bool // those that start at every boot
	people   map[string]bool // users
	groups   map[string]bool
	inKernel bool
}

func newStand(t *testing.T, forwards string) *stand {
	t.Helper()
	if os.Getenv("BORTE_KERNEL_TESTS") != "1" || os.Geteuid() != 0 {
		t.Skip("root-only tests run in CI's privileged step (BORTE_KERNEL_TESTS=1)")
	}
	top := t.TempDir()
	if err := os.Chmod(top, 0o755); err != nil { // #nosec G302 -- the stand's "/", root's as a real one is.
		t.Fatal(err)
	}
	for _, d := range []string{"etc", "run", "var/lib", "proc/sys/net/ipv4", "proc/sys/net/ipv6/conf/all"} {
		if err := os.MkdirAll(filepath.Join(top, d), 0o755); err != nil { // #nosec G301 -- as above.
			t.Fatal(err)
		}
	}
	for _, f := range []string{"ipv4/ip_forward", "ipv6/conf/all/forwarding"} {
		put(t, filepath.Join(top, "proc/sys/net", f), []byte(forwards+"\n"), 0o644)
	}
	s := &stand{running: map[string]bool{}, enabled: map[string]bool{}, people: map[string]bool{}, groups: map[string]bool{}, fail: func(string) error { return nil }}
	s.host = &host{top: top, borte: "/usr/local/bin/borte", tools: map[string]string{"kill": "/usr/bin/kill", "sysctl": "/usr/sbin/sysctl"}, upstreams: []netip.AddrPort{netip.MustParseAddrPort("127.0.0.53:53")}}
	do := func(call string, then func()) error {
		s.ran = append(s.ran, call)
		if err := s.fail(call); err != nil {
			return err
		}
		if then != nil {
			then()
		}
		return nil
	}
	s.run = func(name string, args ...string) error {
		call := name + " " + strings.Join(args, " ")
		if name == "systemctl" && args[0] == "is-active" { // as systemctl: one that runs is enough
			if slices.ContainsFunc(args[2:], func(u string) bool { return s.running[u] }) {
				return nil
			}
			return errors.New("inactive")
		}
		if name == "systemctl" && args[0] == "is-enabled" {
			if s.enabled[args[2]] {
				return nil
			}
			return errors.New("disabled")
		}
		return do(call, func() {
			switch {
			case name == "systemd-sysusers": // reads the file it is given
				b, _ := os.ReadFile(filepath.Join(top, args[0]))
				for line := range strings.Lines(string(b)) {
					if f := strings.Fields(line); len(f) > 1 && f[0] == "u" {
						s.people[f[1]], s.groups[f[1]] = true, true
					}
				}
			case name == "userdel":
				delete(s.people, args[0])
				if !slices.Contains([]string{"borte-certd", "borte-notice", "borte-updates"}, args[0]) { // as where USERGROUPS_ENAB is no
					delete(s.groups, args[0])
				}
			case name == "groupdel":
				delete(s.groups, args[0])
			case name == "systemctl" && args[0] == "enable":
				for _, u := range args[1:] {
					s.enabled[u] = true
				}
			case name == "systemctl" && args[0] == "disable":
				for _, u := range args[1:] {
					delete(s.enabled, u)
				}
			case name == "systemctl" && (args[0] == "start" || args[0] == "restart" && strings.HasPrefix(args[1], "borte")):
				for _, u := range args[1:] {
					s.running[u] = true
				}
				s.running[install.CertdUnit] = true // its sockets start it
				dirs := []string{"borte-netd", "borted", "borte-lookup", "borte-certd", "borte-proxy"}
				if s.running[install.NoticeSocketUnit] {
					dirs = append(dirs, "borte-notice")
				}
				if s.running[install.LogSocketUnit] {
					dirs = append(dirs, "borte-log")
				}
				if s.running[install.UpdatesSocketUnit] {
					dirs = append(dirs, "borte-updates")
				}
				for _, d := range dirs {
					_ = os.MkdirAll(filepath.Join(top, "run", d), 0o755) // #nosec G301 -- as systemd makes them.
				}
				s.inKernel = true
				_ = os.WriteFile(filepath.Join(top, "proc/sys/net/ipv4/ip_forward"), []byte("1\n"), 0o644) // #nosec G306 -- as the kernel shows it.
			case name == "systemctl" && args[0] == "stop":
				for _, u := range args[1:] {
					delete(s.running, u)
				}
			case name == "sysctl":
				_ = os.WriteFile(filepath.Join(top, "proc/sys/net/ipv4/ip_forward"), []byte("0\n"), 0o644) // #nosec G306 -- as above.
			}
		})
	}
	s.seal = func(secret []byte) (string, error) {
		return "c2VhbGVk\n", do(fmt.Sprintf("seal %x", secret), nil)
	}
	s.kernel = func() error { return do("kernel", func() { s.inKernel = false }) }
	s.has = func(name string) (bool, bool) { return s.people[name], s.groups[name] }
	s.ids = func(users []string) (install.IDs, error) {
		out := install.IDs{Users: map[string]uint32{"root": 0}, Groups: map[string]uint32{"root": 0}}
		for _, u := range users {
			if !s.people[u] {
				return out, fmt.Errorf("unknown user %s", u)
			}
			i := slices.Index(install.Users, u)
			out.Users[u], out.Groups[u] = 4100+uint32(i), 4100+uint32(i) // #nosec G115 -- a few users.
		}
		return out, do("ids", nil)
	}
	return s
}

// under is path as the host itself would name it.
func (s *stand) under(path string) string { return strings.TrimPrefix(path, s.top) + "/" }

// everything is all there is below the stand's top, with what a file holds.
func (s *stand) everything(t *testing.T) map[string]string {
	t.Helper()
	out := map[string]string{}
	if err := filepath.WalkDir(s.top, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			out[s.under(path)] = "a folder"
			return nil
		}
		b, err := os.ReadFile(path) // #nosec G304 G122 -- the test's own.
		out[s.under(path)] = string(b)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

// empty fails unless the host is as it was, but for the plain directories a
// setup makes on the way.
func (s *stand) empty(t *testing.T, when string, was map[string]string) {
	t.Helper()
	now := s.everything(t)
	for _, d := range []string{"etc/systemd", "etc/systemd/system", "etc/sysusers.d", "etc/modules-load.d", "etc/credstore.encrypted"} {
		delete(now, "/"+d+"/")
	}
	if !maps.Equal(now, was) {
		for p, b := range now {
			if w, there := was[p]; !there || w != b {
				t.Errorf("%s: %s stays: %.60q", when, p, b)
			}
		}
		for p := range was {
			if _, there := now[p]; !there {
				t.Errorf("%s: %s is gone", when, p)
			}
		}
	}
	if len(s.running) != 0 || s.inKernel {
		t.Errorf("%s: %v still run, in the kernel: %t", when, slices.Sorted(maps.Keys(s.running)), s.inKernel)
	}
}

func setupPlan() plan {
	return plan{sealing: []byte{0xab, 0xcd}, answers: install.Answers{Endpoint: "vpn.example.org", Name: "gate.example.org", Port: 51820,
		Ceiling: []ceiling.Rule{{Network: netip.MustParsePrefix("10.20.0.0/16"), Proto: ceiling.TCP, Ports: []ceiling.PortRange{{First: 22, Last: 22}}}},
		Block:   netip.MustParsePrefix("10.77.0.0/24"), Installed: time.Date(2026, 12, 27, 3, 15, 0, 0, time.UTC),
		Binary: "/usr/local/bin/borte-netd", Borted: "/usr/local/bin/borted", Lookup: "/usr/local/bin/borte-lookup", Certd: "/usr/local/bin/borte-certd", Notice: "/usr/local/bin/borte-notice", Log: "/usr/local/bin/borte-log", Updates: "/usr/local/bin/borte-updates", Proxy: "/usr/local/bin/borte-proxy"}}
}

func TestKernelASetupPutsAWholeGateOnAHost(t *testing.T) {
	s := newStand(t, "0")
	p := setupPlan()
	var order []string
	p.change = func(files []install.File) error {
		order = append(order, "change")
		files[len(files)-1].Content = "{}\n"
		return nil
	}
	p.fill = func(ids install.IDs) error {
		order = append(order, "fill")
		if ids.Users["borted"] != 4101 || len(s.running) != 0 {
			t.Errorf("filled with %v, while %d units run", ids, len(s.running))
		}
		return nil
	}
	p.look = func() error {
		order = append(order, "look")
		if len(s.running) == 0 {
			t.Error("looked before it runs")
		}
		return nil
	}
	var out bytes.Buffer
	only, err := s.setUp(context.Background(), &out, p)
	if err != nil || !only {
		t.Fatalf("%t, %v", only, err)
	}
	if !slices.Equal(order, []string{"change", "fill", "look"}) || strings.Contains(out.String(), "did not work") {
		t.Errorf("%v\n%s", order, out.String())
	}
	have := s.everything(t)
	files, _ := install.Brought()
	for _, f := range files {
		// root's commands put these there
		later := slices.Contains([]string{install.StagingDropIn, install.LogDropIn, install.TokenPath, install.TelegramPath, install.MailPath}, f)
		if _, there := have[f+"/"]; there == later {
			t.Errorf("%s is there: %t", f, there)
		}
	}
	// What is root's to turn on stays off, and neither borte-notice nor
	// borte-log runs. Nobody looked for a newer release, so borte-updates does
	// not either; its socket waits for that.
	if !s.enabled[install.UpdatesSocketUnit] || !s.running[install.UpdatesSocketUnit] {
		t.Error("nobody can look for a newer release")
	}
	for _, u := range slices.Concat(install.Optional, []string{install.NoticeUnit, install.LogUnit, install.UpdatesUnit, install.BackupUnit}) {
		if s.enabled[u] || s.running[u] {
			t.Errorf("%s is on after an installation", u)
		}
	}
	if have[install.SettingsPath+"/"] != "{}\n" || have[install.SealCredential+"/"] != "c2VhbGVk\n" {
		t.Error("the settings or the sealed key are not what was given")
	}
	if _, there := have[install.UnfinishedPath+"/"]; there {
		t.Error("the note of an unfinished setup stays")
	}
	if !strings.Contains(have[install.UnitDir+"/borte-netd.service"+"/"], "-forward-only-tunnel") {
		t.Error("the host forwarded nothing before, and does now for anyone")
	}
	// Each user is fenced by the number it really has, not by another's.
	uids := ""
	ids, err := s.ids(install.Users)
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range []string{"borted", "borte-proxy", "borte-certd", "borte-notice", "borte-updates"} {
		uids += fmt.Sprintf(" -%s-uid %d", strings.TrimPrefix(u, "borte-"), ids.Users[u])
	}
	if !strings.Contains(have[install.UnitDir+"/borte-netd.service"+"/"], uids+" ") {
		t.Errorf("borte-netd does not fence%s", uids)
	}
	if i, j := slices.Index(s.ran, "systemctl enable "+strings.Join(install.Units, " ")), slices.Index(s.ran, "systemctl start "+strings.Join(install.Units, " ")); i < 0 || j < i || !slices.Contains(s.ran, "seal abcd") {
		t.Errorf("%q", s.ran)
	}
	// One that forwarded before goes on as it was.
	s = newStand(t, "1")
	if only, err = s.setUp(context.Background(), &out, setupPlan()); err != nil || only {
		t.Errorf("%t, %v", only, err)
	}
	if strings.Contains(s.everything(t)[install.UnitDir+"/borte-netd.service"+"/"], "-forward-only-tunnel") {
		t.Error("the host's own forwarding is stopped")
	}
}

func TestKernelASetupThatFailsLeavesNothing(t *testing.T) {
	no := errors.New("no")
	at := func(text string) func(*stand, *plan) {
		return func(s *stand, _ *plan) {
			s.fail = func(call string) error {
				if strings.HasPrefix(call, text) {
					return no
				}
				return nil
			}
		}
	}
	for name, breaks := range map[string]func(*stand, *plan){
		"the users":     at("systemd-sysusers"),
		"their numbers": at("ids"),
		"the plan":      func(_ *stand, p *plan) { p.answers.Name = "no name" },
		"a change":      func(_ *stand, p *plan) { p.change = func([]install.File) error { return no } },
		"the seal":      at("seal"),
		"the filling": func(s *stand, p *plan) {
			p.fill = func(install.IDs) error {
				return errors.Join(os.Mkdir(s.path(install.BortedDir), 0o700), os.WriteFile(s.path(install.BortedDir+"/borted.db"), []byte("x"), 0o600), no)
			}
		},
		"the kernel's part": at("systemctl restart"),
		"turning on":        at("systemctl enable"),
		"starting":          at("systemctl start"),
		"one unit": func(s *stand, _ *plan) {
			run := s.run
			s.run = func(name string, args ...string) error {
				if name == "systemctl" && args[0] == "is-active" && args[len(args)-1] == install.ProxyUnit {
					return no
				}
				return run(name, args...)
			}
		},
		"a start that says no": func(s *stand, _ *plan) {
			run := s.run
			s.run = func(name string, args ...string) error {
				err := run(name, args...)
				if name == "systemctl" && args[0] == "start" {
					return no
				}
				return err
			}
		},
		"the last look": func(_ *stand, p *plan) { p.look = func() error { return no } },
	} {
		s := newStand(t, "0")
		was := s.everything(t)
		p := setupPlan()
		breaks(s, &p)
		var out bytes.Buffer
		_, err := s.setUp(context.Background(), &out, p)
		if err == nil || !strings.Contains(err.Error(), "Nothing of Borte is left on this host, so the command can be run again") {
			t.Errorf("%s: %v", name, err)
		}
		why := map[string]string{"the plan": "install: ", "starting": "borte-netd-main.socket did not start", "one unit": "borte-proxy.service did not start. See why: journalctl -u borte-proxy -b"}[name]
		if why == "" && !errors.Is(err, no) || !strings.Contains(err.Error(), why) {
			t.Errorf("%s: root is not told why: %v", name, err)
		}
		if !strings.Contains(out.String(), "Taking away again what was set up") {
			t.Errorf("%s: root is not told", name)
		}
		s.empty(t, name, was)
		if len(s.people)+len(s.groups) != 0 {
			t.Errorf("%s: users stay: %v, %v", name, s.people, s.groups)
		}
	}
}

func TestKernelCtrlCLeavesNoHalfGate(t *testing.T) {
	for n := range 40 {
		s := newStand(t, "0")
		was := s.everything(t)
		ctx, cancel := context.WithCancel(context.Background())
		calls := 0
		s.fail = func(string) error {
			if calls++; calls == n+1 {
				cancel()
			}
			return nil
		}
		var out bytes.Buffer
		_, err := s.setUp(ctx, &out, setupPlan())
		cancel()
		if err == nil { // it came to its end first
			if n < 7 || calls > n {
				t.Errorf("Ctrl+C at call %d of %d was not heard", n+1, calls)
			}
			return
		}
		if !errors.Is(err, errStopped) {
			t.Errorf("at call %d: %v", n+1, err)
		}
		s.empty(t, fmt.Sprintf("Ctrl+C at call %d", n+1), was)
	}
	t.Error("the setup never came to its end")
}

// The power can go at any moment. The next command takes away what is there.
func TestKernelWhatACutOffSetupLeftIsTakenAwayFirst(t *testing.T) {
	for n := range 40 {
		s, after := newStand(t, "0"), newStand(t, "0")
		s.people["borted"] = true // it was here before Borte
		was := after.everything(t)
		calls, starting := 0, false
		s.fail = func(call string) error {
			if calls++; calls == n+1 { // after is the host as the cut leaves it: units do not run, users stay
				starting = strings.HasPrefix(call, "systemctl start")
				if err := os.RemoveAll(after.top); err != nil {
					t.Fatal(err)
				}
				if err := os.CopyFS(after.top, os.DirFS(s.top)); err != nil {
					t.Fatal(err)
				}
				maps.Copy(after.people, s.people)
				maps.Copy(after.groups, s.groups)
			}
			return nil
		}
		if _, err := s.setUp(context.Background(), &bytes.Buffer{}, setupPlan()); err != nil {
			t.Fatal(err)
		}
		if calls <= n {
			if n < 7 {
				t.Errorf("a setup makes %d calls", calls)
			}
			return
		}
		if err := alreadyHere(after.top); (err != nil) != starting {
			t.Errorf("at call %d: %v", n+1, err)
		} else if starting { // the gate may run after a boot: root decides
			if !strings.Contains(err.Error(), "was cut off. To take it off, run: borte remove") {
				t.Errorf("at call %d: %v", n+1, err)
			}
			in, out := person(t, types(theGate))
			if err := after.remove(out, in); err != nil {
				t.Errorf("at call %d: %v\n%s", n+1, err, out.String())
			}
		} else {
			var out bytes.Buffer
			if err := after.clearCutOff(&out); err != nil || !strings.Contains(out.String(), "was cut off") {
				t.Errorf("at call %d: %v, %q", n+1, err, out.String())
			}
		}
		after.empty(t, fmt.Sprintf("cut at call %d", n+1), was)
		if !maps.Equal(after.people, map[string]bool{"borted": true}) {
			t.Errorf("cut at call %d: users: %v", n+1, after.people)
		}
	}
	t.Error("the setup never came to its end")
}

// A daily backup that root turned on ends with the gate, and what it made
// stays: it is what brings the gate back.
func TestKernelTheBackupsStayWhenAGateIsTakenAway(t *testing.T) {
	s := newStand(t, "0")
	if err := os.MkdirAll(s.path(daily.Dir), 0o700); err != nil {
		t.Fatal(err)
	}
	put(t, s.path(daily.Dir+"/"+dayName(1)), []byte("a backup"), 0o600)
	was := s.everything(t)
	if _, err := s.setUp(context.Background(), &bytes.Buffer{}, setupPlan()); err != nil {
		t.Fatal(err)
	}
	if slices.ContainsFunc(s.ran, func(c string) bool { return strings.Contains(c, "borte-backup") }) {
		t.Errorf("an installation touched the daily backup: %q", s.ran)
	}
	s.running[install.BackupTimer], s.running[install.BackupUnit], s.ran = true, true, nil
	if err := s.takeAway(before{Forwarding: "net.ipv4.ip_forward"}); err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(s.ran, func(c string) bool {
		return strings.HasPrefix(c, "systemctl disable") && strings.Contains(c, install.BackupTimer) && !strings.Contains(c, install.BackupUnit)
	}) {
		t.Errorf("the timer stays enabled: %q", s.ran)
	}
	s.empty(t, "taken away", was)
}

func TestKernelAnUndoThatFailsIsGoneOnWith(t *testing.T) {
	s := newStand(t, "0")
	was := s.everything(t)
	no, stay := errors.New("no"), errors.New("busy")
	s.fail = func(call string) error {
		switch {
		case strings.HasPrefix(call, "systemctl start"):
			return no
		case strings.HasPrefix(call, "userdel borted"):
			return stay
		}
		return nil
	}
	_, err := s.setUp(context.Background(), &bytes.Buffer{}, setupPlan())
	if err == nil || !errors.Is(err, stay) || !strings.Contains(err.Error(), "did not start") || !strings.Contains(err.Error(), "Run the command once more") {
		t.Errorf("%v", err)
	}
	if _, err := os.Lstat(s.path(install.UnfinishedPath)); err != nil {
		t.Fatalf("the note went before the rest: %v", err)
	}
	if err := alreadyHere(s.top); err != nil {
		t.Errorf("the next command cannot go on: %v", err)
	}
	// The next command goes on with it.
	s.fail = func(string) error { return nil }
	var out bytes.Buffer
	if err := s.clearCutOff(&out); err != nil || !strings.Contains(out.String(), "was cut off") {
		t.Errorf("%v, %q", err, out.String())
	}
	s.empty(t, "gone on with", was)
	out.Reset()
	if err := s.clearCutOff(&out); err != nil || out.Len() != 0 || len(s.people) != 0 || len(s.leftovers()) != 0 {
		t.Errorf("with nothing left: %v, %q", err, out.String())
	}
	// A unit that never stops keeps all in place: its files are in use.
	s.fail = func(call string) error {
		if strings.HasPrefix(call, "systemctl start") || strings.HasPrefix(call, "systemctl stop") {
			return no
		}
		return nil
	}
	s.ran = nil
	if _, err := s.setUp(context.Background(), &out, setupPlan()); err == nil || !strings.Contains(err.Error(), "Not everything could be taken away") {
		t.Errorf("%v", err)
	}
	if len(s.people) != len(install.Users) || len(s.leftovers()) == 0 || slices.Contains(s.ran, "kernel") {
		t.Error("something went from under a unit that runs")
	}
	if err := alreadyHere(s.top); err != nil {
		t.Errorf("the next command cannot go on: %v", err)
	}
}

func TestKernelRootsOwnStaysWhenBorteGoes(t *testing.T) {
	s := newStand(t, "1")
	s.people["borted"], s.people["someone"] = true, true
	if err := os.MkdirAll(s.path("/etc/borte"), 0o755); err != nil { // #nosec G301 -- as root makes it.
		t.Fatal(err)
	}
	put(t, s.path("/etc/borte/notes.txt"), []byte("mine"), 0o600)
	was := s.everything(t)
	s.fail = func(call string) error {
		if strings.HasPrefix(call, "systemctl start") {
			return errors.New("no")
		}
		return nil
	}
	if _, err := s.setUp(context.Background(), &bytes.Buffer{}, setupPlan()); err == nil {
		t.Fatal("it started")
	}
	s.empty(t, "undone", was) // forwarding that was on among it
	if !maps.Equal(s.people, map[string]bool{"borted": true, "someone": true}) {
		t.Errorf("users: %v", s.people)
	}
	if slices.ContainsFunc(s.ran, func(c string) bool { return strings.HasPrefix(c, "sysctl") }) {
		t.Error("the host's own forwarding was turned off")
	}
}

func TestKernelANoteAnotherWroteIsNotFollowed(t *testing.T) {
	for name, tt := range map[string]struct {
		text string
		mode os.FileMode
		uid  int
	}{
		"another's":      {`{"forwarding":"","users":[]}`, 0o600, 4100},
		"open to others": {`{"forwarding":"","users":[]}`, 0o666, 0},
		"half a note":    {`{"forwarding":`, 0o600, 0},
	} {
		s := newStand(t, "0")
		if err := os.MkdirAll(s.path("/etc/borte"), 0o755); err != nil { // #nosec G301 -- as root makes it.
			t.Fatal(err)
		}
		note := s.path(install.UnfinishedPath)
		put(t, note, []byte(tt.text), 0o600)
		if err := errors.Join(os.Chmod(note, tt.mode), os.Chown(note, tt.uid, 0)); err != nil {
			t.Fatal(err)
		}
		if err := s.clearCutOff(&bytes.Buffer{}); err == nil || len(s.ran) != 0 {
			t.Errorf("%s: %v, %q", name, err, s.ran)
		}
	}
}

func TestKernelUnitsThatStartAgainAreStoppedAgain(t *testing.T) {
	s := newStand(t, "0")
	if err := os.MkdirAll(s.path(install.UnitDir), 0o755); err != nil { // #nosec G301 -- as systemd's.
		t.Fatal(err)
	}
	put(t, s.path(install.UnitDir+"/borted.service"), nil, 0o644)
	stops, again := 0, 3
	run := s.run
	s.run = func(name string, args ...string) error {
		err := run(name, args...)
		if args[0] == "stop" {
			if stops++; stops <= again {
				s.running["borted.service"] = true
			}
		}
		return err
	}
	s.running["borted.service"], s.running["borte-netd-main.socket"] = true, true // the socket's file is gone already
	if err := s.stopUnits(); err != nil || len(s.running) != 0 || stops != 4 {
		t.Errorf("after %d stops: %v, %v", stops, err, s.running)
	}
	stops, again = 0, 1000
	s.running["borted.service"] = true
	if err := s.stopUnits(); err == nil || stops != stopTries {
		t.Errorf("after %d stops: %v", stops, err)
	}
	// With nothing of Borte's here, nothing is stopped.
	s = newStand(t, "0")
	if err := s.stopUnits(); err != nil || len(s.ran) != 0 {
		t.Errorf("%v, %q", err, s.ran)
	}
}

func TestAHostWithAGateIsRefused(t *testing.T) {
	top := t.TempDir()
	if err := alreadyHere(top); err != nil {
		t.Errorf("an empty host: %v", err)
	}
	h := &host{top: top}
	if left := h.leftovers(); len(left) != 0 {
		t.Errorf("%v", left)
	}
	if err := os.MkdirAll(filepath.Join(top, "etc/borte"), 0o700); err != nil {
		t.Fatal(err)
	}
	put(t, filepath.Join(top, install.CeilingPath), nil, 0o600)
	if left := h.leftovers(); !slices.Equal(left, []string{install.CeilingPath}) {
		t.Errorf("%v", left)
	}
	put(t, filepath.Join(top, install.SettingsPath), nil, 0o600)
	if err := alreadyHere(top); err == nil || strings.Contains(err.Error(), "cut off") || !strings.Contains(err.Error(), "To take it off, run: borte remove") {
		t.Errorf("a gate: %v", err)
	}
	put(t, filepath.Join(top, install.UnfinishedPath), nil, 0o600)
	if err := alreadyHere(top); err == nil || !strings.Contains(err.Error(), "was cut off. To take it off, run: borte remove") {
		t.Errorf("a gate whose setup was cut off at its end: %v", err)
	}
}

func TestAGateGoesOnlyWhereItsAddressesAndPortAreFree(t *testing.T) {
	h := &host{networks: []netip.Prefix{netip.MustParsePrefix("10.77.0.128/25")}, upstreams: []netip.AddrPort{netip.MustParseAddrPort("10.99.0.53:53")}}
	c, err := net.ListenUDP("udp", &net.UDPAddr{})
	if err != nil {
		t.Fatal(err)
	}
	taken := c.LocalAddr().(*net.UDPAddr).Port
	for block, why := range map[string]string{"10.77.0.0/24": "overlap a network this host is on, 10.77.0.128/25", "10.99.0.0/24": "hold this host's resolver 10.99.0.53", "10.88.0.0/24": fmt.Sprintf("UDP port %d", taken)} {
		if err := h.clashes(netip.MustParsePrefix(block), taken); err == nil || !strings.Contains(err.Error(), why) {
			t.Errorf("%s: %v", block, err)
		}
	}
	_ = c.Close()
	for range 2 { // the look leaves the port free
		if err := h.clashes(netip.MustParsePrefix("10.88.0.0/24"), taken); err != nil {
			t.Error(err)
		}
	}
}
