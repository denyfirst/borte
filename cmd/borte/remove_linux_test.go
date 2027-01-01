//go:build linux

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/denyfirst/borte/internal/daily"
	"github.com/denyfirst/borte/internal/install"
)

const theGate = "gate.example.org"

// gateOn puts a gate on the stand, with Borte's programs, and returns what the
// host held before.
func gateOn(t *testing.T, s *stand) (was map[string]string) {
	t.Helper()
	for _, d := range []string{"/usr/local/bin", "/usr/local/share/doc", "/var/lib/systemd/timers", daily.Dir} {
		if err := os.MkdirAll(s.path(d), 0o755); err != nil { // #nosec G301 -- as on a host.
			t.Fatal(err)
		}
	}
	put(t, s.path("/usr/local/bin/another"), []byte("not Borte's"), 0o755)
	put(t, s.path(daily.Dir+"/"+dayName(1)), []byte("a backup"), 0o600)
	was = s.everything(t)
	programsOn(t, s)
	if _, err := s.setUp(context.Background(), &bytes.Buffer{}, setupPlan()); err != nil {
		t.Fatal(err)
	}
	put(t, s.path(dailyStamp), nil, 0o644)
	s.ran = nil
	return was
}

func programsOn(t *testing.T, s *stand) {
	t.Helper()
	if err := os.MkdirAll(s.path(install.DocDir), 0o755); err != nil { // #nosec G301 -- as tar makes it.
		t.Fatal(err)
	}
	put(t, s.path(install.DocDir+"/LICENSE"), []byte("AGPL"), 0o644)
	for _, p := range install.Programs {
		put(t, s.path("/usr/local/bin/"+p), []byte("a program"), 0o755)
	}
}

func (s *stand) there(path string) bool {
	_, err := os.Lstat(s.path(path))
	return err == nil
}

func TestKernelRemoveLeavesNothingOfBorte(t *testing.T) {
	for _, forwards := range []string{"0", "1"} {
		s := newStand(t, forwards)
		was := gateOn(t, s)
		token := forwards == "0" // and a certificate from the staging service, notices, and the audit log's copy
		if token {
			for _, p := range []string{install.TokenPath, install.TelegramPath, install.MailPath} {
				put(t, s.path(p), []byte("sealed"), 0o600)
			}
			if err := errors.Join(s.run("systemctl", append([]string{"enable", install.LogSocketUnit}, install.NoticeSockets...)...),
				s.run("systemctl", append([]string{"start", install.NoticeUnit, install.LogUnit, install.LogSocketUnit, install.UpdatesUnit}, install.NoticeSockets...)...)); err != nil {
				t.Fatal(err)
			}
			for _, p := range []string{install.StagingDropIn, install.LogDropIn} {
				if err := os.Mkdir(filepath.Dir(s.path(p)), 0o755); err != nil { // #nosec G301 -- as Borte makes it.
					t.Fatal(err)
				}
				put(t, s.path(p), []byte("root's command put it there"), 0o644)
			}
		}
		in, out := person(t, types(theGate))
		if err := s.remove(out, in); err != nil {
			t.Fatal(err)
		}
		said := out.String()
		s.empty(t, "removed", was)
		if len(s.people) != 0 || len(s.groups) != 0 {
			t.Errorf("users stay: %v %v", s.people, s.groups)
		}
		for _, want := range []string{"no device's configuration works any more", "The newest in " + daily.Dir + " is\n" + dayName(1), "Type " + theGate + " to take it off: ",
			"Borte is off this host", "Close UDP port 51820", daily.Dir + " stays, with your backups (1)."} {
			if !strings.Contains(said, want) {
				t.Errorf("%q is not in:\n%s", want, said)
			}
		}
		for _, left := range []string{"still works at deSEC", "\n     0 issue \"letsencrypt.org; validationmethods=dns-01\"\n", "delete it with @BotFather", "change its password at the mail server"} {
			if strings.Contains(said, left) != token {
				t.Errorf("a gate with secrets: %t, and %q in:\n%s", token, left, said)
			}
		}
		if len(s.enabled) != 0 {
			t.Errorf("a boot starts %v", s.enabled)
		}
		if off := slices.Contains(s.ran, "sysctl -q -w net.ipv4.ip_forward=0"); off != (forwards == "0") || off != strings.Contains(said, "sysctl -w net.ipv4.ip_forward=1") {
			t.Errorf("a host that had forwarding at %s: %q\n%s", forwards, s.ran, said)
		}
	}
}

func TestKernelRemoveNeedsTheGatesName(t *testing.T) {
	s := newStand(t, "0")
	gateOn(t, s)
	was, running := s.everything(t), len(s.running)
	for name, typed := range map[string][]func(string) string{
		"yes": {types("yes")}, "Enter": {types("")}, "part of it": {types("gate")}, "another": {types("gate.example.com")}, "Ctrl+C": nil,
	} {
		in, out := person(t, typed...)
		if err := s.remove(out, in); err == nil || !strings.Contains(err.Error(), "nothing changed") {
			t.Errorf("%s: %v", name, err)
		}
	}
	if !maps.Equal(was, s.everything(t)) || len(s.running) != running || len(s.ran) != 0 {
		t.Errorf("something changed: %q", s.ran)
	}
	// A host without Borte has nothing to ask about.
	s = newStand(t, "0")
	in, out := person(t, types(theGate))
	if err := s.remove(out, in); err == nil || !strings.Contains(err.Error(), "there is no Borte on this host") || out.String() != "" {
		t.Errorf("%v, %q", err, out.String())
	}
}

// Wherever a removal stops, borte is still there to go on with it, and does so
// without a second question. An installation goes on with it too, and keeps
// the programs it is about to start.
func TestKernelARemovalThatStopsIsGoneOnWith(t *testing.T) {
	no := errors.New("no")
	stops := 0
	for at := 0; ; at++ {
		s := newStand(t, "0")
		was := gateOn(t, s)
		calls, failed := 0, ""
		s.fail = func(call string) error {
			if calls++; calls == at+1 && !strings.HasPrefix(call, "systemctl reset-failed") {
				failed = call
				return no
			}
			return nil
		}
		in, out := person(t, types(theGate))
		err := s.remove(out, in)
		if calls <= at {
			break // every call has failed once
		}
		if failed == "" || err == nil && strings.HasPrefix(failed, "systemctl stop") {
			s.empty(t, fmt.Sprintf("after call %d", at), was) // tried again by itself, or of no weight
			continue
		}
		stops++
		if err == nil || !strings.Contains(err.Error(), "Run borte remove once more") {
			t.Errorf("%s: %v", failed, err)
		}
		for _, p := range install.Programs {
			if !s.there("/usr/local/bin/" + p) {
				t.Errorf("%s: %s is gone before the rest", failed, p)
			}
		}
		if err := alreadyHere(s.top); err != nil {
			t.Errorf("%s: an installation cannot go on: %v", failed, err)
		}
		s.fail = func(string) error { return nil }
		if at%2 == 0 {
			in, out = person(t)
			if err := s.remove(out, in); err != nil || !strings.Contains(out.String(), "Going on with it") {
				t.Errorf("%s: %v\n%s", failed, err, out.String())
			}
		} else {
			if err := s.clearCutOff(&bytes.Buffer{}); err != nil {
				t.Errorf("%s: %v", failed, err)
			}
			for _, p := range install.Programs {
				if !s.there("/usr/local/bin/" + p) {
					t.Errorf("%s: an installation lost %s", failed, p)
				}
				_ = os.Remove(s.path("/usr/local/bin/" + p))
			}
			_ = os.RemoveAll(s.path(install.DocDir))
		}
		s.empty(t, failed+", gone on with", was)
	}
	if stops < 5 {
		t.Errorf("only %d stops were tried", stops)
	}
}

// A gate that is broken can be taken off as well.
func TestKernelABrokenGateCanBeRemoved(t *testing.T) {
	for name, spoil := range map[string]func(s *stand){
		"no settings":      func(s *stand) { _ = os.Remove(s.path(install.SettingsPath)) },
		"settings cut off": func(s *stand) { put(t, s.path(install.SettingsPath), []byte(`{"name":"gate.ex`), 0o644) },
		"a name that writes on the terminal": func(s *stand) {
			put(t, s.path(install.SettingsPath), []byte(`{"name":"\u001b[2Jgate.example.org"}`), 0o644)
		},
	} {
		s := newStand(t, "0")
		was := gateOn(t, s)
		spoil(s)
		in, out := person(t, types("borte"))
		if err := s.remove(out, in); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if strings.ContainsRune(out.String(), 0x1b) || !strings.Contains(out.String(), "Type borte to take it off") {
			t.Errorf("%s:\n%q", name, out.String())
		}
		s.empty(t, name, was)
	}
	// One whose setup was cut off near its end may be in use: root is asked,
	// and what the host had before Borte stays.
	s := newStand(t, "0")
	was := gateOn(t, s)
	s.people["someone"] = true
	if err := install.Write(s.top, []install.File{noteCutOff(before{Users: []string{"borted"}})}, rootIDs()); err != nil {
		t.Fatal(err)
	}
	in, out := person(t, types(theGate))
	if err := s.remove(out, in); err != nil || strings.Contains(out.String(), "Going on with it") {
		t.Errorf("%v\n%s", err, out.String())
	}
	s.empty(t, "a setup cut off near its end", mapWith(was, "/proc/sys/net/ipv4/ip_forward/", "1\n"))
	if !maps.Equal(s.people, map[string]bool{"borted": true, "someone": true}) {
		t.Errorf("users: %v", s.people)
	}
	// A note or settings that another user could write are not followed.
	for _, path := range []string{install.UnfinishedPath, install.SettingsPath} {
		s := newStand(t, "0")
		gateOn(t, s)
		put(t, s.path(path), []byte(`{"name":"gate.example.org","programs":["/usr/local/bin/another"]}`), 0o666)
		if err := os.Chmod(s.path(path), 0o666); err != nil { // #nosec G302 -- the point of the test.
			t.Fatal(err)
		}
		in, out := person(t, types(theGate))
		if err := s.remove(out, in); err == nil || !s.there("/usr/local/bin/another") || len(s.ran) != 0 {
			t.Errorf("%s was followed: %v", path, err)
		}
	}
}

func mapWith(m map[string]string, k, v string) map[string]string {
	m = maps.Clone(m)
	m[k] = v
	return m
}

func TestKernelRootsOwnFilesStayAtARemoval(t *testing.T) {
	s := newStand(t, "0")
	gateOn(t, s)
	own := []string{install.UnitDir + "/borted.service.d/mine.conf", install.UnitDir + "/borte-certd.service.d/mine.conf",
		install.UnitDir + "/borte-log.service.d/mine.conf", "/etc/borte/notes.txt"}
	for _, p := range append(slices.Clone(own), install.StagingDropIn, install.LogDropIn) {
		if err := os.MkdirAll(filepath.Dir(s.path(p)), 0o755); err != nil { // #nosec G301 -- as root makes it.
			t.Fatal(err)
		}
		put(t, s.path(p), []byte("mine"), 0o644)
	}
	in, out := person(t, types(theGate))
	if err := s.remove(out, in); err != nil {
		t.Fatal(err)
	}
	for _, p := range own {
		if !s.there(p) || !strings.Contains(out.String(), "  "+p+" stays: Borte did not put it there.\n") {
			t.Errorf("%s: there %t, in:\n%s", p, s.there(p), out.String())
		}
	}
	for _, p := range []string{install.StagingDropIn, install.LogDropIn} {
		if s.there(p) || strings.Contains(out.String(), filepath.Base(p)) {
			t.Errorf("%s, Borte's own, stays", p)
		}
	}
}

// Only Borte's own programs go, wherever they are, and nothing a unit was
// made to start instead.
func TestKernelOnlyBortesProgramsGo(t *testing.T) {
	s := newStand(t, "0")
	gateOn(t, s)
	unit := func(name, starts string) {
		put(t, s.path(install.UnitDir+"/"+name), []byte("[Service]\nExecStart="+starts+" -x\n"), 0o644)
	}
	unit("borte-proxy.service", "/usr/local/bin/another")
	unit("borte-lookup.service", "/usr/local/bin/../bin/borte-lookup")
	unit("borte-certd.service", "/opt/borte/borte-certd")
	if err := os.Remove(s.path(install.UnitDir + "/" + install.BackupUnit)); err != nil {
		t.Fatal(err)
	}
	got := s.programs()
	slices.Sort(got)
	// borte itself is found beside borted: no unit names it here.
	if want := []string{"/opt/borte/borte-certd", "/usr/local/bin/borte", "/usr/local/bin/borte-log", "/usr/local/bin/borte-netd", "/usr/local/bin/borte-notice", "/usr/local/bin/borte-updates", "/usr/local/bin/borted"}; !slices.Equal(got, want) {
		t.Errorf("%q", got)
	}
}

func TestKernelTheForwardingBorteTurnedOnIsKnown(t *testing.T) {
	for block, setting := range map[string]string{"10.77.0.0/24": "net.ipv4.ip_forward", "fd7a:1:2:3::/64": "net.ipv6.conf.all.forwarding"} {
		for forwards, want := range map[string]string{"0": setting, "1": ""} {
			s := newStand(t, forwards)
			p := setupPlan()
			p.answers.Block = netip.MustParsePrefix(block)
			if _, err := s.setUp(context.Background(), &bytes.Buffer{}, p); err != nil {
				t.Fatal(err)
			}
			if got := s.forwarded(); got != want {
				t.Errorf("%s, forwarding at %s: %q", block, forwards, got)
			}
		}
	}
}

// TestWhatIsLeftAtDeSECIsSaid: a gate that goes names the token by the name
// root gave it, and says what lets another gate take its name. A gate whose
// settings are gone cannot, and still says that a token works.
func TestWhatIsLeftAtDeSECIsSaid(t *testing.T) {
	if got, want := leftAtDeSEC(&install.Settings{Name: theGate}), ""+
		"  The token Borte had still works at deSEC. Delete it at\n"+
		"  https://desec.io/tokens: it is called borte gate.example.org, if you took the\n"+
		"  name Borte gave.\n"+
		"  Does a CAA record at gate.example.org name this gate's account? Then another\n"+
		"  gate under this name gets no certificate until the record's value is:\n"+
		"     0 issue \"letsencrypt.org; validationmethods=dns-01\"\n"; got != want {
		t.Errorf("said:\n%s", got)
	}
	if got, want := leftAtDeSEC(nil), "  The token Borte had still works at deSEC. Delete it at https://desec.io/tokens\n"; got != want {
		t.Errorf("without its settings:\n%s", got)
	}
}
