//go:build linux

package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/denyfirst/borte/internal/backup"
	"github.com/denyfirst/borte/internal/credential"
	"github.com/denyfirst/borte/internal/daily"
	"github.com/denyfirst/borte/internal/rootwire"
	"github.com/denyfirst/borte/internal/seal"
)

// dayStand is a gate's daily backup below a temporary directory: systemd and
// borted are played, and what they are asked is written down.
type dayStand struct {
	*dayBackup
	ran   []string
	notes []rootwire.Request
	on    bool             // the timer
	start func() error     // what the unit does
	fails map[string]error // by systemctl's first word, or "note"
}

func newDay(t *testing.T) *dayStand {
	t.Helper()
	s := &dayStand{fails: map[string]error{}}
	s.dayBackup = &dayBackup{dir: filepath.Join(t.TempDir(), "backups", "borte"), keys: filepath.Join(t.TempDir(), "keys"), owner: me()}
	s.ask = func(r rootwire.Request) (rootwire.Reply, error) {
		if _, err := rootwire.EncodeRequest(r); err != nil {
			t.Errorf("borted would refuse %+v", r)
		}
		s.notes = append(s.notes, r)
		return rootwire.Reply{OK: true}, s.fails["note"]
	}
	s.systemctl = func(args ...string) error {
		s.ran = append(s.ran, strings.Join(args, " "))
		if err := s.fails[args[0]]; err != nil {
			return err
		}
		switch args[0] {
		case "is-enabled":
			if !s.on {
				return errors.New("disabled")
			}
		case "enable":
			s.on = true
		case "disable":
			s.on = false
		case "start":
			return s.start()
		}
		return nil
	}
	n := 0
	s.start = func() error { n++; s.add(t, dayName(n)); return nil }
	return s
}

// dayName is the name of the backup of the n-th day.
func dayName(n int) string {
	return backupName(time.Date(2026, 12, 1, 3, 14, 0, 0, time.UTC).AddDate(0, 0, n))
}

func (s *dayStand) add(t *testing.T, names ...string) {
	t.Helper()
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, n := range names {
		put(t, filepath.Join(s.dir, n), []byte("a backup"), 0o600)
	}
}

// code gives the stand a recovery code.
func (s *dayStand) code(t *testing.T) {
	t.Helper()
	_, keys := newCode(t)
	if err := os.Mkdir(s.keys, 0o700); err != nil {
		t.Fatal(err)
	}
	put(t, filepath.Join(s.keys, backupKeys), keys.Encode(), 0o600)
}

func TestTheDailyBackupIsOnOnlyOnceOneWasMade(t *testing.T) {
	s := newDay(t)
	var out bytes.Buffer
	if err := s.turnOn(&out); err == nil || !strings.Contains(err.Error(), "borte backup --setup") || len(s.ran) != 0 {
		t.Errorf("without a code: %v, %q", err, s.ran)
	}
	s.code(t)
	for name, err := range map[string]error{"start": errors.New("failed"), "enable": errors.New("no")} {
		s.ran, s.notes, s.fails = nil, nil, map[string]error{name: err}
		if err := s.turnOn(&out); err == nil || s.on || len(s.notes) != 0 {
			t.Errorf("%s: %v, on %v, %v", name, err, s.on, s.notes)
		} else if name == "start" && (!strings.Contains(err.Error(), "journalctl -u borte-backup") || slices.ContainsFunc(s.ran, func(c string) bool { return strings.HasPrefix(c, "enable") })) {
			t.Errorf("%v, %q", err, s.ran)
		}
	}
	// A unit that says it made one and made none is not believed.
	s.fails = map[string]error{}
	made := s.start
	s.start = func() error { return nil }
	if err := s.turnOn(&out); err == nil || s.on || !strings.Contains(err.Error(), "there is no new one in") {
		t.Errorf("nothing made: %v", err)
	}
	s.start = made
	s.ran = nil
	out.Reset()
	if err := s.turnOn(&out); err != nil {
		t.Fatal(err)
	}
	if !s.on || !slices.Equal(s.ran, []string{"start borte-backup.service", "enable --now borte-backup.timer"}) || len(s.notes) != 1 || s.notes[0].Note != rootwire.NoteDailyOn {
		t.Errorf("%q, %v", s.ran, s.notes)
	}
	if text := out.String(); !strings.Contains(text, filepath.Join(s.dir, dayName(2))+" (8 bytes)") || !strings.Contains(text, "the newest 14 stay") || !strings.Contains(text, "Copy them to another machine") {
		t.Errorf("%s", text)
	}
	if info, err := os.Stat(s.dir); err != nil || info.Mode().Perm() != 0o700 {
		t.Errorf("%v, %v", info, err)
	}
	// borted, which the page goes by, is asked again when it did not hear.
	s.fails = map[string]error{"note": errors.New("no borted")}
	if err := s.turnOn(&out); err == nil || !strings.Contains(err.Error(), "Run this again: no borted") {
		t.Error(err)
	}

	s.fails, s.ran, s.notes = map[string]error{"clean": errors.New("no state")}, nil, nil
	out.Reset()
	if err := s.turnOff(&out); err != nil {
		t.Fatal(err)
	}
	if s.on || s.ran[0] != "disable --now borte-backup.timer" || len(s.notes) != 1 || s.notes[0].Note != rootwire.NoteDailyOff || !strings.Contains(out.String(), "stay") || len(filesIn(t, s.dir)) == 0 {
		t.Errorf("%q, %v, %s", s.ran, s.notes, out.String())
	}
	s.fails, s.notes = map[string]error{"disable": errors.New("no")}, nil
	if err := s.turnOff(&out); err == nil || len(s.notes) != 0 {
		t.Errorf("%v, %v", err, s.notes)
	}
	s.fails = map[string]error{"note": errors.New("no borted")}
	if err := s.turnOff(&out); err == nil || !strings.Contains(err.Error(), "Run this again: no borted") {
		t.Error(err)
	}
}

func TestSetupOffersABackupEveryDay(t *testing.T) {
	const byHand = "None is made on its own."
	for name, tt := range map[string]struct {
		answers []func(string) string
		on      bool
		says    string
	}{
		"Enter":         {[]func(string) string{types("")}, true, "keeps the newest 14"},
		"yes":           {[]func(string) string{types(" Yes ")}, true, "A backup is made every day from now on"},
		"no":            {[]func(string) string{types("No")}, false, byHand},
		"asked again":   {[]func(string) string{types("n"), types("nein"), types("no")}, false, byHand},
		"never clear":   {[]func(string) string{types("a"), types("b"), types("c"), types("")}, false, byHand},
		"the end of it": {nil, false, byHand},
	} {
		s := newDay(t)
		s.code(t)
		in, out := person(t, tt.answers...)
		if err := s.offer(out, in); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if s.on != tt.on || (len(s.notes) == 1) != tt.on || !strings.Contains(out.String(), tt.says) || strings.Contains(out.String(), byHand) == tt.on {
			t.Errorf("%s: on %v, %v:\n%s", name, s.on, s.notes, out.String())
		}
	}
	// Where one is made every day already, a new code asks nothing, and the
	// first one it opens is made at once.
	s := newDay(t)
	s.code(t)
	s.on = true
	in, out := person(t)
	if err := s.offer(out, in); err != nil || !slices.Equal(s.ran, []string{"is-enabled --quiet borte-backup.timer", "start borte-backup.service"}) || !strings.Contains(out.String(), "The next ones open with this code") {
		t.Errorf("%v, %q:\n%s", err, s.ran, out.String())
	}
}

// plays makes d's backup by write, dated for the n-th day.
func (s *dayStand) plays(t *testing.T, n int, write func(path string) (int64, error)) (string, error) {
	t.Helper()
	_, keys := newCode(t)
	made, _ := madeAt(dayName(n))
	var out bytes.Buffer
	err := s.make(&out, func() (*readied, error) {
		return &readied{filepath.Join(s.dir, dayName(n)), keys, backup.About{Made: made, Release: "v0.1.0", Gate: "gate.example.org"},
			func(_ context.Context, path string, _ *backup.Keys, _ backup.About) (int64, error) {
				return write(path)
			}}, nil
	})
	return out.String(), err
}

func whole(path string) (int64, error) { return 8, os.WriteFile(path, []byte("a backup"), 0o600) }

func TestTheNewestBackupsStay(t *testing.T) {
	s := newDay(t)
	var all []string
	for n := range 20 {
		all = append(all, dayName(n))
	}
	// Not Borte's own names, and one dated after now: none of them goes, nor
	// counts.
	others := []string{"borte-20261201T031400Z.backup.old", "borte-20261201T031400Z.BACKUP", "borte-20261301T031400Z.backup", "borte-20261201T031400.5Z.backup", "before-the-move.backup",
		".borte-0123.partial", backupName(time.Date(2031, 1, 1, 0, 0, 0, 0, time.UTC))}
	s.add(t, append(slices.Clone(all), others...)...)
	link := backupName(time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC))
	if err := os.Symlink(filepath.Join(s.dir, all[0]), filepath.Join(s.dir, link)); err != nil {
		t.Fatal(err)
	}
	folder := backupName(time.Date(2020, 1, 2, 0, 0, 0, 0, time.UTC))
	if err := os.Mkdir(filepath.Join(s.dir, folder), 0o700); err != nil {
		t.Fatal(err)
	}
	out, err := s.plays(t, 20, whole)
	if err != nil {
		t.Fatal(err)
	}
	want := append(append(slices.Clone(all[7:]), dayName(20), link, folder), others...)
	slices.Sort(want)
	if got := filesIn(t, s.dir); !slices.Equal(got, want) {
		t.Errorf("stay: %v\nwant: %v", got, want)
	}
	if strings.Count(out, "is taken away: the newest 14 stay") != 7 || !strings.Contains(out, dayName(20)+" is made, and whole (8 bytes)") {
		t.Errorf("%s", out)
	}
	if len(s.notes) != 1 || !s.notes[0].Daily || s.notes[0].Note != rootwire.NoteMade || s.notes[0].Bytes != 8 {
		t.Errorf("%+v", s.notes)
	}
	// With fewer, all stay.
	s = newDay(t)
	s.add(t, all[:daily.Keep-1]...)
	if _, err := s.plays(t, 20, whole); err != nil || len(filesIn(t, s.dir)) != daily.Keep {
		t.Errorf("%v, %v", err, filesIn(t, s.dir))
	}
	// A clock set back dates today's before the others. None of them goes.
	s = newDay(t)
	s.add(t, all...)
	if _, err := s.plays(t, -5, whole); err != nil || len(filesIn(t, s.dir)) != 21 {
		t.Errorf("%v, %v", err, filesIn(t, s.dir))
	}
}

// An old backup goes only after a new one is whole, and the page is told why
// there is no new one.
func TestADayThatFailsTakesNothingAway(t *testing.T) {
	var all []string
	for n := range 20 {
		all = append(all, dayName(n))
	}
	full := func(string) (int64, error) { return 0, errors.New("the disk is full") }
	s := newDay(t)
	s.add(t, all...)
	if _, err := s.plays(t, 20, full); err == nil || !strings.Contains(err.Error(), "the disk is full") || len(filesIn(t, s.dir)) != 20 {
		t.Errorf("%v, %v", err, filesIn(t, s.dir))
	}
	if len(s.notes) != 1 || !s.notes[0].Daily || s.notes[0].Note != rootwire.NoteFailed || s.notes[0].Why != "the disk is full" {
		t.Errorf("%+v", s.notes)
	}
	// Before it is begun, too.
	s.notes = nil
	if err := s.make(&bytes.Buffer{}, func() (*readied, error) { return nil, errors.New("no recovery code") }); err == nil || len(s.notes) != 1 || !s.notes[0].Daily || s.notes[0].Why != "no recovery code" {
		t.Errorf("%v, %+v", err, s.notes)
	}
	// A folder that is not there, or is not root's alone, holds none.
	for name, spoil := range map[string]func(){
		"no folder":      func() { _ = os.RemoveAll(s.dir) },
		"a link":         func() { _ = os.Rename(s.dir, s.dir+"2"); _ = os.Symlink(s.dir+"2", s.dir) },
		"others may":     func() { _ = os.Chmod(s.dir, 0o770) }, // #nosec G302 -- on purpose.
		"another's":      func() { s.owner++ },
		"a file for one": func() { _ = os.RemoveAll(s.dir); _ = os.WriteFile(s.dir, nil, 0o600) },
	} {
		s = newDay(t)
		s.add(t, all[0])
		spoil()
		called := false
		if _, err := s.plays(t, 20, func(string) (int64, error) { called = true; return 0, errors.New("begun") }); err == nil || called || len(s.notes) != 1 || !strings.Contains(s.notes[0].Why, s.dir) {
			t.Errorf("%s: %v, begun %v, %+v", name, err, called, s.notes)
		}
		s.code(t)
		s.ran = nil
		if err := s.turnOn(&bytes.Buffer{}); name != "no folder" && (err == nil || len(s.ran) != 0) {
			t.Errorf("%s: turned on: %v, %q", name, err, s.ran)
		}
	}
	// One that is made, and that borted did not note, stands; the old go.
	s = newDay(t)
	s.add(t, all...)
	s.fails["note"] = errors.New("no borted")
	if _, err := s.plays(t, 20, whole); err == nil || !strings.Contains(err.Error(), "the backup is good") || len(filesIn(t, s.dir)) != daily.Keep {
		t.Errorf("%v, %v", err, filesIn(t, s.dir))
	}
}

func TestWhatACutOffBackupLeftGoes(t *testing.T) {
	s := newDay(t)
	made, _ := madeAt(dayName(3))
	for name, age := range map[string]time.Duration{".borte-old.partial": 25 * time.Hour, ".borte-new.partial": 23 * time.Hour, ".other-old.partial": 90 * time.Hour, ".borte-old.txt": 90 * time.Hour} {
		s.add(t, name)
		if err := os.Chtimes(filepath.Join(s.dir, name), made.Add(-age), made.Add(-age)); err != nil {
			t.Fatal(err)
		}
	}
	folder := filepath.Join(s.dir, ".borte-folder.partial")
	if err := errors.Join(os.Mkdir(folder, 0o700), os.Chtimes(folder, made.Add(-90*time.Hour), made.Add(-90*time.Hour))); err != nil {
		t.Fatal(err)
	}
	if _, err := s.plays(t, 3, whole); err != nil {
		t.Fatal(err)
	}
	if got, want := filesIn(t, s.dir), []string{".borte-folder.partial", ".borte-new.partial", ".borte-old.txt", ".other-old.partial", dayName(3)}; !slices.Equal(got, want) {
		t.Errorf("%v, want %v", got, want)
	}
}

// The daily backup's unit is handed the sealing key opened: it could not ask
// systemd to open it.
func TestTheDailyBackupTakesTheSealingKeySystemdOpened(t *testing.T) {
	dir := private(t)
	t.Setenv("CREDENTIALS_DIRECTORY", dir)
	key := bytes.Repeat([]byte{9}, seal.KeySize)
	put(t, filepath.Join(dir, seal.Credential), key, 0o400)
	if got, err := unsealKey(); err != nil || !bytes.Equal(got, key) {
		t.Errorf("%v, %x", err, got)
	}
	if err := os.Chmod(filepath.Join(dir, seal.Credential), 0o444); err != nil { // #nosec G302 -- on purpose.
		t.Fatal(err)
	}
	if _, err := unsealKey(); !errors.Is(err, credential.ErrNotPrivate) {
		t.Errorf("a key others may read: %v", err)
	}
}

func TestOnlyAProgramThatStaysMakesTheDailyBackups(t *testing.T) {
	for _, exe := range []string{"/root/borte", "/home/nigar/borte", "/tmp/borte", "/run/borte"} {
		if err := staysPut(exe); err == nil {
			t.Errorf("%s was taken", exe)
		}
	}
	for _, exe := range []string{"/usr/local/bin/borte", "/usr/bin/borte", "/opt/borte/borte", "/rooted/borte"} {
		if err := staysPut(exe); err != nil {
			t.Errorf("%s: %v", exe, err)
		}
	}
	if err := staysPut("/opt/a gate/borte"); err == nil || !strings.Contains(err.Error(), "letters, digits") {
		t.Error(err)
	}
}
