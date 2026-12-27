//go:build linux

package main

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/denyfirst/borte/internal/backup"
	"github.com/denyfirst/borte/internal/install"
	"github.com/denyfirst/borte/internal/issuer"
	"github.com/denyfirst/borte/internal/keypair"
	"github.com/denyfirst/borte/internal/netd"
	"github.com/denyfirst/borte/internal/rootwire"
	"github.com/denyfirst/borte/internal/store"
)

func TestRootSaysWhatWasLostBeforeAGateComesBack(t *testing.T) {
	r := opened(t)
	all := must[[]comer](t)(r.comers(backupMade))
	r.settings.Endpoint = "new.example.org"
	in, out := person(t, types("7"), types("3, 1"), types("1"), types("  "), types("yes"))
	back, err := r.ask(out, in, all)
	if err != nil {
		t.Fatal(err)
	}
	if len(back) != 3 || back[0].addr != at("11") || back[1].addr != at("13") || back[2].who != all[4].who {
		t.Errorf("%d come back", len(back))
	}
	if left := must[[]comer](t)(r.comers(backupMade)); len(left) != 3 {
		t.Errorf("the gate keeps %d", len(left))
	}
	shown := out.String()
	for _, want := range []string{"revoked after 27 December 2026.", "7 is not a number in the list.\n", "  stays out: Leyla, phone\n",
		"Coming back: 3. Staying out: 2. Everyone begins locked.", "at new.example.org:51820, so that must lead to this server", "two gates with one key must never both run", "Type yes to restore gate.example.org on this host: "} {
		if strings.Count(shown, want) != 1 {
			t.Errorf("%q is there %d times in:\n%s", want, strings.Count(shown, want), shown)
		}
	}
}

func TestAGateComesBackOnlyOnRootsYes(t *testing.T) {
	wrong := slices.Repeat([]func(string) string{types("x")}, codeTries)
	for name, tt := range map[string]struct {
		typed []func(string) string
		why   string
	}{
		"not yes":                {[]func(string) string{types("1"), types(""), types("no")}, "you did not type yes: nothing changed"},
		"y alone":                {[]func(string) string{types(""), types("y")}, "nothing changed"},
		"Enter twice":            {[]func(string) string{types(""), types("")}, "nothing changed"},
		"Ctrl+C at the list":     {nil, "cancelled: nothing changed"},
		"Ctrl+C at the last yes": {[]func(string) string{types("")}, "cancelled: nothing changed"},
		"only wrong numbers":     {wrong, "x is not a number in the list: nothing changed"},
	} {
		r := opened(t)
		before := bytes.Clone(r.small[partNetwork])
		all := must[[]comer](t)(r.comers(backupMade))
		in, out := person(t, tt.typed...)
		if _, err := r.ask(out, in, all); err == nil || !strings.Contains(err.Error(), tt.why) {
			t.Errorf("%s: %v", name, err)
		}
		if left := must[[]comer](t)(r.comers(backupMade)); len(left) != len(all) || !bytes.Equal(before, r.small[partNetwork]) {
			t.Errorf("%s: something was left out", name)
		}
	}
	// A gate with nothing in it asks for the yes alone.
	r := opened(t)
	in, out := person(t, types("yes"))
	if back, err := r.ask(out, in, nil); err != nil || len(back) != 0 || strings.Contains(out.String(), "Not to come back") {
		t.Errorf("%v\n%s", err, out.String())
	}
}

func TestEachProgramGetsItsOwnFilesBack(t *testing.T) {
	r := opened(t)
	_, keys := newCode(t)
	db := filepath.Join(private(t), store.File)
	put(t, db, []byte("the database"), 0o600)
	top := private(t)
	in := func(name string) owned {
		return owned{dir: filepath.Join(top, name), uid: me(), gid: uint32(os.Getegid())} // #nosec G115 -- a Linux GID fits in uint32.
	}
	to := filled{netd: in("netd"), borted: in("borted"), proxy: in("proxy"), certd: in("certd"), backup: in("backup")}
	if err := r.fill(to, db, keys); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string][]byte{
		"netd/" + serverKeyFile: r.small[partServerKey], "netd/" + netd.StateFile: r.small[partNetwork],
		"borted/" + keypair.PagesFiles.Cert: r.small[partPagesCert], "borted/" + keypair.PagesFiles.Key: r.small[partPagesKey], "borted/" + store.File: []byte("the database"),
		"proxy/" + keypair.PlacesFiles.Cert: r.small[partPlacesCert], "proxy/" + keypair.PlacesFiles.Key: r.small[partPlacesKey],
		"certd/" + accountFile: r.small[partAccount], "certd/" + bookFile: r.small[partBook], "backup/" + backupKeys: keys.Encode(),
	} {
		got, err := os.ReadFile(filepath.Join(top, path)) // #nosec G304 -- the test's own.
		if err != nil || !bytes.Equal(got, want) || len(want) == 0 {
			t.Errorf("%s: %v", path, err)
		}
		if info, err := os.Stat(filepath.Join(top, path)); err != nil || info.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v, %v", path, info, err)
		}
	}
	n := 0
	if err := filepath.WalkDir(top, func(path string, d fs.DirEntry, err error) error {
		if err == nil && d.IsDir() {
			if info, err := d.Info(); err != nil || info.Mode().Perm() != 0o700 {
				t.Errorf("%s: %v, %v", path, info.Mode(), err)
			}
		} else {
			n++
		}
		return err
	}); err != nil || n != 10 {
		t.Errorf("%d files, %v", n, err)
	}
	if _, err := os.Lstat(db); !errors.Is(err, fs.ErrNotExist) {
		t.Error("the database is still where it was made")
	}
	// The sealing key is systemd's to keep, sealed, and never a plain file.
	if err := filepath.WalkDir(top, func(path string, d fs.DirEntry, _ error) error {
		if d.IsDir() {
			return nil
		}
		b, err := os.ReadFile(path) // #nosec G304 G122 -- the test's own.
		if bytes.Contains(b, r.small[partSealing]) {
			t.Errorf("%s holds the sealing key", path)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	// Over a directory that is there already nothing is written.
	if err := r.fill(to, db, keys); !errors.Is(err, fs.ErrExist) {
		t.Errorf("a second time: %v", err)
	}
	// A gate that never had a certificate comes back without one.
	for _, p := range []string{partPagesCert, partPagesKey, partPlacesCert, partPlacesKey, partAccount, partBook} {
		delete(r.small, p)
	}
	put(t, db, []byte("the database"), 0o600)
	top = private(t)
	if err := r.fill(filled{netd: in("netd"), borted: in("borted"), proxy: in("proxy"), certd: in("certd"), backup: in("backup")}, db, keys); err != nil {
		t.Fatal(err)
	}
	if left := append(filesIn(t, filepath.Join(top, "proxy")), filesIn(t, filepath.Join(top, "certd"))...); len(left) != 0 {
		t.Errorf("%v", left)
	}
}

// Each program can read what is its own, and no other's.
func TestKernelEachProgramOwnsWhatComesBack(t *testing.T) {
	if os.Getenv("BORTE_KERNEL_TESTS") != "1" || os.Geteuid() != 0 {
		t.Skip("root-only tests run in CI's privileged step (BORTE_KERNEL_TESTS=1)")
	}
	r := opened(t)
	_, keys := newCode(t)
	db, top := filepath.Join(private(t), store.File), private(t)
	put(t, db, []byte("the database"), 0o600)
	of := func(name string, id uint32) owned {
		return owned{dir: filepath.Join(top, name), uid: id, gid: id + 100}
	}
	owners := map[string]uint32{"netd": 4100, "borted": 4101, "proxy": 4102, "certd": 4103, "backup": 0}
	if err := r.fill(filled{netd: of("netd", 4100), borted: of("borted", 4101), proxy: of("proxy", 4102), certd: of("certd", 4103), backup: owned{dir: filepath.Join(top, "backup")}}, db, keys); err != nil {
		t.Fatal(err)
	}
	for name, id := range owners {
		group := id + 100
		if id == 0 {
			group = 0
		}
		for _, f := range append(filesIn(t, filepath.Join(top, name)), "") {
			info, err := os.Lstat(filepath.Join(top, name, f))
			if err != nil {
				t.Fatal(err)
			}
			if st := info.Sys().(*syscall.Stat_t); st.Uid != id || st.Gid != group || info.Mode().Perm()&0o077 != 0 {
				t.Errorf("%s/%s: %d:%d %v", name, f, st.Uid, st.Gid, info.Mode())
			}
		}
	}
}

func TestARestoredGateIsAskedForItsAdmins(t *testing.T) {
	r := opened(t)
	var ran []string
	run := func(name string, args ...string) error {
		ran = append(ran, name+" "+strings.Join(args, " "))
		return nil
	}
	gives := func(names ...string) func(rootwire.Request) (rootwire.Reply, error) {
		return func(req rootwire.Request) (rootwire.Reply, error) {
			reply := rootwire.Reply{OK: true}
			for _, n := range names {
				reply.Admins = append(reply.Admins, rootwire.Admin{Name: n})
			}
			if req.Verb != rootwire.AdminList {
				t.Errorf("asked %v", req.Verb)
			}
			return reply, nil
		}
	}
	names, err := r.look(run, gives("Nigar", "Farid"), 2)
	if err != nil || !slices.Equal(names, []string{"Nigar", "Farid"}) {
		t.Errorf("%v, %v", names, err)
	}
	// Its certificate is root's own: borte-certd is turned off again.
	if want := []string{"systemctl disable --now " + strings.Join(install.CertdSockets, " ")}; !slices.Equal(ran, want) {
		t.Errorf("%q", ran)
	}
	no := errors.New("no")
	if _, err := r.look(func(string, ...string) error { return no }, gives(), 0); !errors.Is(err, no) {
		t.Errorf("borte-certd stays on: %v", err)
	}
	for _, n := range []int{1, 3} {
		if _, err := r.look(run, gives("Nigar", "Farid"), n); err == nil {
			t.Errorf("two admins for %d", n)
		}
	}
	if _, err := r.look(run, func(rootwire.Request) (rootwire.Reply, error) { return rootwire.Reply{}, no }, 2); !errors.Is(err, no) {
		t.Errorf("no answer: %v", err)
	}
	// With a yes to a CA, or no certificate at all, it stays on.
	ran = nil
	r.yes = issuer.Yes{Directory: install.LetsEncrypt, Terms: "https://ca.example.org/terms.pdf"}
	if _, err := r.look(run, gives(), 0); err != nil || len(ran) != 0 {
		t.Errorf("%q, %v", ran, err)
	}
	r.yes = issuer.Yes{}
	delete(r.small, partPagesCert)
	if _, err := r.look(run, gives(), 0); err != nil || len(ran) != 0 {
		t.Errorf("%q, %v", ran, err)
	}
}

func TestRestoringNeedsATerminalAndTheRightCode(t *testing.T) {
	if err := runRestore(command{file: "/none"}, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "on a terminal") {
		t.Errorf("with no terminal: %v", err)
	}
	g, db := comingBack(t)
	code, keys := newCode(t)
	var b bytes.Buffer
	if err := backup.Write(&b, keys, about(), append(g.parts(), backup.Part{Name: partStore, Size: int64(len(db)), Data: bytes.NewReader(db)})); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "gate.backup")
	put(t, path, b.Bytes(), 0o600)
	f, size, err := openFile(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	other, _ := newCode(t)
	in, out := person(t, types(other.Text()))
	if _, _, _, err := openBackup(out, in, f, size); err == nil {
		t.Error("another gate's code opened it")
	}
	in, out = person(t, types(code.Text()))
	_, back, typed, err := openBackup(out, in, f, size)
	if err != nil || typed != code {
		t.Fatalf("%v", err)
	}
	secret := back.small[partSealing]
	back.clear()
	if !bytes.Equal(secret, make([]byte, len(secret))) || len(secret) == 0 {
		t.Error("the sealing key stays in memory")
	}
	for _, not := range []string{t.TempDir(), "/dev/null"} {
		if _, _, err := openFile(not); err == nil || !strings.Contains(err.Error(), "is not a file") {
			t.Errorf("%s: %v", not, err)
		}
	}
}

func TestOneCommandSetsUpAHostAtATime(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lock")
	first := must[*os.File](t)(takeLock(path))
	if _, err := takeLock(path); err == nil || !strings.Contains(err.Error(), "another borte") {
		t.Errorf("a second one: %v", err)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	must[*os.File](t)(takeLock(path)).Close()
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := takeLock(link); !errors.Is(err, syscall.ELOOP) {
		t.Errorf("through a link: %v", err)
	}
}
