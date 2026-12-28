//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"io/fs"
	"maps"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/denyfirst/borte/internal/backup"
	"github.com/denyfirst/borte/internal/install"
	"github.com/denyfirst/borte/internal/keypair"
	"github.com/denyfirst/borte/internal/netd"
	"github.com/denyfirst/borte/internal/privfile"
	"github.com/denyfirst/borte/internal/rootwire"
	"github.com/denyfirst/borte/internal/seqpacket"
	"github.com/denyfirst/borte/internal/store"
)

func me() uint32 { return uint32(os.Geteuid()) } // #nosec G115 -- a Linux UID fits in uint32.

// private is a new directory only its owner may enter.
func private(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "private")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func put(t *testing.T, path string, data []byte, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, data, mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

func filesIn(t *testing.T, dir string) (names []string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

func newCode(t *testing.T) (backup.Code, *backup.Keys) {
	t.Helper()
	code := must[backup.Code](t)(backup.NewCode())
	return code, must[*backup.Keys](t)(code.Keys())
}

// person sits at root's terminal: each of its answers is made from what the
// terminal shows when borte asks.
func person(t *testing.T, answers ...func(shown string) string) (*console, *screen) {
	t.Helper()
	lines, s := make(chan string), &screen{shown: make(chan string)}
	done := make(chan struct{})
	t.Cleanup(func() { close(done) })
	go func() {
		defer close(lines)
		for _, a := range answers {
			var typed string
			select {
			case shown := <-s.shown:
				typed = a(shown)
			case <-done:
				return
			}
			select {
			case lines <- typed:
			case <-done:
				return
			}
		}
	}()
	return &console{lines: lines, stop: make(chan os.Signal, 1)}, s
}

// screen is root's terminal; ask is written at each of borte's questions.
type screen struct {
	bytes.Buffer
	shown chan string
	colon bool // every line that ends in a colon asks something
}

func (s *screen) Write(p []byte) (int, error) {
	n, err := s.Buffer.Write(p)
	for _, ask := range []string{"Type yes", "Enter: ", "right: ", "recovery code: ", "Not to come back: ", " to take it off: ", ": "} {
		if text := s.String(); ask != ": " && strings.Contains(string(p), ask) || s.colon && strings.HasSuffix(string(p), ": ") {
			go func() {
				select {
				case s.shown <- text:
				case <-time.After(5 * time.Second):
				}
			}()
			break
		}
	}
	return n, err
}

// now is what the terminal shows after its last clearing.
func (s *screen) now() string { return s.String()[strings.LastIndex(s.String(), clearScreen)+1:] }

func types(text string) func(string) string { return func(string) string { return text } }

// codeOn reads the code off the screen.
func codeOn(t *testing.T, shown string) backup.Code {
	t.Helper()
	for line := range strings.Lines(shown[strings.LastIndex(shown, "The recovery code for"):]) {
		if c, err := backup.ParseCode(line); err == nil {
			return c
		}
	}
	t.Error("no code is on the screen")
	return backup.Code{}
}

func TestTheRecoveryCodeIsKeptOnlyByThePerson(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "borte-backup")
	var code backup.Code
	notes := 0
	note := func() error { notes++; return nil }
	see := func(shown string) string { code = codeOn(t, shown); return "" }
	other, _ := newCode(t)
	in, out := person(t, see, types(other.Text()), types(""), see, func(shown string) string {
		if codeOn(t, shown[:strings.LastIndex(shown, clearScreen)]) != code || strings.Contains(shown[strings.LastIndex(shown, clearScreen):], code.Text()[:9]) {
			t.Error("the code is still on the screen while it is typed back")
		}
		return strings.ToLower(strings.ReplaceAll(code.Text(), "-", " "))
	})
	if err := newBackupCode(out, in, dir, me(), note); err != nil {
		t.Fatal(err)
	}
	if text := out.String(); strings.LastIndex(text, clearScreen) < strings.LastIndex(text, "right: ") {
		t.Error("what was typed back stays on the screen")
	}
	if notes != 1 || strings.Contains(out.now(), code.Text()[:9]) || !strings.Contains(out.String(), "That is another recovery code.") {
		t.Errorf("%d notes, and the screen ends as:\n%s", notes, out.now())
	}
	info, err := os.Stat(dir)
	if err != nil || info.Mode().Perm() != 0o700 {
		t.Errorf("%v, %v", info.Mode(), err)
	}
	kept, err := privfile.Read(dir, backupKeys, me(), 4<<10)
	if err != nil {
		t.Fatal(err)
	}
	want := must[*backup.Keys](t)(code.Keys())
	if !bytes.Equal(kept, want.Encode()) {
		t.Error("the keys kept are not the code's")
	}
	if text := strings.ReplaceAll(code.Text(), "-", ""); bytes.Contains(kept, []byte(text)) || bytes.Contains(kept, []byte(text[:16])) {
		t.Error("the server kept the code")
	}
	if names := filesIn(t, dir); len(names) != 1 {
		t.Errorf("%v", names)
	}

	// A new code asks first, and until it is typed back the old one stays.
	for name, answers := range map[string][]func(string) string{
		"no yes":         {types("y")},
		"cancelled":      {types("yes")},
		"never right":    {types("yes"), see, types("x"), types(""), see, types("x"), types(""), see, types("x"), types("")},
		"left half-way":  {types("yes"), see},
		"right too late": {types("yes"), see, types("x")},
	} {
		in, out := person(t, answers...)
		if err := newBackupCode(out, in, dir, me(), note); err == nil || !strings.Contains(err.Error(), "nothing changed") {
			t.Errorf("%s: %v", name, err)
		}
		if shown := strings.Contains(out.String(), "The recovery code for this gate's backups"); shown != (name != "no yes") {
			t.Errorf("%s: a code was shown: %v", name, shown)
		}
		if again, err := privfile.Read(dir, backupKeys, me(), 4<<10); err != nil || !bytes.Equal(again, kept) || notes != 1 {
			t.Errorf("%s: the old code's keys changed: %v, %d notes", name, err, notes)
		}
	}
	in, out = person(t, types("yes"), see, func(string) string { return code.Text() })
	if err := newBackupCode(out, in, dir, me(), func() error { return errors.New("no borted") }); err == nil || !strings.Contains(err.Error(), "audit log does not say so: no borted") {
		t.Error(err)
	}
	if again, err := privfile.Read(dir, backupKeys, me(), 4<<10); err != nil || bytes.Equal(again, kept) {
		t.Errorf("the new code is not in use: %v", err)
	}
	// Keys another user could have put there are not replaced in silence.
	put(t, filepath.Join(dir, backupKeys), kept, 0o644)
	in, out = person(t)
	if err := newBackupCode(out, in, dir, me(), note); err == nil || out.Len() != 0 {
		t.Errorf("%v, %q", err, out.String())
	}
}

func TestABackupTakesItsNameOnlyOnceItIsWhole(t *testing.T) {
	code, keys := newCode(t)
	copied := copyOf(store.SchemaVersion, 0)
	parts := func(data io.Reader) []backup.Part {
		return append(fixture(t).parts(), backup.Part{Name: partStore, Size: int64(len(copied)), Data: data})
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "gate.backup")
	size, err := writeBackup(path, keys, about(), parts(bytes.NewReader(copied)), dir)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(path)
	if err != nil || info.Size() != size || info.Mode() != 0o600 || len(filesIn(t, dir)) != 1 {
		t.Fatalf("%v, %v, %v", info, err, filesIn(t, dir))
	}
	whole := must[[]byte](t)(os.ReadFile(path)) // #nosec G304 -- the test's own file.
	f := must[*backup.File](t)(backup.Open(bytes.NewReader(whole), size, code))
	if _, err := readGate(f); err != nil {
		t.Error(err)
	}
	// Whatever is there keeps its name, and is not touched.
	if _, err := writeBackup(path, keys, about(), parts(bytes.NewReader(copied)), dir); err == nil || !strings.Contains(err.Error(), "never replaces a file") {
		t.Errorf("over a backup: %v", err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink("nowhere", link); err != nil {
		t.Fatal(err)
	}
	if _, err := writeBackup(link, keys, about(), parts(bytes.NewReader(copied)), dir); err == nil {
		t.Error("over a link that leads nowhere")
	}
	if got := must[[]byte](t)(os.ReadFile(path)); !bytes.Equal(got, whole) { // #nosec G304 -- the test's own file.
		t.Error("the first backup changed")
	}
	// What the disk did not keep as it was written gets no name.
	spoil := &spoiling{dir: dir, r: strings.NewReader(strings.Repeat("a", 1<<20))}
	if _, err := writeBackup(filepath.Join(dir, "new"), keys, about(), []backup.Part{{Name: partStore, Size: 1 << 20, Data: spoil}}, dir); !errors.Is(err, backup.ErrNotBackup) {
		t.Errorf("a backup the disk changed: %v", err)
	}
	// A store that ends early, or fails, leaves nothing behind.
	stopped := errors.New("borted stopped")
	for _, data := range []io.Reader{bytes.NewReader(copied[:9]), io.MultiReader(bytes.NewReader(copied[:9]), failing{stopped})} {
		if _, err := writeBackup(filepath.Join(dir, "new"), keys, about(), parts(data), dir); err == nil {
			t.Error("a backup of half a store was made")
		}
	}
	if names := filesIn(t, dir); len(names) != 2 {
		t.Errorf("left behind: %v", names)
	}
}

func TestARenameThatLooksFirstReplacesNothing(t *testing.T) {
	dir := t.TempDir()
	tmp, path := filepath.Join(dir, "tmp"), filepath.Join(dir, "path")
	put(t, tmp, []byte("new"), 0o600)
	if err := os.Symlink("nowhere", path); err != nil {
		t.Fatal(err)
	}
	if err := renameLooking(tmp, path); !errors.Is(err, fs.ErrExist) {
		t.Errorf("over a link: %v", err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := renameLooking(tmp, path); err != nil {
		t.Error(err)
	}
	if names := filesIn(t, dir); len(names) != 1 || names[0] != "path" {
		t.Errorf("%v", names)
	}
}

// spoiling changes the file being written in dir once it is read to its end.
type spoiling struct {
	dir string
	r   io.Reader
}

func (s *spoiling) Read(p []byte) (int, error) {
	n, err := s.r.Read(p)
	if err != nil {
		files, _ := filepath.Glob(filepath.Join(s.dir, ".borte-*.partial"))
		for _, name := range files {
			f, bad := os.OpenFile(name, os.O_WRONLY, 0) // #nosec G304 -- the test's own file.
			if bad != nil {
				return n, bad
			}
			_, _ = f.WriteAt([]byte("X"), 0)
			_ = f.Close()
		}
	}
	return n, err
}

type failing struct{ err error }

func (f failing) Read([]byte) (int, error) { return 0, f.err }

func TestABackupLeavesTheGateRoomOnItsDisk(t *testing.T) {
	_, keys := newCode(t)
	was := diskFree
	t.Cleanup(func() { diskFree = was })
	dir := t.TempDir()
	if left, err := diskFree(dir); err != nil || left <= 0 {
		t.Errorf("this disk: %d, %v", left, err)
	}
	parts := []backup.Part{{Name: "a", Size: 1000, Data: strings.NewReader(strings.Repeat("a", 1000))}}
	need := int64(1<<20 + 1000)
	for _, tt := range []struct {
		left  int64
		store string
		ok    bool
	}{
		{need + backupRoom - 1, dir, false},
		{need + backupRoom, dir, true},
		{need - 1, "/proc", false}, // the store is on another disk
		{need, "/proc", true},
	} {
		diskFree = func(string) (int64, error) { return tt.left, nil }
		path := filepath.Join(dir, "x")
		_, err := writeBackup(path, keys, about(), parts, tt.store)
		if tt.ok != (err == nil) || err != nil && !strings.HasPrefix(err.Error(), "too little room in "+dir) {
			t.Errorf("%d bytes left: %v", tt.left, err)
		}
		if err := os.Remove(path); tt.ok != (err == nil) {
			t.Error(err)
		}
		parts[0].Data = strings.NewReader(strings.Repeat("a", 1000))
	}
}

func TestABackupGoesToANewFileInAFolderThatIsThere(t *testing.T) {
	dir := t.TempDir()
	put(t, filepath.Join(dir, "old"), nil, 0o600)
	for file, want := range map[string]string{
		dir:                          filepath.Join(dir, "borte-20261227T031500Z.backup"),
		filepath.Join(dir, "new"):    filepath.Join(dir, "new"),
		filepath.Join(dir, "old"):    "",
		filepath.Join(dir, "a", "b"): "",
		filepath.Join(dir, "old/b"):  "",
	} {
		if got, err := backupPath(file, backupMade); got != want || (err == nil) != (want != "") {
			t.Errorf("%s: %s, %v", file, got, err)
		}
	}
	t.Chdir(dir)
	if got, err := backupPath("new", backupMade); err != nil || !filepath.IsAbs(got) || filepath.Base(got) != "new" {
		t.Errorf("%s, %v", got, err)
	}
}

func TestTwoBackupsInOneSecondHaveTwoNames(t *testing.T) {
	dir := private(t)
	first, made, err := named(dir)
	if err != nil {
		t.Fatal(err)
	}
	put(t, first, []byte("a backup"), 0o600)
	put(t, filepath.Join(dir, backupName(made.Add(time.Second))), []byte("a backup"), 0o600)
	path, later, err := named(dir)
	if err != nil || filepath.Dir(path) != dir || filepath.Base(path) != backupName(later) || later.Before(made.Add(2*time.Second)) {
		t.Errorf("%s, %s after %s: %v", path, later, made, err)
	}
	if _, err := os.Lstat(path); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("%s: %v", path, err)
	}
	// A name root gave is taken, or refused, and never waited for.
	if _, _, err := named(first); err == nil || !strings.Contains(err.Error(), "never replaces a file") {
		t.Error(err)
	}
}

// onDisk puts a gate's files where its programs keep them, all this user's.
func onDisk(t *testing.T, g *gate) gateFiles {
	t.Helper()
	at := func() owned { return owned{dir: private(t), uid: me()} }
	f := gateFiles{netd: at(), borted: at(), proxy: at(), certd: at(), root: me(),
		settings: filepath.Join(t.TempDir(), "settings.json"), ceiling: filepath.Join(t.TempDir(), "ceiling"),
		sealingKey: func() ([]byte, error) { return bytes.Clone(g.small[partSealing]), nil }}
	for path, part := range map[string]string{
		filepath.Join(f.netd.dir, serverKeyFile):             partServerKey,
		filepath.Join(f.netd.dir, netd.StateFile):            partNetwork,
		filepath.Join(f.certd.dir, accountFile):              partAccount,
		filepath.Join(f.certd.dir, bookFile):                 partBook,
		filepath.Join(f.borted.dir, keypair.PagesFiles.Cert): partPagesCert,
		filepath.Join(f.borted.dir, keypair.PagesFiles.Key):  partPagesKey,
		filepath.Join(f.proxy.dir, keypair.PlacesFiles.Cert): partPlacesCert,
		filepath.Join(f.proxy.dir, keypair.PlacesFiles.Key):  partPlacesKey,
	} {
		put(t, path, g.small[part], 0o600)
	}
	put(t, f.settings, g.small[partSettings], 0o644)
	put(t, f.ceiling, g.small[partCeiling], 0o644)
	return f
}

func TestABackupTakesEveryFileOfTheGate(t *testing.T) {
	g := fixture(t)
	want := maps.Clone(g.small)
	s := must[netd.Snapshot](t)(netd.DecodeSnapshot(g.small[partNetwork]))
	s.Unlocked = []netd.SnapshotUntil{{Addr: netip.MustParseAddr("10.77.0.10"), Until: 1_800_000_000}}
	g.small[partNetwork] = must[[]byte](t)(netd.EncodeSnapshot(s))
	f := onDisk(t, g)
	got, err := f.read()
	if err != nil {
		t.Fatal(err)
	}
	// All as it is, but the device that was unlocked is locked.
	if !maps.EqualFunc(got.small, want, bytes.Equal) || len(got.small) != len(small) {
		t.Errorf("%d parts of %d", len(got.small), len(small))
	}

	// A pair is read again while one half is being replaced.
	cert, key := pairPEM(t)
	put(t, filepath.Join(f.borted.dir, keypair.PagesFiles.Key), key, 0o600)
	go func() {
		time.Sleep(100 * time.Millisecond)
		_ = os.WriteFile(filepath.Join(f.borted.dir, keypair.PagesFiles.Cert), cert, 0o600)
	}()
	if got, err = f.read(); err != nil || !bytes.Equal(got.small[partPagesCert], cert) {
		t.Errorf("a certificate that was being replaced: %v", err)
	}
	put(t, filepath.Join(f.proxy.dir, keypair.PlacesFiles.Key), key, 0o600)
	if _, err = f.read(); err == nil || !strings.Contains(err.Error(), "places key is not its certificate's") {
		t.Errorf("another certificate's key: %v", err)
	}
}

func TestABackupIsNotMadeOfFilesAnotherCouldHaveWritten(t *testing.T) {
	for name, spoil := range map[string]func(*gateFiles){
		"a server key others may read": func(f *gateFiles) { _ = os.Chmod(filepath.Join(f.netd.dir, serverKeyFile), 0o644) }, // #nosec G302 -- on purpose.
		"no server key":                func(f *gateFiles) { _ = os.Remove(filepath.Join(f.netd.dir, serverKeyFile)) },
		"no state":                     func(f *gateFiles) { _ = os.Remove(filepath.Join(f.netd.dir, netd.StateFile)) },
		"an account that is a link": func(f *gateFiles) {
			p := filepath.Join(f.certd.dir, accountFile)
			_ = os.Rename(p, p+"2")
			_ = os.Symlink(p+"2", p)
		},
		"another's directory":           func(f *gateFiles) { f.borted.uid++ },
		"settings others may write":     func(f *gateFiles) { _ = os.Chmod(f.settings, 0o666) }, // #nosec G302 -- on purpose.
		"a ceiling the group may write": func(f *gateFiles) { _ = os.Chmod(f.ceiling, 0o664) },  // #nosec G302 -- on purpose.
		"a ceiling not root's":          func(f *gateFiles) { f.root++ },
		"no ceiling":                    func(f *gateFiles) { _ = os.Remove(f.ceiling) },
		"settings that are a link": func(f *gateFiles) {
			_ = os.Rename(f.settings, f.settings+"2")
			_ = os.Symlink(f.settings+"2", f.settings)
		},
		"settings that are a folder": func(f *gateFiles) { f.settings = f.netd.dir },
		"settings too large":         func(f *gateFiles) { _ = os.WriteFile(f.settings, make([]byte, install.MaxSettings+1), 0o600) },
		"a ceiling too large":        func(f *gateFiles) { _ = os.WriteFile(f.ceiling, longCeiling(), 0o600) },
		"a sealing key systemd does not open": func(f *gateFiles) {
			f.sealingKey = func() ([]byte, error) { return nil, errors.New("no") }
		},
	} {
		f := onDisk(t, fixture(t))
		spoil(&f)
		if _, err := f.read(); err == nil {
			t.Errorf("%s: taken", name)
		}
	}
}

// A pipe is neither waited for nor taken as an empty file.
func TestRootsFileIsAFile(t *testing.T) {
	pipe := filepath.Join(t.TempDir(), "pipe")
	if err := unix.Mkfifo(pipe, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{pipe, private(t)} {
		if _, err := rootFile(path, me(), 100); err == nil || !strings.HasSuffix(err.Error(), "is not root's alone to write") {
			t.Errorf("%s: %v", path, err)
		}
	}
	file := given(t, "file", []byte("abc"))
	if b, err := rootFile(file, me(), 3); err != nil || string(b) != "abc" {
		t.Errorf("%q, %v", b, err)
	}
	if _, err := rootFile(file, me(), 2); err == nil {
		t.Error("a file over its size was taken")
	}
}

// givingBorted answers root's request for the store's copy with a size and
// packets of its own making.
func givingBorted(t *testing.T, reply rootwire.Reply, packets ...[]byte) string {
	t.Helper()
	was := rootSocketUID
	rootSocketUID = me()
	t.Cleanup(func() { rootSocketUID = was })
	path := filepath.Join(t.TempDir(), "root.sock")
	ln, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: path, Net: "unixpacket"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	req := rootwire.Request{Verb: rootwire.StoreCopy}
	go func() {
		c, err := ln.AcceptUnix()
		if err != nil {
			return
		}
		defer c.Close()
		data, err := seqpacket.Read(c, rootwire.MaxMessage, time.Now().Add(5*time.Second))
		if got, bad := rootwire.DecodeRequest(data); err != nil || bad != nil || got.Verb != req.Verb {
			t.Errorf("borte sent %q", data)
			return
		}
		out, err := rootwire.EncodeReply(req, reply)
		if err != nil {
			out = []byte("{}") // no answer at all, on purpose
		}
		for _, p := range append([][]byte{out}, packets...) {
			if p == nil { // borted waits, and root leaves
				_, _ = seqpacket.Read(c, 1, time.Now().Add(5*time.Second))
				return
			}
			if err := seqpacket.Write(c, p, time.Now().Add(5*time.Second)); err != nil {
				return
			}
		}
	}()
	return path
}

func TestTheStoresCopyIsReadToItsEndAndNoFurther(t *testing.T) {
	data := make([]byte, 3*rootwire.MaxPacket/2)
	_, _ = rand.Read(data)
	a, b, c := data[:rootwire.MaxPacket], data[rootwire.MaxPacket:rootwire.MaxPacket+1], data[rootwire.MaxPacket+1:]
	size := int64(len(data))
	path := givingBorted(t, rootwire.Reply{OK: true, Size: size}, a, b, c, []byte("more"))
	got, from, err := askStoreCopy(context.Background(), path)
	if err != nil || got != size {
		t.Fatal(got, err)
	}
	if back, err := io.ReadAll(iotestOneByOne{from}); err != nil || !bytes.Equal(back, data) {
		t.Errorf("%d bytes of %d: %v", len(back), size, err)
	}
	from.Close()

	const early = "borted stopped before it gave its whole database"
	for name, packets := range map[string][][]byte{
		"it left early":     {a, b},
		"a packet too much": {a, a},
		"it left at once":   {},
		"an empty packet":   {a, {}},
	} {
		_, from, err := askStoreCopy(context.Background(), givingBorted(t, rootwire.Reply{OK: true, Size: size}, packets...))
		if err != nil {
			t.Fatal(name, err)
		}
		if back, err := io.ReadAll(from); err == nil || !strings.HasPrefix(err.Error(), early) || int64(len(back)) >= size {
			t.Errorf("%s: %d bytes of %d, %v", name, len(back), size, err)
		}
		from.Close()
	}
	if _, _, err := askStoreCopy(context.Background(), givingBorted(t, rootwire.Reply{Why: "too little room"})); err == nil || err.Error() != "too little room" {
		t.Errorf("a refusal: %v", err)
	}
	if _, _, err := askStoreCopy(context.Background(), givingBorted(t, rootwire.Reply{OK: true})); err == nil || !strings.Contains(err.Error(), "the same version") {
		t.Errorf("an answer of another version: %v", err)
	}
	if _, _, err := askStoreCopy(context.Background(), filepath.Join(t.TempDir(), "none")); err == nil || !strings.Contains(err.Error(), "borted is not running") {
		t.Errorf("no borted: %v", err)
	}
}

// Ctrl+C while borted's copy is coming ends it, and no file stays.
func TestCtrlCLeavesNoHalfBackup(t *testing.T) {
	_, keys := newCode(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	size, from, err := askStoreCopy(ctx, givingBorted(t, rootwire.Reply{OK: true, Size: 100}, []byte("a"), nil))
	if err != nil {
		t.Fatal(err)
	}
	defer from.Close()
	time.AfterFunc(50*time.Millisecond, cancel)
	dir := t.TempDir()
	begun := time.Now()
	if _, err := writeBackup(filepath.Join(dir, "x"), keys, about(), []backup.Part{{Name: partStore, Size: size, Data: from}}, dir); err == nil {
		t.Error("a stopped backup was made")
	}
	if took := time.Since(begun); took > 4*time.Second || len(filesIn(t, dir)) != 0 {
		t.Errorf("after %s: %v", took, filesIn(t, dir))
	}
}

type iotestOneByOne struct{ r io.Reader }

func (o iotestOneByOne) Read(p []byte) (int, error) {
	if len(p) > 7 {
		p = p[:7]
	}
	return o.r.Read(p)
}

func TestABackupIsCheckedWithItsCode(t *testing.T) {
	code, keys := newCode(t)
	other, _ := newCode(t)
	write := func(copied []byte) []byte {
		var b bytes.Buffer
		if err := backup.Write(&b, keys, about(), append(fixture(t).parts(), backup.Part{Name: partStore, Size: int64(len(copied)), Data: bytes.NewReader(copied)})); err != nil {
			t.Fatal(err)
		}
		return b.Bytes()
	}
	good := write(copyOf(store.SchemaVersion, 0))
	changed := bytes.Clone(good)
	changed[len(changed)/2] ^= 1
	for name, tt := range map[string]struct {
		file  []byte
		typed []string
		err   error
	}{
		"right":             {good, []string{code.Text()}, nil},
		"right after slips": {good, []string{"", "x" + code.Text(), code.Text()}, nil},
		"another code":      {good, []string{other.Text()}, backup.ErrOtherCode},
		"changed":           {changed, []string{code.Text()}, backup.ErrChanged},
		"another file":      {[]byte("hello"), []string{code.Text()}, backup.ErrNotBackup},
		"no gate's store":   {write([]byte("x")), []string{code.Text()}, store.ErrCopy},
	} {
		var answers []func(string) string
		for _, text := range tt.typed {
			answers = append(answers, types(text))
		}
		in, out := person(t, answers...)
		err := checkBackup(out, in, bytes.NewReader(tt.file), int64(len(tt.file)))
		if !errors.Is(err, tt.err) || strings.Contains(out.String(), "The backup is whole") != (tt.err == nil) || strings.Contains(out.String(), "gate.example.org") != (tt.err == nil) {
			t.Errorf("%s: %v\n%s", name, err, out.String())
		}
	}
	in, out := person(t, types("x"), types("y"), types("z"))
	if err := checkBackup(out, in, bytes.NewReader(good), int64(len(good))); err == nil || strings.Count(out.String(), clearScreen) != 3 {
		t.Errorf("%v\n%s", err, out.String())
	}
}

func TestCheckingNeedsAFileAndATerminal(t *testing.T) {
	dir := t.TempDir()
	if err := runBackupCheck(command{file: filepath.Join(dir, "none")}, io.Discard); !errors.Is(err, fs.ErrNotExist) {
		t.Error(err)
	}
	if err := runBackupCheck(command{file: dir}, io.Discard); err == nil || !strings.HasSuffix(err.Error(), "is not a file") {
		t.Error(err)
	}
	file := filepath.Join(dir, "x")
	put(t, file, []byte("x"), 0o600)
	null := must[*os.File](t)(os.Open(os.DevNull))
	was := os.Stdin
	os.Stdin = null
	t.Cleanup(func() { os.Stdin = was; _ = null.Close() })
	if err := runBackupCheck(command{file: file}, io.Discard); err == nil || !strings.Contains(err.Error(), "typed on a terminal") {
		t.Error(err)
	}
	var out bytes.Buffer
	if err := runBackupCode(&out); err == nil || !strings.Contains(err.Error(), "shown on a terminal") || out.Len() != 0 {
		t.Error(err)
	}
}
