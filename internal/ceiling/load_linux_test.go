//go:build linux

package ceiling

import (
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// writeCeiling lays out top/etc/borte/ceiling as root would, with the test's
// own UID standing in for root.
func writeCeiling(t *testing.T, mode os.FileMode) (top, path string) {
	t.Helper()
	top = t.TempDir()
	dir := filepath.Join(top, "etc", "borte")
	if err := os.MkdirAll(dir, 0o755); err != nil { // #nosec G301 -- the test's own private temporary tree.
		t.Fatal(err)
	}
	// Whatever the umask, the tree starts as root's would: 0755 directories.
	for _, d := range []string{filepath.Join(top, "etc"), dir} {
		if err := os.Chmod(d, 0o755); err != nil { // #nosec G302 -- directories, as root's /etc is.
			t.Fatal(err)
		}
	}
	path = filepath.Join(dir, "ceiling")
	if err := os.WriteFile(path, []byte(good), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	return top, path
}

func me() uint32 { return uint32(os.Getuid()) } // #nosec G115 -- a Linux UID fits in uint32.

func TestLoadCeilingRefusesFilesRootDoesNotHold(t *testing.T) {
	// Success: the owner's own file, 0640, under directories only it writes.
	top, path := writeCeiling(t, 0o640)
	c, err := load(path, top, me())
	if err != nil || len(c.Rules()) != 5 {
		t.Fatalf("load: %v, %v", c, err)
	}

	// Another owner: the test's file is not root's.
	if os.Getuid() != 0 {
		if _, err := load(path, top, 0); !errors.Is(err, errDirectory) && !errors.Is(err, errNotRootsFile) {
			t.Fatalf("a file root does not own was read: %v", err)
		}
	}

	// A mode the web process could read, or the group could write.
	for _, mode := range []os.FileMode{0o644, 0o660, 0o604} {
		top, path := writeCeiling(t, mode)
		if _, err := load(path, top, me()); !errors.Is(err, errFileMode) {
			t.Errorf("mode %v: %v, want refused", mode, err)
		}
	}

	// A symlink in the last element, even to a good file.
	top, path = writeCeiling(t, 0o600)
	link := filepath.Join(filepath.Dir(path), "link")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := load(link, top, me()); !errors.Is(err, syscall.ELOOP) {
		t.Fatalf("a symlink was followed: %v", err)
	}

	// A directory above the file that the group or others can write.
	for _, dir := range []string{"etc/borte", "etc"} {
		top, path := writeCeiling(t, 0o600)
		if err := os.Chmod(filepath.Join(top, dir), 0o775); err != nil { // #nosec G302 -- the writable directory is the case under test.
			t.Fatal(err)
		}
		if _, err := load(path, top, me()); !errors.Is(err, errDirectory) {
			t.Errorf("%s writable by its group: %v, want refused", dir, err)
		}
	}

	// A symlinked directory above the file.
	top, path = writeCeiling(t, 0o600)
	moved := filepath.Join(top, "elsewhere")
	if err := os.Rename(filepath.Join(top, "etc", "borte"), moved); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(moved, filepath.Join(top, "etc", "borte")); err != nil {
		t.Fatal(err)
	}
	if _, err := load(path, top, me()); !errors.Is(err, errDirectory) {
		t.Fatalf("a symlinked directory was trusted: %v", err)
	}

	// Not a regular file: a directory and a named pipe, which must not block.
	top, path = writeCeiling(t, 0o600)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := load(path, top, me()); !errors.Is(err, errNotRootsFile) {
		t.Fatalf("a named pipe was read: %v", err)
	}

	// Too large, a relative path, and a file outside top.
	top, path = writeCeiling(t, 0o600)
	if err := os.WriteFile(path, make([]byte, MaxSize+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := load(path, top, me()); !errors.Is(err, ErrInvalid) {
		t.Fatalf("an oversized file was read: %v", err)
	}
	if _, err := load("etc/borte/ceiling", top, me()); !errors.Is(err, ErrInvalid) {
		t.Fatalf("a relative path was read: %v", err)
	}
	other, otherPath := writeCeiling(t, 0o600)
	if _, err := load(otherPath, filepath.Join(other, "etc", "borte", "nested"), me()); !errors.Is(err, ErrInvalid) {
		t.Fatalf("a file outside top was read: %v", err)
	}
}

// FromCredential takes systemd's copy of the ceiling only as a regular file
// in the credentials directory that no other user can read, and only one
// that parses.
func TestFromCredentialTakesOnlySystemdsCopy(t *testing.T) {
	const good = "borte-ceiling v1\nallow 10.20.0.0/16 tcp 22,443\n"
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, Credential), []byte(good), 0o400); err != nil {
		t.Fatal(err)
	}
	c, err := FromCredential(dir)
	if err != nil || !c.Allows(TCP, netip.MustParseAddrPort("10.20.1.1:443")) || c.Allows(TCP, netip.MustParseAddrPort("10.20.1.1:80")) {
		t.Fatal(c, err)
	}
	// Group read is how systemd may hand it over; others may not read it.
	if err := os.Chmod(filepath.Join(dir, Credential), 0o440); err != nil {
		t.Fatal(err)
	}
	if _, err := FromCredential(dir); err != nil {
		t.Fatal(err)
	}

	write := func(t *testing.T, setup func(dir string) error) string {
		dir := t.TempDir()
		if err := setup(dir); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	at := func(dir string) string { return filepath.Join(dir, Credential) }
	// The umask would clear a mode's write bits, so each mode is set apart.
	file := func(d, body string, mode os.FileMode) error {
		if err := os.WriteFile(at(d), []byte(body), 0o400); err != nil {
			return err
		}
		return os.Chmod(at(d), mode)
	}
	for label, dir := range map[string]string{
		"missing":          write(t, func(string) error { return nil }),
		"others can read":  write(t, func(d string) error { return file(d, good, 0o404) }),
		"others can write": write(t, func(d string) error { return file(d, good, 0o402) }),
		"a link beside it": write(t, func(d string) error {
			if err := os.WriteFile(filepath.Join(d, "other"), []byte(good), 0o400); err != nil {
				return err
			}
			return os.Symlink("other", at(d))
		}),
		"a link outside": write(t, func(d string) error {
			out := filepath.Join(t.TempDir(), "c")
			if err := os.WriteFile(out, []byte(good), 0o400); err != nil {
				return err
			}
			return os.Symlink(out, at(d))
		}),
		"a directory":    write(t, func(d string) error { return os.Mkdir(at(d), 0o700) }),
		"a named pipe":   write(t, func(d string) error { return syscall.Mkfifo(at(d), 0o600) }),
		"does not parse": write(t, func(d string) error { return os.WriteFile(at(d), []byte("allow 10.20.0.0/16 tcp 22\n"), 0o400) }),
		"a refused range": write(t, func(d string) error {
			return os.WriteFile(at(d), []byte("borte-ceiling v1\nallow 169.254.0.0/16 tcp 80\n"), 0o400)
		}),
		"too large": write(t, func(d string) error {
			return os.WriteFile(at(d), []byte(good+strings.Repeat("#\n", MaxSize)), 0o400)
		}),
	} {
		if _, err := FromCredential(dir); err == nil {
			t.Errorf("%s: taken", label)
		}
	}
	for _, dir := range []string{"", "relative/dir", dir + "/", dir + "/../" + filepath.Base(dir)} {
		if _, err := FromCredential(dir); !errors.Is(err, ErrInvalid) {
			t.Errorf("%q: %v", dir, err)
		}
	}
}
