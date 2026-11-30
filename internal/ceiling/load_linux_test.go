//go:build linux

package ceiling

import (
	"errors"
	"os"
	"path/filepath"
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
