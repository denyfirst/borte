//go:build linux

package install

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// kernel skips unless the test runs as root, as CI's privileged step runs
// it: writing files with other owners needs root.
func kernel(t *testing.T) {
	t.Helper()
	if os.Getenv("BORTE_KERNEL_TESTS") != "1" || os.Geteuid() != 0 {
		t.Skip("root-only tests run in CI's privileged step (BORTE_KERNEL_TESTS=1)")
	}
}

// TestKernelWritesEveryFileWithItsOwnerAndMode writes the whole plan below
// a temporary root and reads back each file's content, owner, group and
// mode; then it refuses a directory someone else can write, a link on the
// way and a name it cannot resolve.
func TestKernelWritesEveryFileWithItsOwnerAndMode(t *testing.T) {
	kernel(t)
	top := t.TempDir()
	if err := os.Chmod(top, 0o755); err != nil {
		t.Fatal(err)
	}
	files, err := Plan(answers())
	if err != nil {
		t.Fatal(err)
	}
	ids := IDs{
		Users:  map[string]uint32{"root": 0},
		Groups: map[string]uint32{"root": 0, "borte-netd": 4242},
	}
	old := syscall.Umask(0o077) // the installer's result does not depend on root's umask
	defer syscall.Umask(old)
	for range 2 { // a second run replaces every file in place
		if err := Write(top, files, ids); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range files {
		p := filepath.Join(top, f.Path)
		data, err := os.ReadFile(p)
		if err != nil || string(data) != f.Content {
			t.Fatalf("%s: %v", f.Path, err)
		}
		info, err := os.Lstat(p)
		if err != nil {
			t.Fatal(err)
		}
		st := info.Sys().(*syscall.Stat_t)
		if st.Uid != ids.Users[f.Owner] || st.Gid != ids.Groups[f.Group] || uint32(info.Mode()) != f.Mode {
			t.Fatalf("%s: %d:%d %v, want %s:%s %o", f.Path, st.Uid, st.Gid, info.Mode(), f.Owner, f.Group, f.Mode)
		}
		entries, err := os.ReadDir(filepath.Dir(p))
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			if filepath.Ext(e.Name()) == ".borte-new" {
				t.Fatalf("a temporary file is left: %s", e.Name())
			}
		}
	}
	// A directory made on the way is 0755 whatever the umask, so services
	// can pass through it.
	if info, err := os.Lstat(filepath.Join(top, "etc/borte")); err != nil || info.Mode().Perm() != 0o755 {
		t.Fatalf("/etc/borte: %v, %v", info.Mode(), err)
	}

	ceilingFile := files[1]
	if ceilingFile.Path != CeilingPath {
		t.Fatal("the plan's second file is not the ceiling")
	}
	// A directory someone else can write could swap the file out.
	if err := os.Chmod(filepath.Join(top, "etc/borte"), 0o775); err != nil {
		t.Fatal(err)
	}
	if err := Write(top, []File{ceilingFile}, ids); !errors.Is(err, ErrUnsafeDir) {
		t.Fatalf("a group-writable directory: %v", err)
	}
	_ = os.Chmod(filepath.Join(top, "etc/borte"), 0o755)
	// A link on the way could point anywhere.
	if err := os.Rename(filepath.Join(top, "etc/systemd"), filepath.Join(top, "elsewhere")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(top, "elsewhere"), filepath.Join(top, "etc/systemd")); err != nil {
		t.Fatal(err)
	}
	if err := Write(top, []File{files[3]}, ids); !errors.Is(err, ErrUnsafeDir) {
		t.Fatalf("a link on the way: %v", err)
	}
	// A name without an ID is refused, not written as root's.
	if err := Write(top, []File{ceilingFile}, IDs{Users: map[string]uint32{"root": 0}, Groups: map[string]uint32{"root": 0}}); err == nil {
		t.Fatal("a file was written for a group without an ID")
	}
}

// TestKernelRootOnlyTakesOnlyRootsPrograms: the installer runs, or writes
// into units, only programs that no one but root can have changed.
func TestKernelRootOnlyTakesOnlyRootsPrograms(t *testing.T) {
	kernel(t)
	top, err := os.MkdirTemp("/var/tmp", "borte-rootonly-") // below /tmp's sticky, world-writable directory nothing passes
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(top)
	if err := os.Chmod(top, 0o755); err != nil {
		t.Fatal(err)
	}
	prog := filepath.Join(top, "borte-netd")
	if err := os.WriteFile(prog, []byte("#!/bin/false\n"), 0o755); err != nil { // #nosec G306 -- a stand-in program.
		t.Fatal(err)
	}
	if err := os.Chmod(prog, 0o755); err != nil {
		t.Fatal(err)
	}
	// /var/tmp is sticky and world-writable, so even this is refused.
	if err := RootOnly(prog); !errors.Is(err, ErrUnsafeDir) {
		t.Fatalf("a program below /var/tmp: %v", err)
	}
	for name, change := range map[string]func() error{
		"group-writable":  func() error { return os.Chmod(prog, 0o775) },
		"setuid":          func() error { return os.Chmod(prog, fs.ModeSetuid|0o755) },
		"another's owner": func() error { return os.Chown(prog, 4242, 0) },
	} {
		if err := change(); err != nil {
			t.Fatal(err)
		}
		info, _ := os.Lstat(prog)
		st := info.Sys().(*syscall.Stat_t)
		if rootOnlyFile(info.Mode(), st.Uid) {
			t.Errorf("%s: taken as root's own", name)
		}
		_ = os.Chown(prog, 0, 0)
		_ = os.Chmod(prog, 0o755)
	}
	link := filepath.Join(top, "link")
	if err := os.Symlink(prog, link); err != nil {
		t.Fatal(err)
	}
	if info, _ := os.Lstat(link); rootOnlyFile(info.Mode(), 0) {
		t.Fatal("a link taken as a program")
	}
	// A real one: /usr/bin/env is root's on every runner.
	if err := RootOnly("/usr/bin/env"); err != nil && !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("/usr/bin/env: %v", err)
	}
}
