//go:build linux

package privfile

import (
	"bytes"
	"errors"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// dir returns a directory the test's own user holds alone, as borte-netd's.
func dir(t *testing.T) (string, uint32) {
	t.Helper()
	d := t.TempDir()
	if err := os.Chmod(d, 0o700); err != nil { // t.TempDir makes it 0755
		t.Fatal(err)
	}
	return d, uint32(os.Getuid()) // #nosec G115 -- a Linux UID fits in uint32.
}

func TestPrivateFilesRoundTripAndRefuseWhatOthersCouldTouch(t *testing.T) {
	d, me := dir(t)
	if _, err := Read(d, "state.json", me, 64); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("a missing file: %v", err)
	}
	for _, content := range [][]byte{[]byte("first"), []byte("second, longer")} {
		if err := Write(d, "state.json", me, content); err != nil {
			t.Fatal(err)
		}
		got, err := Read(d, "state.json", me, 64)
		if err != nil || !bytes.Equal(got, content) {
			t.Fatalf("read back %q, %v", got, err)
		}
	}
	info, err := os.Stat(filepath.Join(d, "state.json"))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("mode: %v, %v", info.Mode(), err)
	}
	if _, err := os.Stat(filepath.Join(d, "state.json.new")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("a temporary file was left behind")
	}

	// Too large to read.
	if _, err := Read(d, "state.json", me, 3); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("an oversized file: %v", err)
	}
	// Another owner.
	if _, err := Read(d, "state.json", me+1, 64); !errors.Is(err, ErrDir) {
		t.Fatalf("someone else's directory: %v", err)
	}
	// A file others may read.
	if err := os.Chmod(filepath.Join(d, "state.json"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Read(d, "state.json", me, 64); !errors.Is(err, ErrFile) {
		t.Fatalf("a world-readable file: %v", err)
	}
	// A symlink in the directory, even to a good file.
	good, _ := dir(t)
	if err := Write(good, "real", me, []byte("x")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(good, "real"), filepath.Join(d, "link")); err != nil {
		t.Fatal(err)
	}
	if _, err := Read(d, "link", me, 64); err == nil {
		t.Fatal("a symlink was followed")
	}
	// A directory others may list, and a symlinked directory.
	if err := os.Chmod(d, 0o755); err != nil { // #nosec G302 -- the case under test.
		t.Fatal(err)
	}
	if err := Write(d, "state.json", me, []byte("x")); !errors.Is(err, ErrDir) {
		t.Fatalf("a listable directory: %v", err)
	}
	linked := filepath.Join(t.TempDir(), "linked")
	if err := os.Symlink(good, linked); err != nil {
		t.Fatal(err)
	}
	if _, err := Read(linked, "real", me, 64); !errors.Is(err, ErrDir) {
		t.Fatalf("a symlinked directory: %v", err)
	}
	// A leftover temporary file from a crash does not block the next write.
	if err := os.WriteFile(filepath.Join(good, "real.new"), []byte("half"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Write(good, "real", me, []byte("whole")); err != nil {
		t.Fatalf("a write after a crash: %v", err)
	}
	if got, _ := Read(good, "real", me, 64); string(got) != "whole" {
		t.Fatalf("read back %q", got)
	}
}

// Check passes a missing file and the owner's own, and refuses what Read
// would: a file others could read, a link, and a directory others could
// enter.
func TestCheckHoldsAFileWithoutReadingIt(t *testing.T) {
	d, me := dir(t)
	if err := Check(d, "borted.db", me); err != nil {
		t.Fatalf("a missing file: %v", err)
	}
	if err := Write(d, "borted.db", me, []byte("x")); err != nil {
		t.Fatal(err)
	}
	if err := Check(d, "borted.db", me); err != nil {
		t.Fatalf("the owner's own file: %v", err)
	}
	if err := Check(d, "borted.db", me+1); !errors.Is(err, ErrDir) {
		t.Fatalf("another owner: %v", err)
	}
	if err := os.Chmod(filepath.Join(d, "borted.db"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := Check(d, "borted.db", me); !errors.Is(err, ErrFile) {
		t.Fatalf("a file the group may read: %v", err)
	}
	if err := os.Symlink(filepath.Join(d, "borted.db"), filepath.Join(d, "link.db")); err != nil {
		t.Fatal(err)
	}
	if err := Check(d, "link.db", me); !errors.Is(err, ErrFile) {
		t.Fatalf("a link: %v", err)
	}
	if err := os.Chmod(d, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := Check(d, "borted.db", me); !errors.Is(err, ErrDir) {
		t.Fatalf("a directory others may enter: %v", err)
	}
	if err := Check(d, "../borted.db", me); !errors.Is(err, ErrName) {
		t.Fatalf("a name with a path: %v", err)
	}
}

// TestGiveWritesOnlyIntoTheOwnersDirectory: Give holds the directory and
// the name to the same rules as Write, and a hand-off that fails leaves
// nothing in place, not even the temporary file.
func TestGiveWritesOnlyIntoTheOwnersDirectory(t *testing.T) {
	d, me := dir(t)
	group := uint32(os.Getgid()) // #nosec G115 -- a Linux GID fits in uint32.
	if err := Give(d, "pages.key", me, group, []byte("key")); err != nil {
		t.Fatal(err)
	}
	if got, err := Read(d, "pages.key", me, 64); err != nil || string(got) != "key" {
		t.Fatalf("read back %q, %v", got, err)
	}
	if err := Give(d, "pages.key", me+1, group, []byte("x")); !errors.Is(err, ErrDir) {
		t.Fatalf("someone else's directory: %v", err)
	}
	// An ID an int could not hold everywhere is refused before anything is
	// written.
	if err := Give(d, "pages.crt", me, math.MaxInt32+1, []byte("chain")); !errors.Is(err, ErrID) {
		t.Fatalf("a group past 2^31: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(d, "pages.crt.new")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("a file was written for a group past 2^31")
	}
	for _, name := range []string{"../pages.key", "pages.key.new", "", "a/b"} {
		if err := Give(d, name, me, group, []byte("x")); !errors.Is(err, ErrName) {
			t.Fatalf("%q: %v", name, err)
		}
	}
	if os.Geteuid() == 0 {
		return // root may hand a file to any group
	}
	// Handing the file to a group the caller may not give it to fails, and
	// the file is not put in place.
	if err := Give(d, "pages.crt", me, 0, []byte("chain")); err == nil {
		t.Fatal("a file was handed to root's group")
	}
	for _, name := range []string{"pages.crt", "pages.crt.new"} {
		if _, err := os.Lstat(filepath.Join(d, name)); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("%s is left after a failed hand-off: %v", name, err)
		}
	}
}

// TestKernelGiveHandsTheFileToItsOwner: root writes a file into another
// user's directory, and that user owns it, alone, once it is there.
func TestKernelGiveHandsTheFileToItsOwner(t *testing.T) {
	if os.Getenv("BORTE_KERNEL_TESTS") != "1" || os.Geteuid() != 0 {
		t.Skip("root-only tests run in CI's privileged step (BORTE_KERNEL_TESTS=1)")
	}
	const nobody = 65534
	d := filepath.Join(t.TempDir(), "borted")
	if err := os.Mkdir(d, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(d, nobody, nobody); err != nil {
		t.Fatal(err)
	}
	if err := Give(d, "pages.key", nobody, nobody, []byte("key")); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(filepath.Join(d, "pages.key"))
	if err != nil {
		t.Fatal(err)
	}
	st := info.Sys().(*syscall.Stat_t)
	if st.Uid != nobody || st.Gid != nobody || info.Mode().Perm() != 0o600 {
		t.Fatalf("the file is %d:%d %v", st.Uid, st.Gid, info.Mode())
	}
	if got, err := Read(d, "pages.key", nobody, 64); err != nil || string(got) != "key" {
		t.Fatalf("the owner reads %q, %v", got, err)
	}
	// Root's own directory is not the owner's: nothing is written there.
	mine := t.TempDir()
	if err := os.Chmod(mine, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := Give(mine, "pages.key", nobody, nobody, []byte("key")); !errors.Is(err, ErrDir) {
		t.Fatalf("a directory of root's: %v", err)
	}
}
