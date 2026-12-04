//go:build linux

package credential

import (
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
)

const body = `{"name":"gate"}`

// in makes a credentials directory with setup run in it.
func in(t *testing.T, setup func(dir string) error) string {
	t.Helper()
	dir := t.TempDir()
	if err := setup(dir); err != nil {
		t.Fatal(err)
	}
	return dir
}

// file writes the credential "settings" with a mode: the umask would clear
// write bits, so the mode is set apart.
func file(dir, text string, mode os.FileMode) error {
	at := filepath.Join(dir, "settings")
	if err := os.WriteFile(at, []byte(text), 0o400); err != nil {
		return err
	}
	return os.Chmod(at, mode)
}

func TestReadTakesSystemdsPrivateCopy(t *testing.T) {
	for _, mode := range []os.FileMode{0o400, 0o440, 0o600} {
		dir := in(t, func(d string) error { return file(d, body, mode) })
		got, err := Read(dir, "settings", int64(len(body)))
		if err != nil || string(got) != body {
			t.Fatalf("%o: %q %v", mode, got, err)
		}
	}
}

func TestReadRefusesWhatSystemdDidNotHandOver(t *testing.T) {
	for label, c := range map[string]struct {
		dir  string
		want error
	}{
		"others can read":  {in(t, func(d string) error { return file(d, body, 0o404) }), ErrNotPrivate},
		"others can write": {in(t, func(d string) error { return file(d, body, 0o402) }), ErrNotPrivate},
		"a link beside it": {in(t, func(d string) error {
			if err := file(d, body, 0o400); err != nil {
				return err
			}
			if err := os.Rename(filepath.Join(d, "settings"), filepath.Join(d, "other")); err != nil {
				return err
			}
			return os.Symlink("other", filepath.Join(d, "settings"))
		}), ErrNotPrivate},
		"a directory":       {in(t, func(d string) error { return os.Mkdir(filepath.Join(d, "settings"), 0o700) }), ErrNotPrivate},
		"a named pipe":      {in(t, func(d string) error { return syscall.Mkfifo(filepath.Join(d, "settings"), 0o600) }), ErrNotPrivate},
		"one byte too many": {in(t, func(d string) error { return file(d, body+" ", 0o400) }), ErrTooLarge},
		"far too large":     {in(t, func(d string) error { return file(d, body+strings.Repeat(" ", 1<<20), 0o400) }), ErrTooLarge},
	} {
		got, err := Read(c.dir, "settings", int64(len(body)))
		if !errors.Is(err, c.want) || got != nil {
			t.Errorf("%s: %q %v", label, got, err)
		}
	}
	// Missing, or a link out of the directory, is an error and no content.
	outside := filepath.Join(t.TempDir(), "settings")
	if err := os.WriteFile(outside, []byte(body), 0o400); err != nil {
		t.Fatal(err)
	}
	for label, dir := range map[string]string{
		"missing":        in(t, func(string) error { return nil }),
		"a link outside": in(t, func(d string) error { return os.Symlink(outside, filepath.Join(d, "settings")) }),
	} {
		if got, err := Read(dir, "settings", 1<<10); err == nil || got != nil {
			t.Errorf("%s: %q", label, got)
		}
	}
	// A name that climbs out of the directory reads nothing.
	dir := in(t, func(d string) error { return file(d, body, 0o400) })
	if got, err := Read(filepath.Join(dir, "sub"), "../settings", 1<<10); err == nil || got != nil {
		t.Fatalf("climbed out: %q", got)
	}
	if err := os.Mkdir(filepath.Join(dir, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	if got, err := Read(filepath.Join(dir, "sub"), "../settings", 1<<10); err == nil || got != nil {
		t.Fatalf("climbed out: %q", got)
	}
	for _, d := range []string{"", "relative/dir", dir + "/", dir + "/../" + filepath.Base(dir)} {
		if got, err := Read(d, "settings", 1<<10); !errors.Is(err, ErrPath) || got != nil {
			t.Errorf("%q: %v", d, err)
		}
	}
}

// openings watches dir, and says which names in it were opened since.
func openings(t *testing.T, dir string) func() []string {
	t.Helper()
	fd, err := syscall.InotifyInit1(syscall.IN_NONBLOCK | syscall.IN_CLOEXEC)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = syscall.Close(fd) })
	if _, err := syscall.InotifyAddWatch(fd, dir, syscall.IN_OPEN); err != nil {
		t.Fatal(err)
	}
	return func() []string {
		t.Helper()
		buf := make([]byte, 1<<12)
		n, err := syscall.Read(fd, buf)
		if errors.Is(err, syscall.EAGAIN) {
			return nil
		}
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		// Each event: watch, mask, cookie, the name's length, then the name
		// padded with zeros. The directory's own opening has no name.
		for at := 0; at+syscall.SizeofInotifyEvent <= n; {
			size := int(binary.NativeEndian.Uint32(buf[at+12:]))
			if name := strings.TrimRight(string(buf[at+syscall.SizeofInotifyEvent:at+syscall.SizeofInotifyEvent+size]), "\x00"); name != "" {
				names = append(names, name)
			}
			at += syscall.SizeofInotifyEvent + size
		}
		return names
	}
}

func TestReadOpensNothingButARegularFile(t *testing.T) {
	for label, setup := range map[string]func(string) error{
		"a named pipe": func(d string) error { return syscall.Mkfifo(filepath.Join(d, "settings"), 0o600) },
		"a link beside it": func(d string) error {
			if err := file(d, body, 0o400); err != nil {
				return err
			}
			if err := os.Rename(filepath.Join(d, "settings"), filepath.Join(d, "other")); err != nil {
				return err
			}
			return os.Symlink("other", filepath.Join(d, "settings"))
		},
	} {
		dir := in(t, setup)
		opened := openings(t, dir)
		if got, err := Read(dir, "settings", 1<<10); !errors.Is(err, ErrNotPrivate) || got != nil {
			t.Fatalf("%s: %q %v", label, got, err)
		}
		if names := opened(); len(names) != 0 {
			t.Errorf("%s: opened %v", label, names)
		}
	}
	// The watch sees a reading: the regular file is opened once.
	dir := in(t, func(d string) error { return file(d, body, 0o400) })
	opened := openings(t, dir)
	if _, err := Read(dir, "settings", 1<<10); err != nil {
		t.Fatal(err)
	}
	if names := opened(); !slices.Equal(names, []string{"settings"}) {
		t.Fatalf("opened %v", names)
	}
}
