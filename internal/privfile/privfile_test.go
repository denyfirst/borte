package privfile

import (
	"errors"
	"io/fs"
	"testing"
)

func TestPrivateFileModesOwnerMustHold(t *testing.T) {
	const me = 991
	for mode, want := range map[fs.FileMode]error{
		fs.ModeDir | 0o700:                 nil,
		fs.ModeDir | 0o500:                 nil,
		fs.ModeDir | 0o750:                 ErrDir, // its group could list it
		fs.ModeDir | 0o701:                 ErrDir,
		fs.ModeDir | fs.ModeSticky | 0o700: ErrDir,
		fs.ModeSymlink | 0o700:             ErrDir,
		0o700:                              ErrDir,
	} {
		if err := checkDir(mode, me, me); !errors.Is(err, want) {
			t.Errorf("directory %v: %v, want %v", mode, err, want)
		}
	}
	if !errors.Is(checkDir(fs.ModeDir|0o700, 0, me), ErrDir) {
		t.Fatal("a directory someone else owns was accepted")
	}
	for mode, want := range map[fs.FileMode]error{
		0o600:                    nil,
		0o400:                    nil,
		0o640:                    ErrFile,
		0o604:                    ErrFile,
		0o700:                    ErrFile,
		0o600 | fs.ModeSetuid:    ErrFile,
		0o600 | fs.ModeSymlink:   ErrFile,
		0o600 | fs.ModeNamedPipe: ErrFile,
	} {
		if err := checkFile(mode, me, me); !errors.Is(err, want) {
			t.Errorf("file %v: %v, want %v", mode, err, want)
		}
	}
	if !errors.Is(checkFile(0o600, 0, me), ErrFile) {
		t.Fatal("a file someone else owns was accepted")
	}
}

func TestPrivateFileNamesAreOnePlainName(t *testing.T) {
	if err := checkPaths("/var/lib/borte-netd", "state.json"); err != nil {
		t.Fatalf("a plain name: %v", err)
	}
	for dir, want := range map[string]error{"var/lib/borte-netd": ErrDir, "/var/lib/../lib/borte-netd": ErrDir, "/var/lib/borte-netd/": ErrDir} {
		if err := checkPaths(dir, "state.json"); !errors.Is(err, want) {
			t.Errorf("directory %q: %v", dir, err)
		}
	}
	for _, name := range []string{"", ".", "..", "a/b", "../server.key", "a\x00b", "state.json.new"} {
		if err := checkPaths("/var/lib/borte-netd", name); !errors.Is(err, ErrName) {
			t.Errorf("name %q: %v", name, err)
		}
	}
}
