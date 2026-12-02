//go:build linux

package store

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/denyfirst/borte/internal/privfile"
)

// The database lives only in a directory borted holds alone, as a file only
// borted may read.
func TestOpenRefusesAPlaceOthersCouldTouch(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir); !errors.Is(err, privfile.ErrDir) {
		t.Fatalf("a directory others may enter: %v", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	_ = s.Close()
	info, err := os.Stat(filepath.Join(dir, File))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("the file's mode: %v, %v", info.Mode(), err)
	}
	if err := os.Chmod(filepath.Join(dir, File), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir); !errors.Is(err, privfile.ErrFile) {
		t.Fatalf("a file others may read: %v", err)
	}
}
