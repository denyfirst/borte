// Package storetest gives tests a place for borted's database. Only tests
// import it, so the testing package never reaches a Borte binary.
package storetest

import (
	"os"
	"testing"
)

// Dir returns a new directory only the test's user may enter, as borted's
// own is: t.TempDir makes one others may read, which the store refuses on
// Linux.
func Dir(t testing.TB) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil { // #nosec G302 -- a directory needs its search bit; 0700 is its owner's alone.
		t.Fatal(err)
	}
	return dir
}
