//go:build linux

package store

import (
	"os"

	"github.com/denyfirst/borte/internal/privfile"
)

// checkPlace holds the directory to borted alone and an existing file to
// borted with mode 0600, by privfile's rules.
func checkPlace(dir string) error {
	return privfile.Check(dir, File, uint32(os.Geteuid())) // #nosec G115 -- a Linux UID fits in uint32.
}
