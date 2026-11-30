package install

import (
	"errors"
	"io/fs"
	"path"
)

// IDs resolves the plan's owner and group names to numbers.
type IDs struct {
	Users  map[string]uint32
	Groups map[string]uint32
}

// ErrUnsafeDir is returned when a directory on a file's path could let
// someone other than root replace what the installer writes.
var ErrUnsafeDir = errors.New("install: a directory on the path is not root's alone")

// rootOnlyDir holds every directory from the top down to a file's own: a
// real directory, not a link, owned by root, that neither group nor others
// can write.
func rootOnlyDir(mode fs.FileMode, uid uint32) bool {
	return mode.IsDir() && mode&fs.ModeSymlink == 0 && uid == 0 && mode.Perm()&0o022 == 0
}

// plainFilePath is an absolute, clean path below "/" with a name, as every
// path in the plan is.
func plainFilePath(p string) bool {
	return plainPath(p) && path.Dir(p) != p && path.Base(p) != "/"
}

// rootOnlyFile holds a program the installer runs or a unit runs: a regular
// file owned by root that neither group nor others can write, without
// setuid or setgid.
func rootOnlyFile(mode fs.FileMode, uid uint32) bool {
	return mode.IsRegular() && uid == 0 && mode.Perm()&0o022 == 0 && mode&(fs.ModeSetuid|fs.ModeSetgid) == 0
}
