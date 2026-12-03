package ceiling

import (
	"errors"
	"io/fs"
)

// Path is where root writes the ceiling at install.
const Path = "/etc/borte/ceiling"

// Credential is the name systemd gives borted's copy of the ceiling.
const Credential = "ceiling"

var (
	errNotRootsFile = errors.New("the ceiling must be a regular file owned by root")
	errFileMode     = errors.New("the ceiling's mode must allow at most owner read-write and group read (0640)")
	errDirectory    = errors.New("every directory above the ceiling must be owned by root and writable by no one else")
)

// checkFile holds the ceiling file to what only root can have written and
// what the web process cannot read: owned by owner, a regular file, no bits
// beyond 0640, no setuid, setgid or sticky bit. Group read stays allowed for
// borte-netd's group.
func checkFile(mode fs.FileMode, uid, owner uint32) error {
	if !mode.IsRegular() || uid != owner {
		return errNotRootsFile
	}
	if mode&(fs.ModeSetuid|fs.ModeSetgid|fs.ModeSticky) != 0 || mode.Perm()&^0o640 != 0 {
		return errFileMode
	}
	return nil
}

// checkDir holds every directory above the file: a real directory owned by
// owner that neither group nor others can write, so no one else can swap the
// file out.
func checkDir(mode fs.FileMode, uid, owner uint32) error {
	if !mode.IsDir() || mode&fs.ModeSymlink != 0 || uid != owner || mode.Perm()&0o022 != 0 {
		return errDirectory
	}
	return nil
}
