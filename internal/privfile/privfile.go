// Package privfile keeps Borte's private files: borte-netd's server key and
// the state file that holds devices' preshared keys, and borted's database
// and the pages' certificate key, which root places with Give.
//
// A private file lives in a directory that belongs to its owner alone
// (mode 0700 or less, no symlink) and is itself the owner's regular file
// with mode 0600 or less. Reads open it relative to the directory without
// following a symlink; writes go to a temporary file that is synced and then
// renamed over the old one, and the directory is synced, so a crash leaves
// the old content or the new, never part of either.
package privfile

import (
	"errors"
	"io/fs"
	"math"
	"path"
	"strings"
)

var (
	// ErrDir is returned for a directory that is not the owner's alone.
	ErrDir = errors.New("the private directory must be its owner's alone, with mode 0700 or less")
	// ErrFile is returned for a file that is not the owner's alone.
	ErrFile = errors.New("a private file must be a regular file of its owner, mode 0600 or less")
	// ErrName is returned for a file name that is not one plain name.
	ErrName = errors.New("a private file name must be one plain name")
	// ErrTooLarge is returned for a file larger than the reader allows.
	ErrTooLarge = errors.New("a private file is larger than allowed")
	// ErrID is returned for an owner or group ID that an int could not hold
	// on every platform: it is refused, never wrapped around.
	ErrID = errors.New("a private file's owner and group must have IDs below 2147483648")
)

// IDs gives owner and group as the ints chown takes, and refuses either
// one that a 32-bit int could not hold.
func IDs(owner, group uint32) (uid, gid int, err error) {
	if owner > math.MaxInt32 || group > math.MaxInt32 {
		return 0, 0, ErrID
	}
	return int(owner), int(group), nil
}

// checkDir holds the directory to its owner alone.
func checkDir(mode fs.FileMode, uid, owner uint32) error {
	if !mode.IsDir() || mode&fs.ModeSymlink != 0 || uid != owner || mode.Perm()&0o077 != 0 ||
		mode&(fs.ModeSetuid|fs.ModeSetgid|fs.ModeSticky) != 0 {
		return ErrDir
	}
	return nil
}

// checkFile holds the file to its owner alone.
func checkFile(mode fs.FileMode, uid, owner uint32) error {
	if !mode.IsRegular() || uid != owner || mode.Perm()&0o177 != 0 ||
		mode&(fs.ModeSetuid|fs.ModeSetgid|fs.ModeSticky) != 0 {
		return ErrFile
	}
	return nil
}

// checkPaths refuses a directory that is not absolute and clean, and a
// name that is anything but one plain file name.
func checkPaths(dir, name string) error {
	if !path.IsAbs(dir) || path.Clean(dir) != dir {
		return ErrDir
	}
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\x00") || strings.HasSuffix(name, tmpSuffix) {
		return ErrName
	}
	return nil
}

// tmpSuffix marks the temporary file a write renames into place.
const tmpSuffix = ".new"
