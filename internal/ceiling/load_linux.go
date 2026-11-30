//go:build linux

package ceiling

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

// Load reads the ceiling from Path, which root must own.
func Load() (*Ceiling, error) {
	return load(Path, "/", 0)
}

// load reads the file at path, checking it and every directory from its
// parent up to top against owner. Tests use their own temporary directory as
// top and their own UID as owner; production uses "/" and root.
func load(path, top string, owner uint32) (*Ceiling, error) {
	path, top = filepath.Clean(path), filepath.Clean(top)
	if !filepath.IsAbs(path) || !filepath.IsAbs(top) {
		return nil, fmt.Errorf("%w: the path must be absolute", ErrInvalid)
	}
	if rel, err := filepath.Rel(top, path); err != nil || rel == "." || !filepath.IsLocal(rel) {
		return nil, fmt.Errorf("%w: the file is not below %s", ErrInvalid, top)
	}
	for dir := filepath.Dir(path); ; dir = filepath.Dir(dir) {
		if err := lstatDir(dir, owner); err != nil {
			return nil, err
		}
		if dir == top {
			break
		}
	}
	// O_NOFOLLOW refuses a symlink in the last element; the directories above
	// were checked to be real directories no one else can write.
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0) // #nosec G304 -- fixed root-owned path, checked before and after opening.
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return nil, errNotRootsFile
	}
	if err := checkFile(info.Mode(), st.Uid, owner); err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(f, MaxSize+1))
	if err != nil {
		return nil, err
	}
	return Parse(data)
}

func lstatDir(dir string, owner uint32) error {
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return errDirectory
	}
	return checkDir(info.Mode(), st.Uid, owner)
}
