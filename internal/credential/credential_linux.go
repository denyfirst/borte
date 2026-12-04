//go:build linux

package credential

import (
	"io"
	"os"
	"path/filepath"
	"syscall"
)

// Read returns the credential name inside dir, at most max bytes. The name
// must be a regular file, read through no link, that no other user may
// read or write.
func Read(dir, name string, max int64) ([]byte, error) {
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
		return nil, ErrPath
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	// os.Root follows a link that stays inside the directory, O_NOFOLLOW
	// or not, so the name itself must be a regular file, and the file
	// opened must be that one. Nothing else is opened: opening a pipe or a
	// device can do something by itself.
	named, err := root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !named.Mode().IsRegular() {
		return nil, ErrNotPrivate
	}
	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || !os.SameFile(named, info) || info.Mode().Perm()&0o007 != 0 {
		return nil, ErrNotPrivate
	}
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > max {
		return nil, ErrTooLarge
	}
	return data, nil
}
