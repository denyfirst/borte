//go:build linux

package privfile

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"syscall"
)

// Read returns the content of name inside dir, at most max bytes. A missing
// file is fs.ErrNotExist; any other refusal is an error.
func Read(dir, name string, owner uint32, max int64) ([]byte, error) {
	root, err := open(dir, name, owner)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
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
		return nil, ErrFile
	}
	if err := checkFile(info.Mode(), st.Uid, owner); err != nil {
		return nil, err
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

// Write replaces name inside dir with data in one rename.
func Write(dir, name string, owner uint32, data []byte) error {
	root, err := open(dir, name, owner)
	if err != nil {
		return err
	}
	defer root.Close()
	tmp := name + tmpSuffix
	if err := root.Remove(tmp); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	f, err := root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	_, werr := f.Write(data)
	serr := f.Sync()
	cerr := f.Close()
	if err := errors.Join(werr, serr, cerr); err != nil {
		_ = root.Remove(tmp)
		return err
	}
	if err := root.Rename(tmp, name); err != nil {
		_ = root.Remove(tmp)
		return err
	}
	d, err := root.Open(".")
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func open(dir, name string, owner uint32) (*os.Root, error) {
	if err := checkPaths(dir, name); err != nil {
		return nil, err
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return nil, ErrDir
	}
	if err := checkDir(info.Mode(), st.Uid, owner); err != nil {
		return nil, err
	}
	return os.OpenRoot(dir)
}
