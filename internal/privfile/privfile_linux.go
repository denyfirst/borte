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

// Write replaces name inside dir with data in one rename. The caller is the
// owner.
func Write(dir, name string, owner uint32, data []byte) error {
	return write(dir, name, owner, data, nil)
}

// Give writes, as root, a private file that belongs to owner: root decides
// what goes in, and owner's process reads it there. The new file is handed
// to owner and group before the rename puts it in place, so owner never
// finds a file of root's, and the directory is held to owner's alone, as
// for owner's own writes. Nothing in it is followed: a link owner left
// under the temporary name is removed, not written through.
func Give(dir, name string, owner, group uint32, data []byte) error {
	uid, gid, err := IDs(owner, group)
	if err != nil {
		return err
	}
	return write(dir, name, owner, data, func(f *os.File) error { return f.Chown(uid, gid) })
}

func write(dir, name string, owner uint32, data []byte, hand func(*os.File) error) error {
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
	var herr error
	if hand != nil && werr == nil && serr == nil {
		herr = hand(f)
	}
	cerr := f.Close()
	if err := errors.Join(werr, serr, herr, cerr); err != nil {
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

// Check holds name inside dir to the rules Read and Write keep, without
// reading it: the directory is the owner's alone and, if the file exists, it
// is the owner's regular file with mode 0600 or less. A missing file passes,
// because the owner's process is about to create it.
func Check(dir, name string, owner uint32) error {
	root, err := open(dir, name, owner)
	if err != nil {
		return err
	}
	defer root.Close()
	info, err := root.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return ErrFile
	}
	return checkFile(info.Mode(), st.Uid, owner)
}
