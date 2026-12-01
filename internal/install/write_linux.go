//go:build linux

package install

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// Write puts every file below top ("/" on a real host) with its owner,
// group and mode, each in one rename, so a reader sees the old file or the
// new one and never part of either. A file is written private to root,
// handed to its owner and mode, and only then renamed into place: a
// group-readable ceiling is never readable by anyone else, even for a
// moment. Every directory from top down to the file's own must be root's
// alone; missing ones are made 0755.
func Write(top string, files []File, ids IDs) error {
	if !filepath.IsAbs(top) || filepath.Clean(top) != top {
		return fmt.Errorf("install: %q is not a clean absolute path", top)
	}
	for _, f := range files {
		if err := writeOne(top, f, ids); err != nil {
			return fmt.Errorf("%s: %w", f.Path, err)
		}
	}
	return nil
}

func writeOne(top string, f File, ids IDs) error {
	uid, okUser := ids.Users[f.Owner]
	gid, okGroup := ids.Groups[f.Group]
	if !okUser || !okGroup {
		return fmt.Errorf("install: no ID for %s:%s", f.Owner, f.Group)
	}
	if !plainFilePath(f.Path) || f.Mode&^0o777 != 0 || !strings.HasSuffix(f.Content, "\n") {
		return fmt.Errorf("install: the plan's file cannot be written")
	}
	dir, err := rootOnlyDirs(top, filepath.Dir(filepath.Join(top, filepath.FromSlash(f.Path))))
	if err != nil {
		return err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	name := filepath.Base(f.Path)
	temp := "." + name + ".borte-new"
	if err := root.Remove(temp); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	out, err := root.OpenFile(temp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	_, err = out.WriteString(f.Content)
	if err == nil {
		err = out.Sync()
	}
	if err == nil {
		err = out.Chown(int(uid), int(gid))
	}
	if err == nil {
		err = out.Chmod(fs.FileMode(f.Mode))
	}
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = root.Rename(temp, name)
	}
	if err != nil {
		_ = root.Remove(temp)
		return err
	}
	d, err := root.Open(".")
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// rootOnlyDirs checks every directory from top down to dir, making the
// missing ones 0755, and returns dir.
func rootOnlyDirs(top, dir string) (string, error) {
	rel, err := filepath.Rel(top, dir)
	if err != nil || !filepath.IsLocal(rel) && rel != "." {
		return "", ErrUnsafeDir
	}
	current := top
	parts := []string{}
	if rel != "." {
		parts = strings.Split(rel, string(filepath.Separator))
	}
	for i := 0; ; i++ {
		info, err := os.Lstat(current)
		if errors.Is(err, fs.ErrNotExist) && i > 0 {
			// 0755 whatever root's umask is: borte-netd has to pass through
			// /etc/borte to read the ceiling.
			if err := os.Mkdir(current, 0o700); err != nil {
				return "", err
			}
			if err := os.Chmod(current, 0o755); err != nil { // #nosec G302 -- a directory of configuration every service reads.
				return "", err
			}
			info, err = os.Lstat(current)
		}
		if err != nil {
			return "", err
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || !rootOnlyDir(info.Mode(), st.Uid) {
			return "", fmt.Errorf("%w: %s", ErrUnsafeDir, current)
		}
		if i == len(parts) {
			return current, nil
		}
		current = filepath.Join(current, parts[i])
	}
}

// RootOnly checks that path is a regular file owned by root that no one
// else can write, without setuid or setgid, in directories that are root's
// alone, with no link on the way: the installer runs it, or writes it into
// a unit that systemd runs.
func RootOnly(path string) error {
	if !plainFilePath(path) {
		return fmt.Errorf("install: %q is not a plain absolute path", path)
	}
	for dir := filepath.Dir(path); ; dir = filepath.Dir(dir) {
		info, err := os.Lstat(dir)
		if err != nil {
			return err
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || !rootOnlyDir(info.Mode(), st.Uid) {
			return fmt.Errorf("%w: %s", ErrUnsafeDir, dir)
		}
		if dir == "/" {
			break
		}
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !rootOnlyFile(info.Mode(), st.Uid) {
		return fmt.Errorf("install: %s must be a file only root can change", path)
	}
	return nil
}
