//go:build linux

package wireguard

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"syscall"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// keyFile is the server key's name inside KeyDir.
const keyFile = "server.key"

// loadOrCreateKey reads the server key from dir, or makes one if there is
// none yet. dir and the file must belong to owner alone.
func loadOrCreateKey(dir string, owner uint32) (wgtypes.Key, error) {
	root, err := openKeyDir(dir, owner)
	if err != nil {
		return wgtypes.Key{}, err
	}
	defer root.Close()
	f, err := root.OpenFile(keyFile, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, fs.ErrNotExist) {
		k, err := wgtypes.GeneratePrivateKey()
		if err != nil {
			return wgtypes.Key{}, err
		}
		return k, writeKey(root, dir, k)
	}
	if err != nil {
		return wgtypes.Key{}, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return wgtypes.Key{}, err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return wgtypes.Key{}, errKeyFile
	}
	if err := checkKeyFile(info.Mode(), st.Uid, owner); err != nil {
		return wgtypes.Key{}, err
	}
	data, err := io.ReadAll(io.LimitReader(f, keyFileSize+1))
	if err != nil {
		return wgtypes.Key{}, err
	}
	return decodeKey(data)
}

// rotateKey makes a new server key and replaces the file in one rename, so
// a crash leaves either the old key or the new one, never half of either.
func rotateKey(dir string, owner uint32) (wgtypes.Key, error) {
	root, err := openKeyDir(dir, owner)
	if err != nil {
		return wgtypes.Key{}, err
	}
	defer root.Close()
	k, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		return wgtypes.Key{}, err
	}
	return k, writeKey(root, dir, k)
}

func openKeyDir(dir string, owner uint32) (*os.Root, error) {
	info, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return nil, errKeyDir
	}
	if err := checkKeyDir(info.Mode(), st.Uid, owner); err != nil {
		return nil, err
	}
	return os.OpenRoot(dir)
}

func writeKey(root *os.Root, dir string, k wgtypes.Key) error {
	const tmp = keyFile + ".new"
	if err := root.Remove(tmp); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	f, err := root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	_, werr := f.Write(encodeKey(k))
	serr := f.Sync()
	cerr := f.Close()
	if err := errors.Join(werr, serr, cerr); err != nil {
		_ = root.Remove(tmp)
		return err
	}
	if err := root.Rename(tmp, keyFile); err != nil {
		return err
	}
	d, err := os.Open(dir) // #nosec G304 -- the directory just checked; opened to make the rename durable.
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
