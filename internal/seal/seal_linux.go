//go:build linux

package seal

import (
	"io"
	"os"
	"path/filepath"
	"syscall"
)

// Load reads the key systemd decrypted for this service, from the file
// named Credential in dir, the service's credentials directory
// ($CREDENTIALS_DIRECTORY). The file must be a regular file no other user
// may read, of exactly KeySize bytes.
func Load(dir string) (*Keys, error) {
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
		return nil, ErrKey
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	// os.Root follows a link that stays inside the directory, O_NOFOLLOW
	// or not, so the name itself must be a regular file, and the file
	// opened must be that one.
	named, err := root.Lstat(Credential)
	if err != nil {
		return nil, err
	}
	if !named.Mode().IsRegular() {
		return nil, ErrKey
	}
	f, err := root.OpenFile(Credential, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || !os.SameFile(named, info) || info.Mode().Perm()&0o007 != 0 {
		return nil, ErrKey
	}
	secret := make([]byte, KeySize+1)
	defer clear(secret)
	n, err := io.ReadFull(f, secret)
	if err != io.ErrUnexpectedEOF || n != KeySize {
		return nil, ErrKey
	}
	return New(secret[:KeySize])
}
