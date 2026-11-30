//go:build linux

package wireguard

import (
	"errors"
	"io/fs"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/denyfirst/borte/internal/privfile"
)

// keyFile is the server key's name inside KeyDir.
const keyFile = "server.key"

// loadOrCreateKey reads the server key from dir, or makes one if there is
// none yet. dir and the file must belong to owner alone (privfile).
func loadOrCreateKey(dir string, owner uint32) (wgtypes.Key, error) {
	data, err := privfile.Read(dir, keyFile, owner, keyFileSize+1)
	if errors.Is(err, fs.ErrNotExist) {
		return rotateKey(dir, owner)
	}
	if err != nil {
		return wgtypes.Key{}, err
	}
	return decodeKey(data)
}

// rotateKey makes a new server key and replaces the file in one rename, so
// a crash leaves either the old key or the new one, never half of either.
func rotateKey(dir string, owner uint32) (wgtypes.Key, error) {
	k, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		return wgtypes.Key{}, err
	}
	return k, privfile.Write(dir, keyFile, owner, encodeKey(k))
}
