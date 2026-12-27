package wireguard

import (
	"bytes"
	"errors"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// KeyFile is the server key's name inside borte-netd's own directory.
const KeyFile = "server.key"

// The key file holds one key in WireGuard's own base64 form and a newline,
// as `wg genkey` writes it, so root can read it with the usual tools.
const keyFileSize = 44 + 1

var errKeyFormat = errors.New("the server key file does not hold exactly one key")

func encodeKey(k wgtypes.Key) []byte { return []byte(k.String() + "\n") }

func decodeKey(b []byte) (wgtypes.Key, error) {
	if len(b) != keyFileSize || b[keyFileSize-1] != '\n' || bytes.ContainsAny(b[:keyFileSize-1], "\r\n\x00 ") {
		return wgtypes.Key{}, errKeyFormat
	}
	k, err := wgtypes.ParseKey(string(b[:keyFileSize-1]))
	if err != nil || k == (wgtypes.Key{}) || k.String() != string(b[:keyFileSize-1]) {
		return wgtypes.Key{}, errKeyFormat
	}
	return k, nil
}
