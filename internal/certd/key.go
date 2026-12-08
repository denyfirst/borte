package certd

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"io/fs"
)

// maxKey bounds the account key's file: a P-256 key in PKCS #8 is about
// 140 bytes.
const maxKey = 4 << 10

// ErrKey is an account key file that does not hold one ECDSA P-256 key.
var ErrKey = errors.New("certd: the account key file does not hold an ECDSA P-256 key")

// AccountKey returns the ACME account key kept in KeyFile, and makes and
// keeps a new one, ECDSA P-256, when there is none. A file that holds
// anything else is refused, never replaced: the account would be lost.
func AccountKey(files Files) (*ecdsa.PrivateKey, error) {
	der, err := files.Read(KeyFile, maxKey)
	if errors.Is(err, fs.ErrNotExist) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, err
		}
		der, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			return nil, err
		}
		if err := files.Write(KeyFile, der); err != nil {
			return nil, err
		}
		return key, nil
	}
	if err != nil {
		return nil, err
	}
	parsed, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, ErrKey
	}
	key, ok := parsed.(*ecdsa.PrivateKey)
	if !ok || key.Curve != elliptic.P256() {
		return nil, ErrKey
	}
	return key, nil
}
