//go:build !linux

package credential

import "errors"

// Read returns a credential's content. Borte runs on Linux only.
func Read(dir, name string, max int64) ([]byte, error) {
	return nil, errors.New("credentials are read on Linux only")
}
