//go:build !linux

package seal

import "errors"

// Load is Linux's alone: systemd hands borted the key.
func Load(dir string) (*Keys, error) {
	return nil, errors.New("seal: systemd's credentials exist on Linux only")
}
