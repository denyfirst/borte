//go:build !linux

package ceiling

import "errors"

// Load reads the ceiling from Path. Borte runs on Linux only; elsewhere this
// exists so that the rest of the code builds for development.
func Load() (*Ceiling, error) {
	return nil, errors.New("the ceiling is read on Linux only")
}

// FromCredential reads systemd's copy of the ceiling. Borte runs on Linux
// only.
func FromCredential(string) (*Ceiling, error) {
	return nil, errors.New("the ceiling is read on Linux only")
}
