//go:build !linux

package privfile

import "errors"

var errLinuxOnly = errors.New("private files are kept on Linux only")

// Read returns the content of name inside dir. borte-netd runs on Linux
// only; elsewhere this exists so that the rest of the code builds.
func Read(dir, name string, owner uint32, max int64) ([]byte, error) { return nil, errLinuxOnly }

// Write replaces name inside dir. Linux only, as Read.
func Write(dir, name string, owner uint32, data []byte) error { return errLinuxOnly }

// Check holds name inside dir to the rules of Read and Write. Linux only, as
// Read.
func Check(dir, name string, owner uint32) error { return errLinuxOnly }

// Give writes name inside dir for owner. Linux only, as Read.
func Give(dir, name string, owner, group uint32, data []byte) error { return errLinuxOnly }
