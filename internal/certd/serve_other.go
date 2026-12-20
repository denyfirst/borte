//go:build !linux

package certd

import (
	"context"
	"errors"
	"net"
)

var errLinuxOnly = errors.New("certd: borte-certd runs on Linux only")

// Serve runs on Linux only.
func Serve(context.Context, Config, *net.UnixListener, *net.UnixListener) error { return errLinuxOnly }

// Dir is Files in a directory of borte-certd's own, on Linux only.
type Dir struct {
	Path  string
	Owner uint32
}

func (Dir) Read(string, int64) ([]byte, error) { return nil, errLinuxOnly }

func (Dir) Write(string, []byte) error { return errLinuxOnly }
