//go:build !linux

package proxy

import (
	"context"
	"errors"
	"net"
)

// Serve runs on Linux only.
func Serve(context.Context, Config, *net.UnixListener) error {
	return errors.New("proxy: borte-proxy runs on Linux only")
}
