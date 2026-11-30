//go:build !linux

package netd

import (
	"context"
	"errors"
	"net"
)

// Serve answers on both sockets. borte-netd runs on Linux only; elsewhere
// this exists so that the rest of the code builds for development.
func Serve(ctx context.Context, cfg Config, main, question *net.UnixListener) error {
	return errors.New("borte-netd runs on Linux only")
}
