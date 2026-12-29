//go:build !linux

package logserver

import (
	"errors"
	"io"
	"net"
	"os"
	"time"
)

// settled closes this side of conn and reports whether no reset came. Borte
// runs on Linux, where more can be known.
func settled(conn net.Conn) bool {
	if c, ok := conn.(interface{ CloseWrite() error }); !ok || c.CloseWrite() != nil {
		return false
	}
	_ = conn.SetReadDeadline(time.Now().Add(linger))
	_, err := io.Copy(io.Discard, conn)
	return err == nil || errors.Is(err, os.ErrDeadlineExceeded)
}
