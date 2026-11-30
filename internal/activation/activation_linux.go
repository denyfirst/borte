//go:build linux

package activation

import (
	"errors"
	"net"
	"os"

	"golang.org/x/sys/unix"
)

// SeqpacketListeners takes over the Unix seqpacket listeners systemd passed
// under the wanted names. It clears systemd's variables first, so a child
// process can never inherit the claim, and refuses any descriptor that is
// not a listening Unix seqpacket socket.
func SeqpacketListeners(want ...string) (map[string]*net.UnixListener, error) {
	fds, err := fdsByName(os.Getpid(), os.Getenv, want)
	for _, v := range []string{"LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES"} {
		_ = os.Unsetenv(v)
	}
	if err != nil {
		return nil, err
	}
	listeners := make(map[string]*net.UnixListener, len(fds))
	closeAll := func() {
		for _, ln := range listeners {
			_ = ln.Close()
		}
	}
	for name, fd := range fds {
		if !isSeqpacketListener(fd) {
			closeAll()
			return nil, ErrActivation
		}
		unix.CloseOnExec(fd)
		f := os.NewFile(uintptr(fd), name) // #nosec G115 -- a descriptor number is small and positive.
		ln, err := net.FileListener(f)
		_ = f.Close() // FileListener holds its own duplicate
		u, ok := ln.(*net.UnixListener)
		if err != nil || !ok {
			if ln != nil {
				_ = ln.Close()
			}
			closeAll()
			return nil, ErrActivation
		}
		listeners[name] = u
	}
	return listeners, nil
}

// isSeqpacketListener reports whether fd is a listening AF_UNIX
// SOCK_SEQPACKET socket.
func isSeqpacketListener(fd int) bool {
	domain, err1 := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_DOMAIN)
	kind, err2 := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_TYPE)
	listening, err3 := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_ACCEPTCONN)
	return err1 == nil && err2 == nil && err3 == nil &&
		domain == unix.AF_UNIX && kind == unix.SOCK_SEQPACKET && listening == 1
}

// ErrNotify is returned when NOTIFY_SOCKET names no Unix socket.
var ErrNotify = errors.New("NOTIFY_SOCKET is not a Unix socket path")

// Notify tells systemd the service is ready (Type=notify), then clears
// NOTIFY_SOCKET so no child can speak for the service. Without the variable
// (run by hand) it does nothing. Only a socket path or an abstract name is
// taken.
func Notify(state string) error {
	path := os.Getenv("NOTIFY_SOCKET")
	_ = os.Unsetenv("NOTIFY_SOCKET")
	if path == "" {
		return nil
	}
	if path[0] != '/' && path[0] != '@' || len(path) > 107 {
		return ErrNotify
	}
	if path[0] == '@' {
		path = "\x00" + path[1:]
	}
	conn, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: path, Net: "unixgram"})
	if err != nil {
		return err
	}
	defer conn.Close()
	_, err = conn.Write([]byte(state))
	return err
}
