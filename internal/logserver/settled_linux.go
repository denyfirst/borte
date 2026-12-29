package logserver

import (
	"net"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// settled closes this side of conn, whose other side has ended, and reports
// whether the server's system took every byte and nothing was reset. Reading
// does not tell: once the other side has closed, a reset that follows is no
// error there any more.
func settled(conn net.Conn) bool {
	c, ok := conn.(interface {
		CloseWrite() error
		SyscallConn() (syscall.RawConn, error)
	})
	if !ok || c.CloseWrite() != nil {
		return false
	}
	raw, err := c.SyscallConn()
	if err != nil {
		return false
	}
	for end := time.Now().Add(linger); ; time.Sleep(5 * time.Millisecond) {
		var info *unix.TCPInfo
		var failed int
		var errInfo, errFailed error
		if err := raw.Control(func(fd uintptr) {
			// The state comes first, so that a reset in between is seen.
			info, errInfo = unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
			failed, errFailed = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_ERROR)
		}); err != nil || errInfo != nil || errFailed != nil || failed != 0 {
			return false
		}
		if info.State == unix.BPF_TCP_CLOSE {
			return true
		}
		if time.Now().After(end) {
			// A server may hold the connection for longer, but not our bytes.
			return info.Unacked == 0 && info.Notsent_bytes == 0
		}
	}
}
