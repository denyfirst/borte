//go:build linux

package seqpacket

import (
	"io"
	"net"
	"time"

	"golang.org/x/sys/unix"
)

// PeerUID reads the UID the kernel recorded for the other end: the peer's
// when it connected, for a server's connection, and the listener's maker's,
// for a client's.
func PeerUID(c *net.UnixConn) (uint32, bool) {
	raw, err := c.SyscallConn()
	if err != nil {
		return 0, false
	}
	var cred *unix.Ucred
	var credErr error
	if err := raw.Control(func(fd uintptr) {
		cred, credErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) // #nosec G115 -- a file descriptor fits in int.
	}); err != nil || credErr != nil || cred == nil {
		return 0, false
	}
	return cred.Uid, true
}

// Read reads one whole message of at most limit bytes. An empty message,
// which is how the other end closing reads, is io.EOF.
func Read(c *net.UnixConn, limit int, deadline time.Time) ([]byte, error) {
	if err := c.SetReadDeadline(deadline); err != nil {
		return nil, err
	}
	buf := make([]byte, limit+1)
	oob := make([]byte, unix.CmsgSpace(4*4))
	n, oobn, flags, _, err := c.ReadMsgUnix(buf, oob)
	if oobn > 0 {
		closeRights(oob[:oobn])
		return nil, ErrRefused
	}
	if err != nil {
		return nil, err
	}
	if flags&(unix.MSG_TRUNC|unix.MSG_CTRUNC) != 0 || n > limit {
		return nil, ErrRefused
	}
	if n == 0 {
		return nil, io.EOF
	}
	return buf[:n], nil
}

// Write writes one whole message.
func Write(c *net.UnixConn, msg []byte, deadline time.Time) error {
	if err := c.SetWriteDeadline(deadline); err != nil {
		return err
	}
	n, oobn, err := c.WriteMsgUnix(msg, nil, nil)
	if err != nil {
		return err
	}
	if n != len(msg) || oobn != 0 {
		return io.ErrShortWrite
	}
	return nil
}

// closeRights closes every descriptor in a message's control data.
func closeRights(oob []byte) {
	messages, err := unix.ParseSocketControlMessage(oob)
	if err != nil {
		return
	}
	for i := range messages {
		fds, err := unix.ParseUnixRights(&messages[i])
		if err != nil {
			continue
		}
		for _, fd := range fds {
			_ = unix.Close(fd)
		}
	}
}
