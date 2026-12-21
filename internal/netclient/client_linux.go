//go:build linux

package netclient

import (
	"io"
	"net"
	"time"

	"golang.org/x/sys/unix"

	"github.com/denyfirst/borte/internal/netwire"
)

// New returns a client of the seqpacket socket at path, which must have
// been made by serverUID: 0 for a socket systemd made.
func New(path string, serverUID uint32) *Client {
	return &Client{
		dial: func(deadline time.Time) (conn, error) { return dialUnix(path, serverUID, deadline) },
		now:  time.Now,
	}
}

// NewQuestions returns borte-proxy's Questions on the seqpacket socket at
// path, which must have been made by serverUID, as for New.
func NewQuestions(path string, serverUID uint32) *Questions {
	return newQuestions(questionConns, func(deadline time.Time) (conn, error) { return dialUnix(path, serverUID, deadline) })
}

func dialUnix(path string, serverUID uint32, deadline time.Time) (conn, error) {
	d := net.Dialer{Deadline: deadline}
	nc, err := d.Dial("unixpacket", path)
	if err != nil {
		return nil, err
	}
	uc, ok := nc.(*net.UnixConn)
	if !ok {
		_ = nc.Close()
		return nil, ErrServer
	}
	if uid, ok := peerUID(uc); !ok || uid != serverUID {
		_ = uc.Close()
		return nil, ErrServer
	}
	return unixConn{uc}, nil
}

// peerUID reads the UID of whoever made the listening socket: for a
// connected client, the kernel records the listener's credentials.
func peerUID(c *net.UnixConn) (uint32, bool) {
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

type unixConn struct{ c *net.UnixConn }

func (u unixConn) write(msg []byte, deadline time.Time) error {
	if err := u.c.SetWriteDeadline(deadline); err != nil {
		return err
	}
	n, oobn, err := u.c.WriteMsgUnix(msg, nil, nil)
	if err != nil {
		return err
	}
	if n != len(msg) || oobn != 0 {
		return io.ErrShortWrite
	}
	return nil
}

// read takes one whole reply. Descriptors that arrived are closed.
func (u unixConn) read(deadline time.Time) ([]byte, error) {
	if err := u.c.SetReadDeadline(deadline); err != nil {
		return nil, err
	}
	buf := make([]byte, netwire.MaxMessage+1)
	oob := make([]byte, unix.CmsgSpace(4*4))
	n, oobn, flags, _, err := u.c.ReadMsgUnix(buf, oob)
	if oobn > 0 {
		closeRights(oob[:oobn])
		return nil, ErrReply
	}
	if err != nil {
		return nil, err
	}
	if flags&(unix.MSG_TRUNC|unix.MSG_CTRUNC) != 0 || n > netwire.MaxMessage {
		return nil, ErrReply
	}
	if n == 0 {
		return nil, io.EOF
	}
	return buf[:n], nil
}

func (u unixConn) interrupt() { _ = u.c.SetReadDeadline(time.Unix(1, 0)) }

func (u unixConn) close() { _ = u.c.Close() }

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
