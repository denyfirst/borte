//go:build linux

package netd

import (
	"context"
	"io"
	"log/slog"
	"net"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"github.com/denyfirst/borte/internal/netwire"
)

// Serve answers on both sockets until ctx ends or a listener fails. main and
// question are the seqpacket listeners systemd handed over.
func Serve(ctx context.Context, cfg Config, main, question *net.UnixListener) error {
	if err := cfg.check(); err != nil {
		return err
	}
	for _, ln := range []*net.UnixListener{main, question} {
		if ln == nil || ln.Addr().Network() != "unixpacket" {
			return ErrConfig
		}
	}
	log := cfg.logger()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var loops sync.WaitGroup
	errs := make(chan error, 2)
	for _, l := range []struct {
		ln     *net.UnixListener
		socket netwire.Socket
		max    int
	}{{main, netwire.MainSocket, maxMainConns}, {question, netwire.QuestionSocket, maxQuestionConns}} {
		loops.Go(func() { errs <- acceptLoop(ctx, cfg, l.ln, l.socket, l.max, log) })
	}
	err := <-errs // the first loop to stop stops both
	cancel()
	loops.Wait()
	return err
}

func (c Config) logger() *slog.Logger {
	if c.Log == nil {
		return slog.New(slog.DiscardHandler)
	}
	return c.Log
}

func acceptLoop(ctx context.Context, cfg Config, ln *net.UnixListener, socket netwire.Socket, limit int, log *slog.Logger) error {
	stop := context.AfterFunc(ctx, func() { _ = ln.Close() })
	defer stop()
	var conns sync.WaitGroup
	defer conns.Wait()
	slots := make(chan struct{}, limit)
	for {
		c, err := ln.AcceptUnix()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		uid, ok := peerUID(c)
		if !ok || uid != cfg.allowedUID(socket) {
			log.Warn("netd: refused a peer", "socket", int(socket), "uid", int64(uid), "credentials_read", ok)
			_ = c.Close()
			continue
		}
		select {
		case slots <- struct{}{}:
			conns.Go(func() {
				defer func() { <-slots }()
				serveConn(ctx, socket, unixPacketConn{c}, cfg.Handler, log)
			})
		default:
			log.Warn("netd: refused a connection over the limit", "socket", int(socket))
			_ = c.Close()
		}
	}
}

// peerUID reads the UID the kernel recorded when the peer connected.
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

type unixPacketConn struct{ c *net.UnixConn }

// readPacket reads one whole message. A message longer than the protocol
// allows, one the kernel truncated, or one that carries control data (such
// as file descriptors) is refused; descriptors that arrived are closed.
func (u unixPacketConn) readPacket(deadline time.Time) ([]byte, error) {
	if err := u.c.SetReadDeadline(deadline); err != nil {
		return nil, err
	}
	buf := make([]byte, netwire.MaxMessage+1)
	oob := make([]byte, unix.CmsgSpace(4*4))
	n, oobn, flags, _, err := u.c.ReadMsgUnix(buf, oob)
	if oobn > 0 {
		closeRights(oob[:oobn])
		return nil, errRefusedPacket
	}
	if err != nil {
		return nil, err
	}
	if flags&(unix.MSG_TRUNC|unix.MSG_CTRUNC) != 0 || n > netwire.MaxMessage {
		return nil, errRefusedPacket
	}
	if n == 0 {
		return nil, io.EOF
	}
	return buf[:n], nil
}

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

func (u unixPacketConn) writePacket(b []byte, deadline time.Time) error {
	if err := u.c.SetWriteDeadline(deadline); err != nil {
		return err
	}
	n, oobn, err := u.c.WriteMsgUnix(b, nil, nil)
	if err != nil || n != len(b) || oobn != 0 {
		return io.ErrShortWrite
	}
	return nil
}

func (u unixPacketConn) Close() error { return u.c.Close() }
