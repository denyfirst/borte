//go:build linux

package certd

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"sync"
	"time"

	"github.com/denyfirst/borte/internal/privfile"
	"github.com/denyfirst/borte/internal/seqpacket"
)

func (c Config) logger() *slog.Logger {
	if c.Log == nil {
		return slog.New(slog.DiscardHandler)
	}
	return c.Log
}

// Serve answers borted on the seqpacket listener systemd handed over until
// ctx ends or the listener fails.
func Serve(ctx context.Context, cfg Config, ln *net.UnixListener) error {
	if err := cfg.check(); err != nil {
		return err
	}
	if ln == nil || ln.Addr().Network() != "unixpacket" {
		return ErrConfig
	}
	s := &server{cfg: cfg, log: cfg.logger()}
	stop := context.AfterFunc(ctx, func() { _ = ln.Close() })
	defer stop()
	var conns sync.WaitGroup
	defer conns.Wait()
	slots := make(chan struct{}, maxConns)
	for {
		c, err := ln.AcceptUnix()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		uid, ok := seqpacket.PeerUID(c)
		if !ok || uid != cfg.BortedUID {
			s.log.Warn("certd: refused a peer", "uid", int64(uid), "credentials_read", ok)
			_ = c.Close()
			continue
		}
		select {
		case slots <- struct{}{}:
			conns.Go(func() {
				defer func() { <-slots }()
				s.serveConn(ctx, &unixPacketConn{c: c})
			})
		default:
			s.log.Warn("certd: refused a connection over the limit")
			_ = c.Close()
		}
	}
}

type unixPacketConn struct {
	c    *net.UnixConn
	once sync.Once
}

func (u *unixPacketConn) readPacket(limit int, deadline time.Time) ([]byte, error) {
	b, err := seqpacket.Read(u.c, limit, deadline)
	if errors.Is(err, seqpacket.ErrRefused) {
		return nil, errRefusedPacket
	}
	return b, err
}

func (u *unixPacketConn) writePacket(b []byte, deadline time.Time) error {
	return seqpacket.Write(u.c, b, deadline)
}

func (u *unixPacketConn) Close() error {
	var err error
	u.once.Do(func() { err = u.c.Close() })
	return err
}

// Dir is Files in a directory that belongs to owner, `borte-certd`'s user,
// alone.
type Dir struct {
	Path  string
	Owner uint32
}

func (d Dir) Read(name string, max int64) ([]byte, error) {
	return privfile.Read(d.Path, name, d.Owner, max)
}

func (d Dir) Write(name string, data []byte) error {
	return privfile.Write(d.Path, name, d.Owner, data)
}
