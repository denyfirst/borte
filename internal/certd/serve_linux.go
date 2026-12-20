//go:build linux

package certd

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"

	"github.com/denyfirst/borte/internal/issuer"
	"github.com/denyfirst/borte/internal/privfile"
	"github.com/denyfirst/borte/internal/seqpacket"
)

// Serve answers borted and borte-proxy, each on its own seqpacket listener
// systemd handed over, until ctx ends or one of them fails: then both end.
func Serve(ctx context.Context, cfg Config, borted, proxy *net.UnixListener) error {
	if err := cfg.check(); err != nil {
		return err
	}
	for _, ln := range []*net.UnixListener{borted, proxy} {
		if ln == nil || ln.Addr().Network() != "unixpacket" {
			return ErrConfig
		}
	}
	s := newServer(cfg, time.Now)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	failed := make(chan error, 2)
	go func() { failed <- s.accept(ctx, issuer.Pages, borted, cfg.BortedUID, maxConns) }()
	go func() { failed <- s.accept(ctx, issuer.Places, proxy, cfg.ProxyUID, maxProxyConns) }()
	err := <-failed
	cancel()
	return errors.Join(err, <-failed)
}

// accept answers user alone on ln, the socket for which's orders, over at
// most that many connections at once, until ctx ends or ln fails.
func (s *server) accept(ctx context.Context, which issuer.Which, ln *net.UnixListener, user uint32, most int) error {
	stop := context.AfterFunc(ctx, func() { _ = ln.Close() })
	defer stop()
	var conns sync.WaitGroup
	defer conns.Wait()
	slots := make(chan struct{}, most)
	for {
		c, err := ln.AcceptUnix()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		uid, ok := seqpacket.PeerUID(c)
		if !ok || uid != user {
			s.log.Warn("certd: refused a peer", "uid", int64(uid), "credentials_read", ok, "on_the_socket_for", which.String())
			_ = c.Close()
			continue
		}
		select {
		case slots <- struct{}{}:
			conns.Go(func() {
				defer func() { <-slots }()
				s.serveConn(ctx, which, &unixPacketConn{c: c})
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
