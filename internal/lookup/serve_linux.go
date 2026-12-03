//go:build linux

package lookup

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/denyfirst/borte/internal/seqpacket"
)

// Serve answers borted on the seqpacket listener systemd handed over until
// ctx ends or the listener fails.
func Serve(ctx context.Context, cfg Config, ln *net.UnixListener) error {
	if err := cfg.check(); err != nil {
		return err
	}
	if ln == nil || ln.Addr().Network() != "unixpacket" {
		return ErrConfig
	}
	log := cfg.logger()
	x := newExchanger(cfg.Upstreams)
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
			log.Warn("lookup: refused a peer", "uid", int64(uid), "credentials_read", ok)
			_ = c.Close()
			continue
		}
		select {
		case slots <- struct{}{}:
			conns.Go(func() {
				defer func() { <-slots }()
				serveConn(ctx, unixPacketConn{c}, x, log)
			})
		default:
			log.Warn("lookup: refused a connection over the limit")
			_ = c.Close()
		}
	}
}

type unixPacketConn struct{ c *net.UnixConn }

func (u unixPacketConn) readPacket(limit int, deadline time.Time) ([]byte, error) {
	b, err := seqpacket.Read(u.c, limit, deadline)
	if errors.Is(err, seqpacket.ErrRefused) {
		return nil, errRefusedPacket
	}
	return b, err
}

func (u unixPacketConn) writePacket(b []byte, deadline time.Time) error {
	return seqpacket.Write(u.c, b, deadline)
}

func (u unixPacketConn) Close() error { return u.c.Close() }

func newExchanger(upstreams []netip.AddrPort) exchanger {
	return exchanger{upstreams: upstreams, try: tryTimeout, newID: randomID}
}

func (c Config) logger() *slog.Logger {
	if c.Log == nil {
		return slog.New(slog.DiscardHandler)
	}
	return c.Log
}
