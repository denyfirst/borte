//go:build linux

package auditsend

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"

	"github.com/denyfirst/borte/internal/seqpacket"
)

const (
	// maxConns bounds the requests in hand at once. borted sends one after
	// the other, and asks where the copy goes beside that.
	maxConns     = 3
	readTimeout  = 5 * time.Second
	writeTimeout = 5 * time.Second
)

// Serve answers borted on the seqpacket listener systemd handed over until
// ctx ends or the listener fails.
func Serve(ctx context.Context, cfg Config, ln *net.UnixListener) error {
	if !cfg.valid() || ln == nil || ln.Addr().Network() != "unixpacket" {
		return ErrConfig
	}
	s := &server{where: cfg.Sender.Server, send: cfg.Sender, log: cfg.Log}
	return s.serve(ctx, cfg.BortedUID, ln)
}

func (s *server) serve(ctx context.Context, bortedUID uint32, ln *net.UnixListener) error {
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
		if !ok || uid != bortedUID {
			s.log.Warn("auditsend: refused a peer", "uid", int64(uid), "credentials_read", ok)
			_ = c.Close()
			continue
		}
		select {
		case slots <- struct{}{}:
			conns.Go(func() {
				defer func() { <-slots }()
				s.serveConn(ctx, c)
			})
		default:
			s.log.Warn("auditsend: refused a connection over the limit")
			_ = c.Close()
		}
	}
}

// serveConn answers the one request on c. What it sends goes on when borted
// leaves meanwhile: records that arrive twice do no harm.
func (s *server) serveConn(ctx context.Context, c *net.UnixConn) {
	defer c.Close()
	data, err := seqpacket.Read(c, maxMessage, time.Now().Add(readTimeout))
	if errors.Is(err, seqpacket.ErrRefused) {
		s.log.Warn("auditsend: refused a packet")
	}
	if err != nil { // else the peer left, or the time ran out
		return
	}
	r, err := decode(data)
	if err != nil {
		s.log.Warn("auditsend: refused a malformed request")
		return
	}
	_ = seqpacket.Write(c, s.answer(ctx, r), time.Now().Add(writeTimeout))
}
