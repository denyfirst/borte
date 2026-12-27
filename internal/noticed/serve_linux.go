//go:build linux

package noticed

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"

	"github.com/denyfirst/borte/internal/noticewire"
	"github.com/denyfirst/borte/internal/seqpacket"
)

// Limits on connections and time.
const (
	// borted tells each channel by itself, and asks how they stand beside
	// that. Root runs one command at a time.
	bortedConns = 3
	rootConns   = 2
	readWait    = 5 * time.Second
	writeWait   = 5 * time.Second
	// askWait bounds one request, the wait for a chat to join included.
	askWait = 2 * time.Minute
)

// Serve answers borted and root, each on a seqpacket listener of its own that
// systemd handed over, until ctx ends or one of them fails: then both end.
func Serve(ctx context.Context, cfg Config, borted, root *net.UnixListener) error {
	s, err := newServer(cfg, time.Now)
	if err != nil {
		return err
	}
	for _, ln := range []*net.UnixListener{borted, root} {
		if ln == nil || ln.Addr().Network() != "unixpacket" {
			return ErrConfig
		}
	}
	return s.serve(ctx, borted, cfg.BortedUID, root, 0)
}

// serve answers bortedUID alone on borted and rootUID alone on root.
func (s *server) serve(ctx context.Context, borted *net.UnixListener, bortedUID uint32, root *net.UnixListener, rootUID uint32) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	failed := make(chan error, 2)
	go func() { failed <- s.accept(ctx, false, borted, bortedUID, bortedConns) }()
	go func() { failed <- s.accept(ctx, true, root, rootUID, rootConns) }()
	err := <-failed
	cancel()
	return errors.Join(err, <-failed)
}

// accept answers user alone on ln, over at most that many connections at once,
// until ctx ends or ln fails.
func (s *server) accept(ctx context.Context, root bool, ln *net.UnixListener, user uint32, most int) error {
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
			s.log.Warn("noticed: refused a peer", "uid", int64(uid), "credentials_read", ok, "on_roots_socket", root)
			_ = c.Close()
			continue
		}
		select {
		case slots <- struct{}{}:
			conns.Go(func() {
				defer func() { <-slots }()
				s.serveConn(ctx, root, c)
			})
		default:
			s.log.Warn("noticed: refused a connection over the limit", "on_roots_socket", root)
			_ = c.Close()
		}
	}
}

// serveConn answers the one request on c, which came on root's socket or on
// borted's.
func (s *server) serveConn(ctx context.Context, root bool, c *net.UnixConn) {
	ctx, cancel := context.WithTimeout(ctx, askWait)
	defer cancel()
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()

	data, err := seqpacket.Read(c, noticewire.MaxMessage, time.Now().Add(readWait))
	if errors.Is(err, seqpacket.ErrRefused) {
		s.log.Warn("noticed: refused a packet", "on_roots_socket", root)
	}
	if err != nil { // else the peer left, or the time ran out
		return
	}
	req, err := noticewire.Decode(data)
	if err != nil || req.Verb.Root() != root {
		s.log.Warn("noticed: refused a request", "on_roots_socket", root, "malformed", err != nil)
		return
	}
	// The asker says nothing more. Whatever it does next, leaving included,
	// ends what runs for it, so no wait for a chat outlives root's command.
	watched := make(chan struct{})
	go func() {
		defer close(watched)
		_, _ = seqpacket.Read(c, 1, time.Now().Add(askWait+time.Minute))
		cancel()
	}()
	defer func() { _ = c.Close(); <-watched }()

	reply, err := noticewire.EncodeReply(req.Verb, s.answer(ctx, req))
	switch {
	case ctx.Err() != nil: // nobody is there to hear it
	case err != nil:
		s.log.Error("noticed: an answer was refused by the protocol", "verb", int(req.Verb))
	default:
		_ = seqpacket.Write(c, reply, time.Now().Add(writeWait))
	}
}
