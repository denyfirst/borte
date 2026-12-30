//go:build linux

package updates

import (
	"context"
	"errors"
	"net"
	"os"
	"sync"
	"time"

	"github.com/denyfirst/borte/internal/seqpacket"
)

const (
	// maxConns bounds the requests in hand at once, borted's and root's each
	// by themselves: a borted that was taken over cannot keep root out.
	maxConns  = 2
	readWait  = 5 * time.Second
	writeWait = 5 * time.Second
	// idleWait is how long borte-updates runs on with nobody asking. It is
	// longer than every, and the longest look, together: one that starts anew
	// knows nothing of the last look and asks at once.
	idleWait = 3 * time.Minute
	// askTimeout bounds one request on the asker's side. A look ends within
	// three quarters of a minute.
	askTimeout = time.Minute
)

// Serve answers borted and root on the seqpacket listener systemd handed over,
// until ctx ends, the listener fails, or nobody has asked for some minutes.
// systemd keeps the socket, and starts borte-updates again for the next one.
func Serve(ctx context.Context, cfg Config, ln *net.UnixListener) error {
	if cfg.BortedUID == 0 || cfg.Ask == nil || cfg.Log == nil || ln == nil || ln.Addr().Network() != "unixpacket" {
		return ErrConfig
	}
	s := &server{ask: cfg.Ask, log: cfg.Log, now: time.Now}
	return s.serve(ctx, ln, idleWait, cfg.BortedUID, 0)
}

// serve answers users alone.
func (s *server) serve(ctx context.Context, ln *net.UnixListener, idle time.Duration, users ...uint32) error {
	stop := context.AfterFunc(ctx, func() { _ = ln.Close() })
	defer stop()
	var conns sync.WaitGroup
	defer conns.Wait()
	slots := map[uint32]chan struct{}{}
	for _, u := range users {
		slots[u] = make(chan struct{}, maxConns)
	}
	for {
		if err := ln.SetDeadline(time.Now().Add(idle)); err != nil && ctx.Err() == nil {
			return err
		}
		c, err := ln.AcceptUnix()
		switch {
		case ctx.Err() != nil:
			if err == nil {
				_ = c.Close()
			}
			return nil
		case errors.Is(err, os.ErrDeadlineExceeded):
			return nil // no look takes this long, and one in hand would be waited for
		case err != nil:
			return err
		}
		uid, ok := seqpacket.PeerUID(c)
		of := slots[uid]
		if !ok || of == nil {
			s.log.Warn("updates: refused a peer", "uid", int64(uid), "credentials_read", ok)
			_ = c.Close()
			continue
		}
		select {
		case of <- struct{}{}:
			conns.Go(func() {
				defer func() { <-of }()
				s.serveConn(ctx, c)
			})
		default:
			s.log.Warn("updates: refused a connection over the limit", "uid", int64(uid))
			_ = c.Close()
		}
	}
}

// serveConn answers the one request on c. A look goes on when who asked for it
// leaves: the next one hears what it found.
func (s *server) serveConn(ctx context.Context, c *net.UnixConn) {
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	data, err := seqpacket.Read(c, maxMessage, time.Now().Add(readWait))
	if errors.Is(err, seqpacket.ErrRefused) || err == nil && !isRequest(data) {
		s.log.Warn("updates: refused a malformed request")
		return
	}
	if err != nil { // the peer left, or the time ran out
		return
	}
	if a, ok := s.newest(ctx); ok { // else c is closed already, and nobody would take an answer that is none
		_ = seqpacket.Write(c, a.encode(), time.Now().Add(writeWait))
	}
}

// Client asks borte-updates, for borted or for root's command.
type Client struct {
	path      string
	serverUID uint32
}

// NewClient returns a client of the seqpacket socket at path, which must have
// been made by serverUID: 0 for a socket systemd made.
func NewClient(path string, serverUID uint32) *Client { return &Client{path, serverUID} }

// Newest has GitHub asked for the newest release. The answer may be up to a
// minute old.
func (c *Client) Newest(ctx context.Context) (Answer, error) {
	ctx, cancel := context.WithTimeout(ctx, askTimeout)
	defer cancel()
	nc, err := (&net.Dialer{}).DialContext(ctx, "unixpacket", c.path)
	if err != nil {
		return Answer{}, err
	}
	defer nc.Close()
	uc, ok := nc.(*net.UnixConn)
	if !ok {
		return Answer{}, ErrServer
	}
	if uid, ok := seqpacket.PeerUID(uc); !ok || uid != c.serverUID {
		return Answer{}, ErrServer
	}
	stop := context.AfterFunc(ctx, func() { _ = uc.Close() }) // ends a read under way, which has no end of its own
	defer stop()
	if err = seqpacket.Write(uc, []byte{wire, look}, time.Time{}); err == nil {
		var b []byte
		if b, err = seqpacket.Read(uc, maxMessage, time.Time{}); err == nil {
			return decode(b)
		}
	}
	if ctx.Err() != nil { // that is why err came
		err = ctx.Err()
	}
	return Answer{}, err
}
