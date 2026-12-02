// Package netclient is borted's side of borte-netd's main socket.
//
// borted asks and borte-netd decides. A request goes out only for a verb of
// the main socket, one message each, and a reply is taken only whole: one
// the kernel truncated, one longer than the protocol allows, one that
// carries control data such as a file descriptor, or one that does not
// answer the request ends the connection and is refused.
//
// The socket must have been made by the user named at New, root under
// systemd, so a socket someone else left at the path is never spoken to.
package netclient

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/denyfirst/borte/internal/netwire"
)

// Limits on time.
const (
	// askTimeout bounds one request when the caller's context sets no
	// sooner deadline.
	askTimeout = 10 * time.Second
	// idleClose closes a connection unused this long before it is used
	// again, well inside borte-netd's own idle limit of 60 seconds, so a
	// request is never written to a connection borte-netd is closing.
	idleClose = 30 * time.Second
)

var (
	// ErrVerb is returned for a verb borted does not send.
	ErrVerb = errors.New("netclient: not a verb of borte-netd's main socket")
	// ErrServer is returned when the socket was not made by the expected
	// user.
	ErrServer = errors.New("netclient: borte-netd's socket was not made by the expected user")
	// ErrReply is returned for a reply that is refused.
	ErrReply = errors.New("netclient: borte-netd's reply was refused")
	// ErrClosed is returned after Close.
	ErrClosed = errors.New("netclient: closed")
)

// conn is one connection to the main socket. The Linux implementation
// refuses truncated replies and passed file descriptors in read.
type conn interface {
	write(msg []byte, deadline time.Time) error
	read(deadline time.Time) ([]byte, error)
	// interrupt makes a waiting read return at once.
	interrupt()
	close()
}

// Client asks borte-netd over one connection at a time, made when first
// needed and made again after any failure. It is safe for concurrent use;
// requests go one after another.
type Client struct {
	dial   func(deadline time.Time) (conn, error)
	mu     sync.Mutex
	conn   conn
	used   time.Time
	closed bool
	now    func() time.Time
}

// Ask sends one request and returns borte-netd's reply.
func (c *Client) Ask(ctx context.Context, req netwire.Request) (netwire.Reply, error) {
	if req.Verb.Socket() != netwire.MainSocket {
		return netwire.Reply{}, ErrVerb
	}
	msg, err := netwire.Encode(req)
	if err != nil {
		return netwire.Reply{}, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return netwire.Reply{}, ErrClosed
	}
	if err := ctx.Err(); err != nil {
		return netwire.Reply{}, err
	}
	deadline := c.now().Add(askTimeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	if c.conn != nil && c.now().Sub(c.used) > idleClose {
		c.drop()
	}
	fresh := c.conn == nil
	if fresh {
		if c.conn, err = c.dial(deadline); err != nil {
			c.conn = nil
			return netwire.Reply{}, err
		}
	}
	err = c.conn.write(msg, deadline)
	if err != nil && !fresh {
		// borte-netd closed the old connection before taking the request,
		// so nothing of it was done: it goes once more on a new one.
		c.drop()
		if c.conn, err = c.dial(deadline); err != nil {
			c.conn = nil
			return netwire.Reply{}, err
		}
		err = c.conn.write(msg, deadline)
	}
	if err != nil {
		c.drop()
		return netwire.Reply{}, err
	}
	stop := context.AfterFunc(ctx, c.conn.interrupt)
	data, err := c.conn.read(deadline)
	stop()
	if err != nil {
		c.drop()
		if ctx.Err() != nil {
			return netwire.Reply{}, ctx.Err()
		}
		return netwire.Reply{}, err
	}
	reply, err := netwire.DecodeReply(req, data)
	if err != nil {
		c.drop()
		return netwire.Reply{}, ErrReply
	}
	c.used = c.now()
	return reply, nil
}

// Close ends the connection; later requests fail.
func (c *Client) Close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.drop()
	c.closed = true
}

func (c *Client) drop() {
	if c.conn != nil {
		c.conn.close()
		c.conn = nil
	}
}
