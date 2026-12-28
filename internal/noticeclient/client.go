// Package noticeclient is borted's side of borte-notice's socket ([ADR
// 0016]): it has a notice sent by one channel, and asks which channels are
// on. Each request goes over a connection of its own, and the one answer is
// read in its one form, held to its request's verb.
//
// The socket is there only while root has notices on. Without it there is
// nobody to ask, and nothing is started.
//
// [ADR 0016]: https://github.com/denyfirst/borte/blob/main/docs/adr/0016-notices.md
package noticeclient

import (
	"context"
	"errors"
	"time"

	"github.com/denyfirst/borte/internal/notice"
	"github.com/denyfirst/borte/internal/noticewire"
)

// Timeouts.
const (
	// askTimeout bounds a whole request. borte-notice bounds its own work at
	// two minutes.
	askTimeout = 2*time.Minute + 30*time.Second
	// writeTimeout bounds sending the request.
	writeTimeout = 5 * time.Second
)

var (
	// ErrOff is a gate without borte-notice's socket: root has notices off.
	ErrOff = errors.New("noticeclient: borte-notice's socket is not there")
	// ErrServer is a socket that systemd did not make: not borte-notice's.
	ErrServer = errors.New("noticeclient: the socket is not borte-notice's")
)

// conn is one connection that moves whole messages. The Linux one refuses
// truncated messages and passed descriptors; tests use a fake.
type conn interface {
	read(limit int, deadline time.Time) ([]byte, error)
	write(b []byte, deadline time.Time) error
	Close() error
}

// Client asks borte-notice.
type Client struct {
	dial func(ctx context.Context, deadline time.Time) (conn, error)
}

// Tell has borte-notice say m by channel to, and returns how that ended. An
// error is borte-notice not having answered: m may have gone out or not.
func (c *Client) Tell(ctx context.Context, to notice.Channel, m notice.Message) (notice.Result, error) {
	r, err := c.ask(ctx, noticewire.Request{Verb: noticewire.Tell, Channel: to, Message: m})
	return r.Result, err
}

// On asks what each channel that is on is called.
func (c *Client) On(ctx context.Context) (map[notice.Channel]string, error) {
	r, err := c.ask(ctx, noticewire.Request{Verb: noticewire.State})
	if err != nil {
		return nil, err
	}
	on := map[notice.Channel]string{}
	for channel, called := range map[notice.Channel]string{notice.Telegram: r.Telegram, notice.Mail: r.Mail} {
		if called != "" {
			on[channel] = called
		}
	}
	return on, nil
}

func (c *Client) ask(ctx context.Context, req noticewire.Request) (noticewire.Reply, error) {
	msg, err := noticewire.Encode(req)
	if err != nil {
		return noticewire.Reply{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, askTimeout)
	defer cancel()
	deadline, _ := ctx.Deadline()
	stopped := func(err error) (noticewire.Reply, error) {
		if ctx.Err() != nil { // that is why err came
			err = ctx.Err()
		}
		return noticewire.Reply{}, err
	}
	cn, err := c.dial(ctx, deadline)
	if err != nil {
		return stopped(err)
	}
	defer cn.Close()
	// Leaving ctx closes the connection, which ends a read under way.
	stop := context.AfterFunc(ctx, func() { _ = cn.Close() })
	defer stop()
	by := time.Now().Add(writeTimeout)
	if deadline.Before(by) {
		by = deadline
	}
	if err := cn.write(msg, by); err != nil {
		return stopped(err)
	}
	data, err := cn.read(noticewire.MaxMessage, deadline)
	if err != nil {
		return stopped(err)
	}
	return noticewire.DecodeReply(req.Verb, data)
}
