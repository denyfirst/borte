//go:build linux

package lookup

import (
	"context"
	"net"
	"time"

	"github.com/denyfirst/borte/internal/seqpacket"
)

// lookTimeout bounds one query when the caller's context sets no sooner
// deadline.
const lookTimeout = 5 * time.Second

// Client is borted's side: it passes one query per connection.
type Client struct {
	path      string
	serverUID uint32
}

// NewClient returns a client of the seqpacket socket at path, which must
// have been made by serverUID: 0 for a socket systemd made.
func NewClient(path string, serverUID uint32) *Client {
	return &Client{path: path, serverUID: serverUID}
}

// Look passes query on and returns the answer, with the query's own ID.
func (c *Client) Look(ctx context.Context, tcp bool, query []byte) ([]byte, error) {
	req, err := encodeRequest(tcp, query)
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(lookTimeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	d := net.Dialer{Deadline: deadline}
	nc, err := d.DialContext(ctx, "unixpacket", c.path)
	if err != nil {
		return nil, err
	}
	uc, ok := nc.(*net.UnixConn)
	if !ok {
		_ = nc.Close()
		return nil, ErrServer
	}
	defer uc.Close()
	if uid, ok := seqpacket.PeerUID(uc); !ok || uid != c.serverUID {
		return nil, ErrServer
	}
	stop := context.AfterFunc(ctx, func() { _ = uc.SetDeadline(time.Unix(1, 0)) })
	defer stop()
	if err := seqpacket.Write(uc, req, deadline); err != nil {
		return nil, err
	}
	data, err := seqpacket.Read(uc, maxReply, deadline)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	return decodeReply(data)
}
