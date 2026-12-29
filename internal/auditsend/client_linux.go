//go:build linux

package auditsend

import (
	"context"
	"errors"
	"io/fs"
	"net"
	"time"

	"github.com/denyfirst/borte/internal/audit"
	"github.com/denyfirst/borte/internal/logserver"
	"github.com/denyfirst/borte/internal/seqpacket"
)

// askTimeout bounds one request. borte-log bounds a call to the log server at
// a little over a minute itself.
const askTimeout = 90 * time.Second

// Client is borted's side: one request per connection.
type Client struct {
	path      string
	serverUID uint32
}

// NewClient returns a client of the seqpacket socket at path, which must have
// been made by serverUID: 0 for a socket systemd made.
func NewClient(path string, serverUID uint32) *Client { return &Client{path, serverUID} }

// Send has rs, MaxRecords at most, sent to the log server in their order, and
// returns how that ended. After an error nobody knows whether they arrived.
func (c *Client) Send(ctx context.Context, rs []audit.Record) (logserver.Result, error) {
	return c.result(ctx, request{verb: records, records: rs})
}

// SendLast has the log server told that the log's last record is the one
// numbered seq.
func (c *Client) SendLast(ctx context.Context, seq uint64, hash [32]byte) (logserver.Result, error) {
	return c.result(ctx, request{verb: last, seq: seq, hash: hash})
}

func (c *Client) result(ctx context.Context, r request) (logserver.Result, error) {
	b, err := c.ask(ctx, r)
	if err != nil {
		return 0, err
	}
	return decodeResult(r.verb, b)
}

// Where returns the log server root named, or ErrOff when there is none.
func (c *Client) Where(ctx context.Context) (logserver.Server, error) {
	b, err := c.ask(ctx, request{verb: where})
	if err != nil {
		return logserver.Server{}, err
	}
	return decodeServer(b)
}

func (c *Client) ask(ctx context.Context, r request) ([]byte, error) {
	msg, err := r.encode()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, askTimeout)
	defer cancel()
	deadline, _ := ctx.Deadline()
	nc, err := (&net.Dialer{}).DialContext(ctx, "unixpacket", c.path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, ErrOff
	}
	if err != nil {
		return nil, err
	}
	defer nc.Close()
	uc, ok := nc.(*net.UnixConn)
	if !ok {
		return nil, ErrServer
	}
	if uid, ok := seqpacket.PeerUID(uc); !ok || uid != c.serverUID {
		return nil, ErrServer
	}
	stop := context.AfterFunc(ctx, func() { _ = uc.Close() }) // ends a read under way
	defer stop()
	if err = seqpacket.Write(uc, msg, deadline); err == nil {
		var b []byte
		if b, err = seqpacket.Read(uc, maxMessage, deadline); err == nil {
			return b, nil
		}
	}
	if ctx.Err() != nil { // that is why err came
		err = ctx.Err()
	}
	return nil, err
}
