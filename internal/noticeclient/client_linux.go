//go:build linux

package noticeclient

import (
	"context"
	"errors"
	"io/fs"
	"net"
	"time"

	"github.com/denyfirst/borte/internal/seqpacket"
)

// New returns a client of the seqpacket socket at path, which must have
// been made by serverUID: 0, for the socket systemd makes for borte-notice.
func New(path string, serverUID uint32) *Client {
	return &Client{dial: func(ctx context.Context, deadline time.Time) (conn, error) {
		d := net.Dialer{Deadline: deadline}
		nc, err := d.DialContext(ctx, "unixpacket", path)
		if errors.Is(err, fs.ErrNotExist) {
			return nil, ErrOff
		}
		if err != nil {
			return nil, err
		}
		uc, ok := nc.(*net.UnixConn)
		if !ok {
			_ = nc.Close()
			return nil, ErrServer
		}
		if uid, ok := seqpacket.PeerUID(uc); !ok || uid != serverUID {
			_ = uc.Close()
			return nil, ErrServer
		}
		return unixConn{uc}, nil
	}}
}

// unixConn moves whole messages over a seqpacket connection.
type unixConn struct{ *net.UnixConn }

func (u unixConn) read(limit int, deadline time.Time) ([]byte, error) {
	return seqpacket.Read(u.UnixConn, limit, deadline)
}

func (u unixConn) write(b []byte, deadline time.Time) error {
	return seqpacket.Write(u.UnixConn, b, deadline)
}
