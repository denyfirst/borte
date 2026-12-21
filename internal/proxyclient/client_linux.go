//go:build linux

package proxyclient

import (
	"context"
	"net"
	"time"

	"github.com/denyfirst/borte/internal/seqpacket"
)

// New returns a client of the seqpacket socket at path, which must have
// been made by serverUID: 0, for the socket systemd makes for borte-proxy.
// pages is the pages' name: the web places' wildcard is the one under it.
func New(path string, serverUID uint32, pages string) *Client {
	return &Client{wildcard: "*." + pages, dial: func(ctx context.Context, deadline time.Time) (conn, error) {
		d := net.Dialer{Deadline: deadline}
		nc, err := d.DialContext(ctx, "unixpacket", path)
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
