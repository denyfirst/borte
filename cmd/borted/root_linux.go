//go:build linux

package main

import (
	"context"
	"net"
	"time"

	"github.com/denyfirst/borte/internal/rootwire"
	"github.com/denyfirst/borte/internal/seqpacket"
)

// rootWait bounds one of root's requests, borte-netd's answers included.
const rootWait = 20 * time.Second

// rootUID is the one user root's socket admits. Only this package's tests
// change it; nothing at run time can.
var rootUID uint32

// serve answers root's socket until ctx ends: one request and one reply on
// each connection, one connection at a time, so two of root's commands
// never change the admins at once. systemd made the socket root's alone;
// a peer of any other UID is refused all the same.
func (r *root) serve(ctx context.Context, ln *net.UnixListener) error {
	stop := context.AfterFunc(ctx, func() { _ = ln.Close() })
	defer stop()
	for {
		c, err := ln.AcceptUnix()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		r.conn(ctx, c)
	}
}

func (r *root) conn(ctx context.Context, c *net.UnixConn) {
	defer c.Close()
	if uid, ok := seqpacket.PeerUID(c); !ok || uid != rootUID {
		r.log.Warn("root's socket refused a peer", "uid", int64(uid), "credentials_read", ok)
		return
	}
	data, err := seqpacket.Read(c, rootwire.MaxMessage, time.Now().Add(rootWait))
	if err != nil {
		return
	}
	req, err := rootwire.DecodeRequest(data)
	clear(data)
	var reply rootwire.Reply
	if err != nil {
		reply = refuse("borted did not understand the request: is borte the same version as borted?")
	} else {
		ctx, cancel := context.WithTimeout(ctx, rootWait)
		reply = r.handle(ctx, req)
		cancel()
	}
	out, err := rootwire.EncodeReply(req, reply)
	if err != nil {
		r.log.Error("borted could not write its reply to root", "verb", string(req.Verb))
		out, _ = rootwire.EncodeReply(req, refuse("borted could not write its reply; see: journalctl -u borted"))
	}
	_ = seqpacket.Write(c, out, time.Now().Add(5*time.Second))
	clear(out)
}
