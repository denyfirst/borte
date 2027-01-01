//go:build linux

package main

import (
	"context"
	"net"
	"time"

	"github.com/denyfirst/borte/internal/issuer"
	"github.com/denyfirst/borte/internal/rootwire"
	"github.com/denyfirst/borte/internal/seqpacket"
)

// rootWait bounds one of root's requests, borte-netd's answers included.
// Reading the CA's agreement and ordering a certificate take longer, and
// have bounds of their own.
const rootWait = 20 * time.Second

// rootUID is the one user root's socket admits. Only this package's tests
// change it; nothing at run time can.
var rootUID uint32

// serve answers root's socket until ctx ends: one request on each
// connection. Requests that change admins are answered one at a time, so
// two of root's commands never change them at once. Reading the CA's
// agreement and ordering the certificate run beside them, one at a time,
// and so does the copy of the store; serve returns only after they end.
// systemd made the socket root's alone; a peer of any other UID is refused
// all the same.
func (r *root) serve(ctx context.Context, ln *net.UnixListener) error {
	defer r.waitBeside()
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
	handed := false
	defer func() {
		if !handed {
			_ = c.Close()
		}
	}()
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
	switch {
	case err != nil:
		reply = refuse("borted did not understand the request: is borte the same version as borted?")
	case req.Verb == rootwire.CertTerms || req.Verb == rootwire.CertHand || req.Verb == rootwire.CertOrder:
		if handed = r.beside(&r.certBusy, func() { reply = r.certificate(ctx, c, req) }, func() {
			r.send(c, req, reply)
			_ = c.Close()
		}); handed {
			return
		}
		reply = refuse("another of root's certificate commands is running; wait for it to end")
	case req.Verb == rootwire.StoreCopy:
		// The copy follows its reply, so its turn is over once root has all
		// of it, or none.
		if handed = r.beside(&r.copyBusy, func() { r.storeCopy(ctx, c, req) }, func() { _ = c.Close() }); handed {
			return
		}
		reply = refuse("another backup is being made; wait for it to end")
	default:
		ctx, cancel := context.WithTimeout(ctx, rootWait)
		reply = r.handle(ctx, req)
		cancel()
	}
	r.send(c, req, reply)
}

// certificate runs root's request for the CA's agreement or for the records to
// write by hand, or root's order, and returns the answer to it. Root leaving, or
// saying anything more, stops it; an order tells root each stage as it begins.
func (r *root) certificate(ctx context.Context, c *net.UnixConn, req rootwire.Request) rootwire.Reply {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		_, _ = seqpacket.Read(c, 1, time.Time{})
		cancel()
	}()
	switch req.Verb {
	case rootwire.CertTerms:
		return r.terms(ctx)
	case rootwire.CertHand:
		return r.hand(ctx, req)
	}
	return r.order(ctx, req, func(s issuer.Stage) bool {
		msg, err := rootwire.EncodeReply(req, rootwire.Reply{Stage: s})
		return err == nil && seqpacket.Write(c, msg, time.Now().Add(5*time.Second)) == nil
	})
}

// send writes the reply to req.
func (r *root) send(c *net.UnixConn, req rootwire.Request, reply rootwire.Reply) {
	out, err := rootwire.EncodeReply(req, reply)
	if err != nil {
		r.log.Error("borted could not write its reply to root", "verb", string(req.Verb))
		out, _ = rootwire.EncodeReply(req, refuse("borted could not write its reply; see: journalctl -u borted"))
	}
	_ = seqpacket.Write(c, out, time.Now().Add(5*time.Second))
	clear(out)
}
