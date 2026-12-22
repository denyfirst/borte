//go:build linux

package main

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/denyfirst/borte/internal/issuer"
	"github.com/denyfirst/borte/internal/rootwire"
	"github.com/denyfirst/borte/internal/seqpacket"
)

// rootConn sends req on root's socket at path and returns the connection,
// for its replies.
func rootConn(t *testing.T, path string, req rootwire.Request) *net.UnixConn {
	t.Helper()
	c, err := net.DialUnix("unixpacket", nil, &net.UnixAddr{Name: path, Net: "unixpacket"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	msg, err := rootwire.EncodeRequest(req)
	if err != nil {
		t.Fatal(err)
	}
	if err := seqpacket.Write(c, msg, time.Now().Add(5*time.Second)); err != nil {
		t.Fatal(err)
	}
	return c
}

func readReply(t *testing.T, c *net.UnixConn, req rootwire.Request) rootwire.Reply {
	t.Helper()
	data, err := seqpacket.Read(c, rootwire.MaxMessage, time.Now().Add(10*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	r, err := rootwire.DecodeReply(req, data)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// TestRootsCertificateRequestsRunBesideItsOthers: on root's socket, an
// order tells its stages as they begin and runs beside root's requests
// about admins, one certificate request at a time. Root leaving stops the
// order, and serve ends only after it.
func TestRootsCertificateRequestsRunBesideItsOthers(t *testing.T) {
	c := newCertRoot(t)
	c.certd.block, c.certd.ended = make(chan struct{}), make(chan error, 1)
	// A stopped order takes a moment to end, as borte-certd's does while
	// it removes its record, so serve cannot end before it by chance.
	c.certd.linger = 300 * time.Millisecond
	was := rootUID
	rootUID = uint32(os.Geteuid()) // #nosec G115 -- a Linux UID fits in uint32.
	t.Cleanup(func() { rootUID = was })
	path := filepath.Join(t.TempDir(), "root.sock")
	ln, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: path, Net: "unixpacket"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error, 1)
	go func() { served <- c.serve(ctx, ln) }()

	order := rootConn(t, path, orderReq)
	if r := readReply(t, order, orderReq); !r.Staged() || r.Stage != issuer.StageRequest {
		t.Fatalf("the first reply: staged %v, %v", r.Staged(), r.Stage)
	}
	list := rootwire.Request{Verb: rootwire.AdminList}
	if r := readReply(t, rootConn(t, path, list), list); !r.OK {
		t.Fatalf("root's list waited for the order: %q", r.Why)
	}
	terms := rootwire.Request{Verb: rootwire.CertTerms}
	if r := readReply(t, rootConn(t, path, terms), terms); r.OK || !strings.HasPrefix(r.Why, "another of root's certificate commands is running") {
		t.Fatalf("a second certificate request: ok %v, %q", r.OK, r.Why)
	}
	// Root leaves: the order stops, and the next request is answered.
	_ = order.Close()
	if err := <-c.certd.ended; !errors.Is(err, context.Canceled) {
		t.Fatalf("borte-certd's order ended with %v", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		r := readReply(t, rootConn(t, path, terms), terms)
		if r.OK && r.Terms == leTerms {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("after root left: ok %v, %q", r.OK, r.Why)
		}
		time.Sleep(20 * time.Millisecond)
	}
	// Each answer comes once its request's turn is over, so the next one,
	// sent at once, is never refused for it.
	for i := range 200 {
		if r := readReply(t, rootConn(t, path, terms), terms); !r.OK {
			t.Fatalf("request %d after an answer: %q", i+1, r.Why)
		}
	}
	// An order that runs when borted stops ends first.
	// The fake is read on borted's side under its lock; the socket that
	// orders the two is not something the race detector sees.
	ended := make(chan error, 1)
	c.certd.mu.Lock()
	c.certd.ended = ended
	c.certd.mu.Unlock()
	order = rootConn(t, path, orderReq)
	if r := readReply(t, order, orderReq); r.Stage != issuer.StageRequest {
		t.Fatalf("the second order: %v, %q", r.Stage, r.Why)
	}
	cancel()
	if err := <-served; err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-ended:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("the order ended with %v", err)
		}
	default:
		t.Error("serve ended before the order")
	}
}
