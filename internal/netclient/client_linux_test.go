//go:build linux

package netclient

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/denyfirst/borte/internal/netwire"
)

// serve answers one connection's requests with answer until it ends.
func serve(t *testing.T, answer func(c *net.UnixConn, req []byte)) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "main.sock")
	ln, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: path, Net: "unixpacket"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.AcceptUnix()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				buf := make([]byte, netwire.MaxMessage)
				for {
					n, err := c.Read(buf)
					if err != nil || n == 0 {
						return
					}
					answer(c, buf[:n])
				}
			}()
		}
	}()
	return path
}

func me() uint32 { return uint32(os.Geteuid()) } // #nosec G115 -- a Linux UID fits in uint32.

// Over a real seqpacket socket: a reply is taken whole, and only from a
// socket made by the user named.
func TestClientTalksOnlyToTheSocketsMaker(t *testing.T) {
	answer := func(c *net.UnixConn, msg []byte) {
		req, err := netwire.Decode(msg)
		if err != nil {
			return
		}
		out, _ := netwire.EncodeReply(req, onePeer())
		_, _ = c.Write(out)
	}
	path := serve(t, answer)
	c := New(path, me())
	defer c.Close()
	for range 3 {
		got, err := c.Ask(context.Background(), peers)
		if err != nil || len(got.Peers) != 1 {
			t.Fatalf("%+v, %v", got, err)
		}
	}
	// The same socket, expected from another user: never spoken to.
	other := New(path, me()+1)
	defer other.Close()
	if _, err := other.Ask(context.Background(), peers); !errors.Is(err, ErrServer) {
		t.Fatalf("a socket made by someone else: %v", err)
	}
	if _, err := New(filepath.Join(t.TempDir(), "none"), me()).Ask(context.Background(), peers); err == nil {
		t.Fatal("no socket, yet an answer")
	}
}

func TestClientRefusesRepliesThatAreNotWhole(t *testing.T) {
	good := func(req []byte) []byte {
		r, _ := netwire.Decode(req)
		out, _ := netwire.EncodeReply(r, onePeer())
		return out
	}
	for name, answer := range map[string]func(c *net.UnixConn, req []byte){
		"a reply with a file descriptor": func(c *net.UnixConn, req []byte) {
			f, err := os.Open(os.DevNull)
			if err != nil {
				return
			}
			defer f.Close()
			_, _, _ = c.WriteMsgUnix(good(req), unix.UnixRights(int(f.Fd())), nil) // #nosec G115 -- a descriptor fits in int.
		},
		"a reply longer than any message": func(c *net.UnixConn, req []byte) {
			_, _ = c.Write(append(good(req), make([]byte, netwire.MaxMessage)...))
		},
		"no reply, the connection closed": func(c *net.UnixConn, _ []byte) { _ = c.Close() },
	} {
		c := New(serve(t, answer), me())
		if _, err := c.Ask(context.Background(), peers); err == nil {
			t.Errorf("%s: taken", name)
		}
		c.Close()
	}
}

// Over a real socket: the question is asked of borte-netd alone, and a
// question borte-netd does not answer opens nothing.
func TestQuestionsGoOnlyToTheSocketsMaker(t *testing.T) {
	phone := netip.MustParseAddr("10.77.0.14")
	path := serve(t, func(c *net.UnixConn, msg []byte) {
		req, err := netwire.Decode(msg)
		if err != nil || req.Verb != netwire.May || req.Addr != phone {
			return
		}
		out, _ := netwire.EncodeReply(req, netwire.Reply{Status: netwire.OK, Until: int64(req.Place)})
		_, _ = c.Write(out)
	})
	q := NewQuestions(path, me())
	defer q.Close()
	errs := make(chan error, 100)
	for i := range cap(errs) {
		go func() {
			got, err := q.May(context.Background(), phone, uint32(i+1)) // #nosec G115 -- a small count.
			if err == nil && got.Until != int64(i+1) {
				err = errors.New("another question's answer")
			}
			errs <- err
		}()
	}
	for range cap(errs) {
		if err := <-errs; err != nil {
			t.Error(err)
		}
	}
	other := NewQuestions(path, me()+1)
	defer other.Close()
	if _, err := other.May(context.Background(), phone, 5); !errors.Is(err, ErrServer) {
		t.Fatalf("a socket made by someone else: %v", err)
	}
}
