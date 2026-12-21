//go:build linux

package proxy

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/denyfirst/borte/internal/proxywire"
	"github.com/denyfirst/borte/internal/seqpacket"
)

func me(t *testing.T) uint32 {
	t.Helper()
	uid := os.Getuid()
	if uid == 0 {
		t.Skip("borte-proxy never admits root, so this runs as another user")
	}
	return uint32(uid) // #nosec G115 -- a Linux UID fits in uint32.
}

// listen serves a seqpacket socket for a peer of bortedUID, and returns
// its path.
func listen(t *testing.T, bortedUID uint32, f *fake) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "borted.sock")
	ln, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: path, Net: "unixpacket"})
	if err != nil {
		t.Fatal(err)
	}
	cfg := f.config(NewPlaces())
	cfg.BortedUID = bortedUID
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Go(func() {
		if err := Serve(ctx, cfg, ln); err != nil {
			t.Errorf("Serve: %v", err)
		}
	})
	t.Cleanup(func() { cancel(); wg.Wait() })
	return path
}

func dial(t *testing.T, path string) *net.UnixConn {
	t.Helper()
	c, err := net.DialUnix("unixpacket", nil, &net.UnixAddr{Name: path, Net: "unixpacket"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

// exchange sends r and reads answers until the final one or the end.
func exchange(t *testing.T, c *net.UnixConn, r proxywire.Request) ([]proxywire.Reply, error) {
	t.Helper()
	if err := seqpacket.Write(c, request(t, r), time.Now().Add(5*time.Second)); err != nil {
		return nil, err
	}
	var out []proxywire.Reply
	for {
		m, err := seqpacket.Read(c, proxywire.MaxMessage, time.Now().Add(5*time.Second))
		if err != nil {
			return out, err
		}
		a, err := proxywire.DecodeReply(r.Verb, m)
		if err != nil {
			t.Fatalf("an answer the protocol refuses: %x", m)
		}
		if out = append(out, a); a.Kind.Final() {
			return out, nil
		}
	}
}

func TestBorteProxyAnswersBortedAlone(t *testing.T) {
	uid := me(t)
	holds := proxywire.Request{Verb: proxywire.Holds}
	if got, err := exchange(t, dial(t, listen(t, uid, &fake{})), holds); err != nil || len(got) != 1 {
		t.Fatalf("borted was not answered: %+v, %v", got, err)
	}
	if got, err := exchange(t, dial(t, listen(t, uid+1, &fake{})), holds); err == nil || len(got) != 0 {
		t.Fatalf("another user was answered: %+v", got)
	}
}

func TestBorteProxyEndsAConnectionThatPassesADescriptor(t *testing.T) {
	uid := me(t)
	c := dial(t, listen(t, uid, &fake{}))
	b := request(t, proxywire.Request{Verb: proxywire.Holds})
	if _, _, err := c.WriteMsgUnix(b, unix.UnixRights(int(os.Stdin.Fd())), nil); err != nil { // #nosec G115 -- a descriptor fits in int.
		t.Fatal(err)
	}
	if _, err := seqpacket.Read(c, proxywire.MaxMessage, time.Now().Add(5*time.Second)); !errors.Is(err, io.EOF) {
		t.Errorf("a request with a descriptor was answered: %v", err)
	}
}

func TestBorteProxyHoldsOnlyAFewConnections(t *testing.T) {
	uid := me(t)
	path := listen(t, uid, &fake{})
	for range maxConns {
		dial(t, path) // nothing sent: each holds its slot until its read times out
	}
	time.Sleep(200 * time.Millisecond)
	if got, err := exchange(t, dial(t, path), proxywire.Request{Verb: proxywire.Holds}); err == nil || len(got) != 0 {
		t.Errorf("a connection over the limit was answered: %+v", got)
	}
}

func TestBorteProxyRefusesAListenerOfAnotherKind(t *testing.T) {
	f := &fake{}
	path := filepath.Join(t.TempDir(), "stream.sock")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if err := Serve(context.Background(), f.config(NewPlaces()), ln); !errors.Is(err, ErrConfig) {
		t.Errorf("a stream socket was served: %v", err)
	}
	if err := Serve(context.Background(), f.config(NewPlaces()), nil); !errors.Is(err, ErrConfig) {
		t.Errorf("no socket was served: %v", err)
	}
}
