//go:build linux

package lookup

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// listen serves on a seqpacket socket for a peer of bortedUID, asking r,
// and returns the socket's path.
func listen(t *testing.T, bortedUID uint32, r *resolver) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "lookup.sock")
	ln, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: path, Net: "unixpacket"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Go(func() {
		if err := Serve(ctx, Config{BortedUID: bortedUID, Upstreams: []netip.AddrPort{r.addr()}, Log: discard()}, ln); err != nil {
			t.Errorf("Serve: %v", err)
		}
	})
	t.Cleanup(func() { cancel(); wg.Wait() })
	return path
}

func me(t *testing.T) uint32 {
	t.Helper()
	uid := os.Getuid()
	if uid == 0 {
		t.Skip("borte-lookup never admits root, so this runs as another user")
	}
	return uint32(uid) // #nosec G115 -- a Linux UID fits in uint32.
}

func TestServeAnswersBortedOverUDPAndTCP(t *testing.T) {
	uid := me(t)
	r := newResolver(t, func(m []byte) [][]byte { return [][]byte{answer(t, m, nil)} })
	c := NewClient(listen(t, uid, r), uid)
	q, msg := packed(t, 0x3333, "Example.org.", true)
	for _, tcp := range []bool{false, true} {
		out, err := c.Look(context.Background(), tcp, msg)
		if err != nil {
			t.Fatalf("over TCP %v: %v", tcp, err)
		}
		if !q.Answers(0x3333, out) {
			t.Errorf("over TCP %v: %x is not the answer", tcp, out)
		}
	}
	if r.count() != 2 {
		t.Errorf("the resolver was asked %d times", r.count())
	}
}

func TestServeAdmitsOnlyBortedsUser(t *testing.T) {
	uid := me(t)
	r := newResolver(t, func(m []byte) [][]byte { return [][]byte{answer(t, m, nil)} })
	c := NewClient(listen(t, uid+1, r), uid)
	_, msg := packed(t, 1, "example.org.", false)
	if _, err := c.Look(context.Background(), false, msg); err == nil {
		t.Error("another user's query was answered")
	}
	if r.count() != 0 {
		t.Error("another user's query reached the resolver")
	}
}

func TestClientSpeaksOnlyToASocketTheExpectedUserMade(t *testing.T) {
	uid := me(t)
	r := newResolver(t, func(m []byte) [][]byte { return [][]byte{answer(t, m, nil)} })
	c := NewClient(listen(t, uid, r), uid+1)
	_, msg := packed(t, 1, "example.org.", false)
	if _, err := c.Look(context.Background(), false, msg); !errors.Is(err, ErrServer) {
		t.Errorf("spoke to a socket another user made: %v", err)
	}
	if r.count() != 0 {
		t.Error("the query reached the resolver")
	}
	if _, err := NewClient(filepath.Join(t.TempDir(), "none"), 0).Look(context.Background(), false, msg); err == nil {
		t.Error("a missing socket answered")
	}
	if _, err := c.Look(context.Background(), false, make([]byte, maxQuery+1)); !errors.Is(err, ErrRequest) {
		t.Errorf("a query over the limit: %v", err)
	}
}

func TestServeRefusesWhatIsNotOneWholeRequest(t *testing.T) {
	uid := me(t)
	r := newResolver(t, func(m []byte) [][]byte { return [][]byte{answer(t, m, nil)} })
	path := listen(t, uid, r)
	_, msg := packed(t, 1, "example.org.", false)
	good := append([]byte{overUDP}, msg...)
	f, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	for why, send := range map[string]func(*net.UnixConn) error{
		"a request with a descriptor": func(c *net.UnixConn) error {
			_, _, err := c.WriteMsgUnix(good, unix.UnixRights(int(f.Fd())), nil)
			return err
		},
		"a request over the limit": func(c *net.UnixConn) error {
			_, err := c.Write(append(good, make([]byte, maxRequest)...))
			return err
		},
		"a malformed request": func(c *net.UnixConn) error {
			_, err := c.Write(good[:10])
			return err
		},
		"nothing at all": func(*net.UnixConn) error { return nil },
	} {
		c, err := net.DialUnix("unixpacket", nil, &net.UnixAddr{Name: path, Net: "unixpacket"})
		if err != nil {
			t.Fatal(err)
		}
		if err := send(c); err != nil {
			t.Fatalf("%s: %v", why, err)
		}
		_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
		buf := make([]byte, maxReply)
		if n, err := c.Read(buf); n != 0 || err == nil {
			t.Errorf("%s: got %d bytes back, %v", why, n, err)
		}
		_ = c.Close()
	}
	if r.count() != 0 {
		t.Error("a refused request reached the resolver")
	}
}

func TestServeRefusesAConfigurationOrSocketItCannotServe(t *testing.T) {
	r := newResolver(t, func(m []byte) [][]byte { return nil })
	good := Config{BortedUID: 991, Upstreams: []netip.AddrPort{r.addr()}}
	if err := Serve(context.Background(), Config{BortedUID: 0, Upstreams: good.Upstreams}, nil); !errors.Is(err, ErrConfig) {
		t.Errorf("root as the peer: %v", err)
	}
	if err := Serve(context.Background(), good, nil); !errors.Is(err, ErrConfig) {
		t.Errorf("no listener: %v", err)
	}
	stream, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(t.TempDir(), "s"), Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	if err := Serve(context.Background(), good, stream); !errors.Is(err, ErrConfig) {
		t.Errorf("a stream socket: %v", err)
	}
}

func TestServeLimitsTheConnectionsItHolds(t *testing.T) {
	uid := me(t)
	r := newResolver(t, func(m []byte) [][]byte { return [][]byte{answer(t, m, nil)} })
	path := listen(t, uid, r)
	dial := func() *net.UnixConn {
		c, err := net.DialUnix("unixpacket", nil, &net.UnixAddr{Name: path, Net: "unixpacket"})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		return c
	}
	for range maxConns {
		dial() // each sends nothing and is held until readTimeout
	}
	over := dial()
	_ = over.SetReadDeadline(time.Now().Add(readTimeout / 2))
	if _, err := over.Read(make([]byte, 8)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("a connection over the limit was held: %v", err)
	}
}
