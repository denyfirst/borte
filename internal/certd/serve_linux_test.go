//go:build linux

package certd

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

	"github.com/denyfirst/borte/internal/certwire"
	"github.com/denyfirst/borte/internal/issuer"
	"github.com/denyfirst/borte/internal/seqpacket"
)

func me(t *testing.T) uint32 {
	t.Helper()
	uid := os.Getuid()
	if uid == 0 {
		t.Skip("borte-certd never admits root, so this runs as another user")
	}
	return uint32(uid) // #nosec G115 -- a Linux UID fits in uint32.
}

// listen serves on two seqpacket sockets, one for a peer of bortedUID and
// one for a peer of proxyUID, and returns the sockets' paths.
func listen(t *testing.T, bortedUID, proxyUID uint32, o *fakeOrders) (borted, proxy string) {
	t.Helper()
	at := t.TempDir()
	open := func(name string) (*net.UnixListener, string) {
		path := filepath.Join(at, name)
		ln, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: path, Net: "unixpacket"})
		if err != nil {
			t.Fatal(err)
		}
		return ln, path
	}
	lnBorted, borted := open("certd.sock")
	lnProxy, proxy := open("places.sock")
	book, err := OpenBook(newFiles())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Go(func() {
		cfg := Config{BortedUID: bortedUID, ProxyUID: proxyUID, Name: gate, Directory: dir, Orders: o, Book: book}
		if err := Serve(ctx, cfg, lnBorted, lnProxy); err != nil {
			t.Errorf("Serve: %v", err)
		}
	})
	t.Cleanup(func() { cancel(); wg.Wait() })
	return borted, proxy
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
func exchange(t *testing.T, c *net.UnixConn, r certwire.Request) ([]certwire.Reply, error) {
	t.Helper()
	b, err := certwire.Encode(r)
	if err != nil {
		t.Fatal(err)
	}
	if err := seqpacket.Write(c, b, time.Now().Add(5*time.Second)); err != nil {
		return nil, err
	}
	var out []certwire.Reply
	for {
		m, err := seqpacket.Read(c, certwire.MaxMessage, time.Now().Add(5*time.Second))
		if err != nil {
			return out, err
		}
		a, err := certwire.DecodeReply(r.Verb, m)
		if err != nil {
			t.Fatalf("an answer the protocol refuses: %x", m)
		}
		if out = append(out, a); a.Kind.Final() {
			return out, nil
		}
	}
}

// TestServeAnswersEachUserOnItsOwnSocketAlone: borted orders the pages'
// certificate on its socket and borte-proxy the web places' on its own;
// either on the other's, or anyone else on either, is not answered.
func TestServeAnswersEachUserOnItsOwnSocketAlone(t *testing.T) {
	uid := me(t)
	order := certwire.Request{Verb: certwire.Issue, CSR: csr, Yes: yes}
	state := certwire.Request{Verb: certwire.State, Which: issuer.Pages}
	for what, c := range map[string]struct {
		borted, proxy uint32
		which         issuer.Which // the certificate this test's user may order
	}{
		"borted":      {uid, uid + 1, issuer.Pages},
		"borte-proxy": {uid + 1, uid, issuer.Places},
		"anyone else": {uid + 1, uid + 2, 0},
	} {
		o := &fakeOrders{stages: []issuer.Stage{issuer.StageRequest, issuer.StageFinish}, chain: [][]byte{{0x30, 1}}}
		borted, proxy := listen(t, c.borted, c.proxy, o)
		for which, path := range map[issuer.Which]string{issuer.Pages: borted, issuer.Places: proxy} {
			got, err := exchange(t, dial(t, path), order)
			if c.which != which {
				if len(got) != 0 || err == nil {
					t.Errorf("%s was answered on the socket for %v: %+v", what, which, got)
				}
				if got, err := exchange(t, dial(t, path), state); len(got) != 0 || err == nil {
					t.Errorf("%s was told the state on the socket for %v: %+v", what, which, got)
				}
				continue
			}
			if err != nil || len(got) != 3 || got[2].Kind != certwire.KindChain {
				t.Errorf("%s's order: %+v, %v", what, got, err)
			}
		}
		o.mu.Lock()
		if c.which == 0 && len(o.orders) != 0 || c.which != 0 && (len(o.orders) != 1 || o.orders[0].Which != c.which) {
			t.Errorf("%s: the issuer was asked %+v", what, o.orders)
		}
		o.mu.Unlock()
	}
}

func TestServeEndsAConnectionThatPassesADescriptor(t *testing.T) {
	uid := me(t)
	path, _ := listen(t, uid, uid+1, &fakeOrders{})
	c := dial(t, path)
	b, _ := certwire.Encode(certwire.Request{Verb: certwire.State, Which: issuer.Pages})
	if _, _, err := c.WriteMsgUnix(b, unix.UnixRights(int(os.Stdin.Fd())), nil); err != nil { // #nosec G115 -- a descriptor fits in int.
		t.Fatal(err)
	}
	if _, err := seqpacket.Read(c, certwire.MaxMessage, time.Now().Add(5*time.Second)); !errors.Is(err, io.EOF) {
		t.Errorf("a request with a descriptor was answered: %v", err)
	}
}

func TestServeHoldsOnlyAFewConnections(t *testing.T) {
	uid := me(t)
	o := &fakeOrders{wait: true, stages: []issuer.Stage{issuer.StageRequest}}
	path, _ := listen(t, uid, uid+1, o)
	// One order waits; the others hold their slots with nothing sent.
	first := dial(t, path)
	b, _ := certwire.Encode(certwire.Request{Verb: certwire.Issue, CSR: csr, Yes: yes})
	if err := seqpacket.Write(first, b, time.Now().Add(5*time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := seqpacket.Read(first, certwire.MaxMessage, time.Now().Add(5*time.Second)); err != nil {
		t.Fatalf("the order's first stage: %v", err)
	}
	for range maxConns - 1 {
		dial(t, path)
	}
	time.Sleep(200 * time.Millisecond)
	if _, err := exchange(t, dial(t, path), certwire.Request{Verb: certwire.State, Which: issuer.Pages}); err == nil {
		t.Error("a connection over the limit was answered")
	}
}

// TestServeHoldsFewerConnectionsOfBorteProxys: borte-proxy's connections
// take none of borted's, and it may hold only two.
func TestServeHoldsFewerConnectionsOfBorteProxys(t *testing.T) {
	uid := me(t)
	_, path := listen(t, uid+1, uid, &fakeOrders{})
	for range maxProxyConns {
		dial(t, path) // nothing sent
	}
	time.Sleep(200 * time.Millisecond)
	if got, err := exchange(t, dial(t, path), certwire.Request{Verb: certwire.Issue, CSR: csr, Yes: yes}); err == nil || len(got) != 0 {
		t.Errorf("a connection over the limit was answered: %+v", got)
	}
}

// TestServeEndsWhenEitherSocketFails: borte-certd never runs on with one
// socket closed under it; it ends, and systemd starts it again.
func TestServeEndsWhenEitherSocketFails(t *testing.T) {
	uid := me(t)
	for n := range 2 {
		var lns [2]*net.UnixListener
		for i := range lns {
			var err error
			if lns[i], err = net.ListenUnix("unixpacket", &net.UnixAddr{Name: filepath.Join(t.TempDir(), "s.sock"), Net: "unixpacket"}); err != nil {
				t.Fatal(err)
			}
			defer lns[i].Close()
		}
		book, err := OpenBook(newFiles())
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() {
			done <- Serve(context.Background(), Config{BortedUID: uid, ProxyUID: uid + 1, Name: gate, Directory: dir, Orders: &fakeOrders{}, Book: book}, lns[0], lns[1])
		}()
		_ = lns[n].Close()
		select {
		case err := <-done:
			if err == nil {
				t.Errorf("socket %d failed: Serve ended with no error", n)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("socket %d failed: Serve runs on", n)
		}
	}
}

func TestDirKeepsTheFilesToBorteCertdAlone(t *testing.T) {
	uid := me(t)
	path := t.TempDir()
	if err := os.Chmod(path, 0o700); err != nil {
		t.Fatal(err)
	}
	d := Dir{Path: path, Owner: uid}
	key, err := AccountKey(d)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Join(path, KeyFile))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("the key file: %v, %v", info.Mode(), err)
	}
	if again, err := AccountKey(d); err != nil || !again.Equal(key) {
		t.Fatalf("read back: %v", err)
	}
	if err := os.Chmod(filepath.Join(path, KeyFile), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := AccountKey(d); err == nil {
		t.Error("a key others can read was taken")
	}
	if err := os.Chmod(path, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := (Journal{Files: d}).Save(nil); err == nil {
		t.Error("a journal was written into a directory others can read")
	}
}
