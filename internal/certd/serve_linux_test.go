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

// listen serves on a seqpacket socket for a peer of bortedUID and returns
// the socket's path.
func listen(t *testing.T, bortedUID uint32, o *fakeOrders) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "certd.sock")
	ln, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: path, Net: "unixpacket"})
	if err != nil {
		t.Fatal(err)
	}
	book, err := OpenBook(newFiles())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Go(func() {
		if err := Serve(ctx, Config{BortedUID: bortedUID, Name: gate, Directory: dir, Orders: o, Book: book}, ln); err != nil {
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

func TestServeAnswersBortedAndNoOneElse(t *testing.T) {
	uid := me(t)
	o := &fakeOrders{stages: []issuer.Stage{issuer.StageRequest, issuer.StageFinish}, chain: [][]byte{{0x30, 1}}}
	got, err := exchange(t, dial(t, listen(t, uid, o)), certwire.Request{Verb: certwire.Issue, CSR: csr, Yes: yes})
	if err != nil || len(got) != 3 || got[2].Kind != certwire.KindChain {
		t.Fatalf("borted's order: %+v, %v", got, err)
	}
	other := &fakeOrders{}
	got, err = exchange(t, dial(t, listen(t, uid+1, other)), certwire.Request{Verb: certwire.State})
	if len(got) != 0 || err == nil {
		t.Errorf("another user was answered: %+v", got)
	}
	if len(other.orders)+len(other.held) != 0 {
		t.Error("another user's request reached the issuer")
	}
}

func TestServeEndsAConnectionThatPassesADescriptor(t *testing.T) {
	uid := me(t)
	c := dial(t, listen(t, uid, &fakeOrders{}))
	b, _ := certwire.Encode(certwire.Request{Verb: certwire.State})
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
	path := listen(t, uid, o)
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
	if _, err := exchange(t, dial(t, path), certwire.Request{Verb: certwire.State}); err == nil {
		t.Error("a connection over the limit was answered")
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
