//go:build linux

package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"math"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/rootwire"
	"github.com/denyfirst/borte/internal/seqpacket"
	"github.com/denyfirst/borte/internal/store"
	"github.com/denyfirst/borte/internal/store/storetest"
)

var copyReq = rootwire.Request{Verb: rootwire.StoreCopy}

// copyRoot is a root whose store is in a directory of its own and whose
// socket is served.
func copyRoot(t *testing.T) (r *root, path string, stop func() error) {
	t.Helper()
	r, _ = newRoot(t)
	r.cfg.StateDir = storetest.Dir(t)
	db, err := store.Open(r.cfg.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	r.db, r.grants.Store = db, db
	was := rootUID
	rootUID = uint32(os.Geteuid()) // #nosec G115 -- a Linux UID fits in uint32.
	t.Cleanup(func() { rootUID = was })
	path = filepath.Join(t.TempDir(), "root.sock")
	ln, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: path, Net: "unixpacket"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error, 1)
	go func() { served <- r.serve(ctx, ln) }()
	stop = func() error {
		cancel()
		select {
		case err := <-served:
			served <- err
			return err
		case <-time.After(10 * time.Second):
			return errors.New("borted did not stop")
		}
	}
	t.Cleanup(func() { _ = stop() })
	return r, path, stop
}

// large puts n bytes in the store, in records it can keep.
func large(t *testing.T, r *root, n int) {
	t.Helper()
	if err := r.db.Update(func(tx *bolt.Tx) error {
		for i := range n >> 19 {
			if err := tx.Bucket(store.Places).Put([]byte{1, byte(i)}, bytes.Repeat([]byte{byte(i)}, 1<<19)); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// packets reads size bytes of a copy, and that nothing follows them.
func packets(t *testing.T, c *net.UnixConn, size int64) []byte {
	t.Helper()
	var out []byte
	for int64(len(out)) < size {
		p, err := seqpacket.Read(c, rootwire.MaxPacket, time.Now().Add(10*time.Second))
		if err != nil {
			t.Fatalf("after %d bytes of %d: %v", len(out), size, err)
		}
		out = append(out, p...)
	}
	if p, err := seqpacket.Read(c, rootwire.MaxPacket, time.Now().Add(10*time.Second)); !errors.Is(err, io.EOF) || int64(len(out)) != size {
		t.Fatalf("%d bytes of %d, then %d more: %v", len(out), size, len(p), err)
	}
	return out
}

func onlyTheStore(t *testing.T, r *root) {
	t.Helper()
	names, err := os.ReadDir(r.cfg.StateDir)
	if err != nil || len(names) != 1 || names[0].Name() != store.File {
		t.Errorf("borted's directory holds %v, %v", names, err)
	}
}

func TestRootsSocketGivesTheStoresCopy(t *testing.T) {
	r, path, _ := copyRoot(t)
	withSecrets(t, r)
	c := rootConn(t, path, copyReq)
	reply := readReply(t, c, copyReq)
	if !reply.OK {
		t.Fatal(reply.Why)
	}
	checkHeld(t, packets(t, c, reply.Size))
	onlyTheStore(t, r)
}

// While a copy waits for root, borted goes on: it answers root's other
// requests and takes changes, those included for which the database grows.
// A second copy waits its turn.
func TestAWaitingCopyHoldsNothingElse(t *testing.T) {
	r, path, stop := copyRoot(t)
	withSecrets(t, r)
	large(t, r, 8<<20)
	r.certBusy.Store(true) // root's certificate is on its way too
	c := rootConn(t, path, copyReq)
	reply := readReply(t, c, copyReq)
	if !reply.OK || reply.Size < 8<<20 {
		t.Fatalf("%d bytes, %q", reply.Size, reply.Why)
	}
	onlyTheStore(t, r)
	if again := readReply(t, rootConn(t, path, copyReq), copyReq); again.OK || !strings.HasPrefix(again.Why, "another backup is being made") {
		t.Errorf("a second copy: %v, %q", again.OK, again.Why)
	}
	list := rootwire.Request{Verb: rootwire.AdminList}
	if l := readReply(t, rootConn(t, path, list), list); !l.OK || len(l.Admins) != 1 {
		t.Errorf("root's list: %q", l.Why)
	}
	grown := make(chan struct{})
	go func() { large(t, r, 48<<20); close(grown) }()
	select {
	case <-grown:
	case <-time.After(20 * time.Second):
		t.Fatal("a change waited for root's copy")
	}
	// The copy is still of the moment it was made.
	if got := held(t, packets(t, c, reply.Size)); len(got["places"]) != 16 {
		t.Errorf("%d places", len(got["places"]))
	}
	if err := stop(); err != nil {
		t.Error(err)
	}
}

// Root may leave in the middle, or borted stop: the copy ends, and the
// next one is made.
func TestACopyEndsWhenEitherSideLeaves(t *testing.T) {
	r, path, stop := copyRoot(t)
	large(t, r, 8<<20)
	c := rootConn(t, path, copyReq)
	if reply := readReply(t, c, copyReq); !reply.OK {
		t.Fatal(reply.Why)
	}
	_ = c.Close()
	deadline := time.Now().Add(10 * time.Second)
	for {
		c = rootConn(t, path, copyReq)
		reply := readReply(t, c, copyReq)
		if reply.OK {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("after root left: %q", reply.Why)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err := stop(); err != nil { // with the second copy half-way
		t.Error(err)
	}
	onlyTheStore(t, r)
}

func TestACopyNeverFillsTheDisk(t *testing.T) {
	r, path, _ := copyRoot(t)
	was := free
	t.Cleanup(func() { free = was })
	size := int64(0)
	if err := r.db.View(func(tx *bolt.Tx) error { size = tx.Size(); return nil }); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		left int64
		err  error
		ok   bool
		why  string
	}{
		{size + copyRoom, nil, true, ""},
		{size + copyRoom - 1, nil, false, "too little room on the gate's disk: a backup must leave 256 MiB free"},
		{0, nil, false, "too little room on the gate's disk: a backup must leave 256 MiB free"},
		{math.MaxInt64, errors.New("no answer"), false, "borted could not copy its database; see: journalctl -u borted"},
	} {
		free = func(string) (int64, error) { return tt.left, tt.err }
		f, _, err := r.spool()
		if (err == nil) != tt.ok {
			t.Errorf("%d bytes left: %v", tt.left, err)
		}
		_ = f.Close()
		reply := readReply(t, rootConn(t, path, copyReq), copyReq)
		if reply.OK != tt.ok || reply.Why != tt.why {
			t.Errorf("%d bytes left: %v, %q", tt.left, reply.OK, reply.Why)
		}
		onlyTheStore(t, r)
		// Until the copy's turn is over it may still read free. serve alone
		// may wait on the group: a Wait beside its Go is a data race.
		for r.copyBusy.Load() {
			time.Sleep(time.Millisecond)
		}
	}
	free = was
	if left, err := free(r.cfg.StateDir); err != nil || left <= 0 {
		t.Errorf("this disk: %d bytes, %v", left, err)
	}
}
