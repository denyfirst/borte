//go:build linux

package main

import (
	"context"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/newest"
	"github.com/denyfirst/borte/internal/store"
	"github.com/denyfirst/borte/internal/store/storetest"
	"github.com/denyfirst/borte/internal/updates"
)

// borted looks for a newer release only once an admin turned that on. Then it
// asks borte-updates by itself, keeps what that said, and asks no more that
// day, not after a restart either.
func TestBortedLooksForANewerReleaseOnceTurnedOn(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("borted refuses root")
	}
	path := filepath.Join(t.TempDir(), "updates.sock")
	ln, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: path, Net: "unixpacket"})
	if err != nil {
		t.Fatal(err)
	}
	var asked atomic.Int32
	ctx, cancel := context.WithCancel(context.Background())
	var served sync.WaitGroup
	served.Go(func() {
		if err := updates.Serve(ctx, updates.Config{BortedUID: uint32(os.Geteuid()), Log: slog.New(slog.DiscardHandler), // #nosec G115 -- a Linux UID fits in uint32.
			Ask: func(context.Context) updates.Answer {
				asked.Add(1)
				return updates.Answer{Result: updates.Found, Release: "v0.2.0"}
			}}, ln); err != nil {
			t.Errorf("borte-updates: %v", err)
		}
	})
	t.Cleanup(func() { cancel(); served.Wait() })

	dir := storetest.Dir(t)
	in := func(f func(*store.Store) error) {
		t.Helper()
		db, err := store.Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		if err := f(db); err != nil {
			t.Fatal(err)
		}
	}
	know := func() (s newest.State) {
		t.Helper()
		in(func(db *store.Store) error {
			return db.View(func(tx *bolt.Tx) (err error) { s, err = newest.Read(tx); return err })
		})
		return s
	}
	run := func(until string) {
		t.Helper()
		s := allSockets(t)
		c := startBorted(t, dir, s.files(), socketNames, s.rootPath, s.port, s.dnsPort, childMore+"=-updates "+path)
		waitFor(t, c, until)
		if until == ready {
			time.Sleep(500 * time.Millisecond) // for a look that is not to be
		}
		c.stop(t)
	}

	if run(ready); asked.Load() != 0 || know() != (newest.State{}) {
		t.Errorf("a new gate asked %d times, and knows %+v", asked.Load(), know())
	}
	in(func(db *store.Store) error {
		return db.Update(func(tx *bolt.Tx) error { _, err := newest.Turn(tx, true); return err })
	})
	run("part=updates names=v0.2.0")
	knows := know()
	if asked.Load() != 1 || !knows.Daily || knows.Named != "v0.2.0" || knows.Newest != "v0.2.0" || knows.Looked == 0 || knows.Failing != 0 {
		t.Errorf("turned on, it asked %d times, and knows %+v", asked.Load(), knows)
	}
	if run(ready); asked.Load() != 1 || know() != knows {
		t.Errorf("after a restart it asked %d times in all, and knows %+v, not %+v", asked.Load(), know(), knows)
	}
}

const ready = "borted is ready"
