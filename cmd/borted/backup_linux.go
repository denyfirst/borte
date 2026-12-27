//go:build linux

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"time"

	bolt "go.etcd.io/bbolt"
	"golang.org/x/sys/unix"

	"github.com/denyfirst/borte/internal/rootwire"
	"github.com/denyfirst/borte/internal/seqpacket"
	"github.com/denyfirst/borte/internal/store"
)

const (
	// copyRoom is what a copy of the store leaves free on the disk: a full
	// one would take no change and no sign-in.
	copyRoom = 256 << 20
	// packetWait bounds each packet of a copy, so a root's terminal that was
	// put to sleep does not hold it for ever.
	packetWait = 30 * time.Second
)

// free says how many bytes borted may still write in dir. Only this
// package's tests change it.
var free = func(dir string) (int64, error) {
	var st unix.Statfs_t
	if err := unix.Statfs(dir, &st); err != nil {
		return 0, err
	}
	if st.Bavail > math.MaxInt64/uint64(st.Bsize) { // #nosec G115 -- a block's size is a few thousand bytes.
		return math.MaxInt64, nil
	}
	return int64(st.Bavail) * st.Bsize, nil // #nosec G115 -- bounded just above.
}

// errRoom is returned when a copy would fill the disk.
var errRoom = errors.New("too little room on the gate's disk")

// spool writes the store's copy to a file in borted's own directory that no
// name leads to, and returns it at its beginning. One read transaction sees
// the whole store at one moment, and it ends here, before root is given
// anything: a slow root's terminal never holds the database.
func (r *root) spool() (f *os.File, size int64, err error) {
	if f, err = os.CreateTemp(r.cfg.StateDir, ".copy-*"); err != nil {
		return nil, 0, err
	}
	defer func() {
		if err != nil {
			_ = f.Close()
		}
	}()
	// Before a byte is written: a crash leaves at most an empty file.
	if err = os.Remove(f.Name()); err != nil {
		return nil, 0, err
	}
	if err = r.db.View(func(tx *bolt.Tx) error {
		left, err := free(r.cfg.StateDir)
		if err != nil {
			return err
		}
		if left-tx.Size() < copyRoom {
			return errRoom
		}
		return store.WriteCopy(tx, f, kept)
	}); err != nil {
		return nil, 0, err
	}
	if size, err = f.Seek(0, io.SeekCurrent); err == nil {
		_, err = f.Seek(0, io.SeekStart)
	}
	return f, size, err
}

// storeCopy answers root's request for the store's copy: how large it is,
// then its bytes. borted ending, or root leaving, stops it.
func (r *root) storeCopy(ctx context.Context, c *net.UnixConn, req rootwire.Request) {
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	f, size, err := r.spool()
	if err != nil {
		r.log.Error("the store was not copied for a backup", "why", err.Error())
		why := "borted could not copy its database; see: journalctl -u borted"
		if errors.Is(err, errRoom) {
			why = fmt.Sprintf("%v: a backup must leave %d MiB free", errRoom, copyRoom>>20)
		}
		r.send(c, req, refuse(why))
		return
	}
	defer f.Close()
	r.send(c, req, rootwire.Reply{OK: true, Size: size})
	buf := make([]byte, rootwire.MaxPacket)
	defer clear(buf)
	for {
		n, err := io.ReadFull(f, buf)
		if n > 0 {
			if err := seqpacket.Write(c, buf[:n], time.Now().Add(packetWait)); err != nil {
				r.log.Warn("root did not take the whole copy of the store", "why", err.Error())
				return
			}
		}
		if err != nil {
			if !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
				r.log.Error("the store's copy could not be read back", "why", err.Error())
			}
			return
		}
	}
}
