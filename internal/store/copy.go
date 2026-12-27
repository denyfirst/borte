package store

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	bolt "go.etcd.io/bbolt"
)

// A copy is the store written out as records, for a backup ([ADR 0014]). It
// is not the database's file: that also holds what was deleted, in pages
// not used again yet. A copy holds what a transaction sees and nothing else.
//
// It is copyHead, then each bucket and its records, both in the order of
// their bytes, then an end:
//
//	'B', the name's length in one byte, the name
//	'R', the key's length in two bytes, the value's in four, key, value
//	'E'
//
// Meta's schema says which version the records are of.
//
// [ADR 0014]: https://github.com/denyfirst/borte/blob/main/docs/adr/0014-backup-and-restore.md
const copyHead = "borte store 1\n"

const (
	markBucket = 'B'
	markRecord = 'R'
	markEnd    = 'E'

	maxCopyKey   = 1 << 10
	maxCopyValue = 1 << 20
)

// ErrCopy is returned for a copy that is not as WriteCopy writes one.
var ErrCopy = errors.New("the copy of the database is damaged")

// WriteCopy writes a copy of what tx sees. keep is given every record and
// returns the value the copy holds in its place, or nil to leave the record
// out; it may not keep or change what it is given.
func WriteCopy(tx *bolt.Tx, w io.Writer, keep func(bucket, key, value []byte) ([]byte, error)) error {
	out := bufio.NewWriterSize(w, 64<<10)
	// The writer keeps its first error, and Flush returns it.
	_, _ = out.WriteString(copyHead)
	if err := tx.ForEach(func(name []byte, b *bolt.Bucket) error {
		if len(name) > 255 {
			return ErrCopy
		}
		_ = out.WriteByte(markBucket)
		_ = out.WriteByte(byte(len(name))) // #nosec G115 -- at most 255.
		_, _ = out.Write(name)
		return b.ForEach(func(k, v []byte) error {
			if v == nil { // a bucket inside the bucket: Borte has none
				return fmt.Errorf("%w: %s holds a bucket", ErrCopy, name)
			}
			v, err := keep(name, k, v)
			if err != nil || v == nil {
				return err
			}
			if len(k) > maxCopyKey || len(v) > maxCopyValue {
				return fmt.Errorf("%w: a record of %s is too large", ErrCopy, name)
			}
			head := binary.BigEndian.AppendUint16([]byte{markRecord}, uint16(len(k))) // #nosec G115 -- at most maxCopyKey.
			head = binary.BigEndian.AppendUint32(head, uint32(len(v)))                // #nosec G115 -- at most maxCopyValue.
			_, _ = out.Write(head)
			_, _ = out.Write(k)
			_, err = out.Write(v)
			return err
		})
	}); err != nil {
		return err
	}
	_ = out.WriteByte(markEnd)
	return out.Flush()
}

// ReadCopy reads a copy to its end. It gives bucket each bucket's name, and
// record each of its records. A copy whose buckets or keys are out of order
// or twice, or that anything follows, is refused.
func ReadCopy(r io.Reader, bucket func(name []byte) error, record func(bucket, key, value []byte) error) error {
	in := bufio.NewReaderSize(r, 64<<10)
	if head, err := take(in, len(copyHead)); err != nil {
		return err
	} else if string(head) != copyHead {
		return ErrCopy
	}
	var name, last []byte
	for {
		mark, err := take(in, 1)
		if err != nil {
			return err
		}
		switch {
		case mark[0] == markBucket:
			n, err := take(in, 1)
			if err != nil {
				return err
			}
			next, err := take(in, int(n[0]))
			if err != nil {
				return err
			}
			if bytes.Compare(next, name) <= 0 { // an empty name too
				return ErrCopy
			}
			name, last = next, nil
			if err := bucket(name); err != nil {
				return err
			}
		case mark[0] == markRecord && name != nil:
			head, err := take(in, 6)
			if err != nil {
				return err
			}
			k, v := int(binary.BigEndian.Uint16(head)), binary.BigEndian.Uint32(head[2:])
			if k > maxCopyKey || v > maxCopyValue {
				return ErrCopy
			}
			both, err := take(in, k+int(v))
			if err != nil {
				return err
			}
			key := both[:k:k]
			if bytes.Compare(key, last) <= 0 { // an empty key too
				return ErrCopy
			}
			last = key
			if err := record(name, key, both[k:]); err != nil {
				return err
			}
		case mark[0] == markEnd:
			if _, err := in.ReadByte(); !errors.Is(err, io.EOF) {
				if err == nil {
					err = ErrCopy
				}
				return err
			}
			return nil
		default:
			return ErrCopy
		}
	}
}

// take reads exactly n bytes. A copy that ends before them is damaged.
func take(r io.Reader, n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			err = ErrCopy
		}
		return nil, err
	}
	return b, nil
}

// FromCopy makes a new database in dir from a copy, and opens it: a copy an
// earlier version wrote is converted, as Open converts a file of its. dir is
// the user's own and holds no database yet. A copy that is damaged, or of a
// later version, leaves a file nobody should use.
func FromCopy(dir string, r io.Reader) (*Store, error) {
	if err := checkPlace(dir); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, File)
	if _, err := os.Lstat(path); !errors.Is(err, fs.ErrNotExist) {
		if err == nil {
			err = fs.ErrExist
		}
		return nil, err
	}
	// Synced once, whole, at the end: until then nobody uses it.
	db, err := bolt.Open(path, 0o600, &bolt.Options{Timeout: time.Second, NoSync: true})
	if err != nil {
		return nil, err
	}
	if err := errors.Join(fill(db, r), db.Sync(), db.Close()); err != nil {
		return nil, err
	}
	return Open(dir)
}

// batch is how many bytes of records go into one transaction, which holds
// them in memory until it ends.
const batch = 8 << 20

// fill writes a copy's buckets and records into an empty database.
func fill(db *bolt.DB, r io.Reader) error {
	tx, err := db.Begin(true)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }() // after a commit it does nothing
	n := 0
	if err := ReadCopy(r, func(name []byte) error {
		_, err := tx.CreateBucket(name)
		return err
	}, func(name, key, value []byte) error {
		if n += len(key) + len(value); n > batch {
			if err := tx.Commit(); err != nil {
				return err
			}
			next, err := db.Begin(true)
			if err != nil {
				return err
			}
			tx, n = next, 0
		}
		return tx.Bucket(name).Put(key, value)
	}); err != nil {
		return err
	}
	return tx.Commit()
}
