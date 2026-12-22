package store

import (
	"encoding/binary"
	"errors"
	"path/filepath"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/store/storetest"
)

// A new file gets the schema and its buckets; the same file opens again.
func TestOpenWritesTheSchemaAndOpensItAgain(t *testing.T) {
	dir := storetest.Dir(t)
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *bolt.Tx) error { return tx.Bucket(Audit).Put([]byte("k"), []byte("v")) }); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(dir)
	if err != nil {
		t.Fatalf("opening again: %v", err)
	}
	defer s.Close()
	_ = s.View(func(tx *bolt.Tx) error {
		if v := tx.Bucket(Meta).Get(keySchema); binary.BigEndian.Uint32(v) != SchemaVersion {
			t.Errorf("schema %x", v)
		}
		if string(tx.Bucket(Audit).Get([]byte("k"))) != "v" {
			t.Error("a write did not last")
		}
		return nil
	})
}

// A file this version does not understand is refused, not read in part.
func TestOpenRefusesAFileOfAnotherShape(t *testing.T) {
	for name, shape := range map[string]func(*bolt.Tx) error{
		"a newer schema": func(tx *bolt.Tx) error {
			return tx.Bucket(Meta).Put(keySchema, binary.BigEndian.AppendUint32(nil, SchemaVersion+1))
		},
		"schema 0": func(tx *bolt.Tx) error {
			return tx.Bucket(Meta).Put(keySchema, binary.BigEndian.AppendUint32(nil, 0))
		},
		"a schema of the wrong length": func(tx *bolt.Tx) error { return tx.Bucket(Meta).Put(keySchema, []byte{1}) },
		"no schema":                    func(tx *bolt.Tx) error { return tx.Bucket(Meta).Delete(keySchema) },
		"an unknown bucket": func(tx *bolt.Tx) error {
			_, err := tx.CreateBucket([]byte("from-a-later-version"))
			return err
		},
		"no audit bucket":    func(tx *bolt.Tx) error { return tx.DeleteBucket(Audit) },
		"no admins bucket":   func(tx *bolt.Tx) error { return tx.DeleteBucket(Admins) },
		"no places bucket":   func(tx *bolt.Tx) error { return tx.DeleteBucket(Places) },
		"no people bucket":   func(tx *bolt.Tx) error { return tx.DeleteBucket(People) },
		"no groups bucket":   func(tx *bolt.Tx) error { return tx.DeleteBucket(Groups) },
		"no devices bucket":  func(tx *bolt.Tx) error { return tx.DeleteBucket(Devices) },
		"no grants bucket":   func(tx *bolt.Tx) error { return tx.DeleteBucket(Grants) },
		"no codes bucket":    func(tx *bolt.Tx) error { return tx.DeleteBucket(Codes) },
		"no passkeys bucket": func(tx *bolt.Tx) error { return tx.DeleteBucket(Passkeys) },
		"no passkey handles bucket": func(tx *bolt.Tx) error {
			return tx.DeleteBucket(PasskeyHandles)
		},
		"no backends bucket": func(tx *bolt.Tx) error { return tx.DeleteBucket(Backends) },
		"a backends bucket in a version 5 file": func(tx *bolt.Tx) error {
			return tx.Bucket(Meta).Put(keySchema, binary.BigEndian.AppendUint32(nil, 5))
		},
		"a codes bucket in a version 2 file": func(tx *bolt.Tx) error {
			if err := errors.Join(tx.DeleteBucket(Passkeys), tx.DeleteBucket(PasskeyHandles), tx.DeleteBucket(Backends)); err != nil {
				return err
			}
			return tx.Bucket(Meta).Put(keySchema, binary.BigEndian.AppendUint32(nil, 2))
		},
		"passkey buckets in a version 3 file": func(tx *bolt.Tx) error {
			if err := tx.DeleteBucket(Backends); err != nil {
				return err
			}
			return tx.Bucket(Meta).Put(keySchema, binary.BigEndian.AppendUint32(nil, 3))
		},
		"a passkeys bucket alone in a version 3 file": func(tx *bolt.Tx) error {
			if err := errors.Join(tx.DeleteBucket(PasskeyHandles), tx.DeleteBucket(Backends)); err != nil {
				return err
			}
			return tx.Bucket(Meta).Put(keySchema, binary.BigEndian.AppendUint32(nil, 3))
		},
		"no meta bucket": func(tx *bolt.Tx) error { return tx.DeleteBucket(Meta) },
	} {
		dir := storetest.Dir(t)
		s, err := Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Update(shape); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		_ = s.Close()
		if s, err := Open(dir); !errors.Is(err, ErrSchema) {
			if s != nil {
				_ = s.Close()
			}
			t.Errorf("%s: opened, %v", name, err)
		}
	}
	// Someone else's bbolt file, with buckets of its own.
	dir := storetest.Dir(t)
	db, err := bolt.Open(filepath.Join(dir, File), 0o600, nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = db.Update(func(tx *bolt.Tx) error { _, err := tx.CreateBucket([]byte("other")); return err })
	_ = db.Close()
	if _, err := Open(dir); !errors.Is(err, ErrSchema) {
		t.Errorf("another program's file: %v", err)
	}
}

// A second borted does not wait forever for the first one's file.
func TestOpenGivesUpOnAFileAnotherProcessHolds(t *testing.T) {
	dir := storetest.Dir(t)
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	start := time.Now()
	if s2, err := Open(dir); err == nil {
		_ = s2.Close()
		t.Fatal("a second Open got the file")
	}
	if took := time.Since(start); took > 5*time.Second {
		t.Fatalf("the second Open waited %v", took)
	}
}

// Whoever keeps something as the store says hears of every change that
// landed, and of no other.
func TestChangedClosesOnceAnUpdateLands(t *testing.T) {
	s, err := Open(storetest.Dir(t))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	closed := func(c <-chan struct{}) bool {
		select {
		case <-c:
			return true
		default:
			return false
		}
	}
	first := s.Changed()
	failed := errors.New("the change was refused")
	if err := s.Update(func(*bolt.Tx) error { return failed }); !errors.Is(err, failed) {
		t.Fatal(err)
	}
	if err := s.View(func(*bolt.Tx) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if closed(first) || closed(s.Changed()) {
		t.Error("a read or a change that failed was told as one that landed")
	}
	put := func() {
		t.Helper()
		if err := s.Update(func(tx *bolt.Tx) error {
			if closed(first) {
				t.Error("a change was told before it landed")
			}
			return tx.Bucket(Meta).Put([]byte("test"), []byte("x"))
		}); err != nil {
			t.Fatal(err)
		}
	}
	put()
	second := s.Changed()
	if !closed(first) || closed(second) {
		t.Errorf("after a change: told %v, and of the next one already %v", closed(first), closed(second))
	}
	first = second
	put()
	if !closed(second) {
		t.Error("the next change was not told")
	}
}
