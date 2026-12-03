// Package store is borted's one database: a bbolt file in borted's own 0700
// directory ([ADR 0007]).
//
// The file names its schema version. A file of another version, or one
// holding a bucket this version does not know, is refused rather than read
// in part, as borte-netd refuses a state file it does not understand. Every
// change happens in one transaction, so the audit record of a change is
// written with the change or not at all.
//
// [ADR 0007]: https://github.com/denyfirst/borte/blob/main/docs/adr/0007-admin-pages-and-sign-in.md
package store

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"time"

	bolt "go.etcd.io/bbolt"
)

// File is the database's name inside borted's directory.
const File = "borted.db"

// SchemaVersion is the layout this code reads and writes.
const SchemaVersion = 1

// Buckets this version keeps. Meta holds the schema version and the audit
// log's head; Audit holds the log itself; Admins holds the admins,
// Places the places, People the people, Groups the groups, Devices the
// devices borte-netd holds and Grants what borte-netd last took for each.
var (
	Meta    = []byte("meta")
	Audit   = []byte("audit")
	Admins  = []byte("admins")
	Places  = []byte("places")
	People  = []byte("people")
	Groups  = []byte("groups")
	Devices = []byte("devices")
	Grants  = []byte("grants")
)

var known = [][]byte{Meta, Audit, Admins, Places, People, Groups, Devices, Grants}

var keySchema = []byte("schema")

// ErrSchema is returned for a file this version does not understand.
var ErrSchema = errors.New("the database is of another version or holds what this version does not know")

// Store is the open database.
type Store struct{ db *bolt.DB }

// Open opens the database in dir, creating it if it is not there. The
// directory must be borted's alone and the file borted's with mode 0600;
// another process holding the file makes Open give up after a second.
func Open(dir string) (*Store, error) {
	if err := checkPlace(dir); err != nil {
		return nil, err
	}
	db, err := bolt.Open(filepath.Join(dir, File), 0o600, &bolt.Options{Timeout: time.Second})
	if err != nil {
		return nil, err
	}
	if err := db.Update(prepare); err != nil {
		_ = db.Close()
		return nil, err
	}
	return &Store{db: db}, nil
}

// prepare writes a new file's schema, or checks an existing one's.
func prepare(tx *bolt.Tx) error {
	var names [][]byte
	if err := tx.ForEach(func(name []byte, _ *bolt.Bucket) error {
		names = append(names, slices.Clone(name))
		return nil
	}); err != nil {
		return err
	}
	if len(names) == 0 {
		for _, b := range known {
			if _, err := tx.CreateBucket(b); err != nil {
				return err
			}
		}
		return tx.Bucket(Meta).Put(keySchema, binary.BigEndian.AppendUint32(nil, SchemaVersion))
	}
	for _, n := range names {
		if !slices.ContainsFunc(known, func(k []byte) bool { return bytes.Equal(k, n) }) {
			return fmt.Errorf("%w: a bucket named %q", ErrSchema, n)
		}
	}
	for _, k := range known {
		if tx.Bucket(k) == nil {
			return fmt.Errorf("%w: no %s bucket", ErrSchema, k)
		}
	}
	v := tx.Bucket(Meta).Get(keySchema)
	if len(v) != 4 || binary.BigEndian.Uint32(v) != SchemaVersion {
		return fmt.Errorf("%w: schema %x", ErrSchema, v)
	}
	return nil
}

// Update runs fn in one read-write transaction: all of it lands, or none.
func (s *Store) Update(fn func(*bolt.Tx) error) error { return s.db.Update(fn) }

// View runs fn in one read-only transaction.
func (s *Store) View(fn func(*bolt.Tx) error) error { return s.db.View(fn) }

// Close closes the file.
func (s *Store) Close() error { return s.db.Close() }
