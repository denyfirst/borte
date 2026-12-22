// Package store is borted's one database: a bbolt file in borted's own 0700
// directory ([ADR 0007]).
//
// The file names its schema version. A file of an earlier version is
// converted, whole, in the transaction that opens it, or not at all. A file
// of a later or unknown version, or one holding a bucket this version does
// not know, is refused rather than read in part, as borte-netd refuses a
// state file it does not understand. Every change happens in one
// transaction, so the audit record of a change is written with the change
// or not at all.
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
	"sync"
	"time"

	bolt "go.etcd.io/bbolt"
)

// File is the database's name inside borted's directory.
const File = "borted.db"

// SchemaVersion is the layout this code reads and writes. Version 2 gave
// each group a window and the places it keeps always open, version 3 each
// person a code ([ADR 0010]), version 4 people and admins their passkeys
// ([ADR 0011]), version 5 each place its icon, and version 6 places that
// Borte opens ([ADR 0006]).
//
// [ADR 0006]: https://github.com/denyfirst/borte/blob/main/docs/adr/0006-web-places.md
// [ADR 0010]: https://github.com/denyfirst/borte/blob/main/docs/adr/0010-unlocking.md
// [ADR 0011]: https://github.com/denyfirst/borte/blob/main/docs/adr/0011-passkeys.md
const SchemaVersion = 6

// Buckets this version keeps. Meta holds the schema version and the audit
// log's head; Audit holds the log itself; Admins holds the admins,
// Places the places, People the people, Groups the groups, Devices the
// devices borte-netd holds, Grants what borte-netd last took for each,
// Codes each person's code, Passkeys every passkey's public key under its
// owner, PasskeyHandles each owner's handle, and Backends the web places'
// apps borte-netd may let borte-proxy reach, each under its place.
var (
	Meta           = []byte("meta")
	Audit          = []byte("audit")
	Admins         = []byte("admins")
	Places         = []byte("places")
	People         = []byte("people")
	Groups         = []byte("groups")
	Devices        = []byte("devices")
	Grants         = []byte("grants")
	Codes          = []byte("codes")
	Passkeys       = []byte("passkeys")
	PasskeyHandles = []byte("passkey_handles")
	Backends       = []byte("backends")
)

var known = [][]byte{Meta, Audit, Admins, Places, People, Groups, Devices, Grants, Codes, Passkeys, PasskeyHandles, Backends}

// added names the buckets a later version brought, and that version: a
// file of an earlier version has none of them, and its conversion makes
// them.
var added = map[string]uint32{"codes": 3, "passkeys": 4, "passkey_handles": 4, "backends": 6}

// since is the version that brought bucket b.
func since(b []byte) uint32 {
	if v, ok := added[string(b)]; ok {
		return v
	}
	return 1
}

var keySchema = []byte("schema")

// ErrSchema is returned for a file this version does not understand.
var ErrSchema = errors.New("the database is of another version or holds what this version does not know")

// Store is the open database.
type Store struct {
	db   *bolt.DB
	from uint32

	mu      sync.Mutex
	changed chan struct{} // closed once an Update lands, then made anew
}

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
	var from uint32
	if err := db.Update(func(tx *bolt.Tx) (err error) { from, err = prepare(tx); return err }); err != nil {
		_ = db.Close()
		return nil, err
	}
	return &Store{db: db, from: from, changed: make(chan struct{})}, nil
}

// prepare writes a new file's schema, or checks an existing one's and
// converts it to this version. It returns the version the file had.
func prepare(tx *bolt.Tx) (uint32, error) {
	var names [][]byte
	if err := tx.ForEach(func(name []byte, _ *bolt.Bucket) error {
		names = append(names, slices.Clone(name))
		return nil
	}); err != nil {
		return 0, err
	}
	if len(names) == 0 {
		for _, b := range known {
			if _, err := tx.CreateBucket(b); err != nil {
				return 0, err
			}
		}
		return SchemaVersion, tx.Bucket(Meta).Put(keySchema, binary.BigEndian.AppendUint32(nil, SchemaVersion))
	}
	for _, n := range names {
		if !slices.ContainsFunc(known, func(k []byte) bool { return bytes.Equal(k, n) }) {
			return 0, fmt.Errorf("%w: a bucket named %q", ErrSchema, n)
		}
	}
	if tx.Bucket(Meta) == nil {
		return 0, fmt.Errorf("%w: no %s bucket", ErrSchema, Meta)
	}
	v := tx.Bucket(Meta).Get(keySchema)
	if len(v) != 4 || binary.BigEndian.Uint32(v) > SchemaVersion {
		return 0, fmt.Errorf("%w: schema %x", ErrSchema, v)
	}
	from := binary.BigEndian.Uint32(v)
	// Exactly the buckets of the file's own version: a bucket a later
	// version brought is not the earlier version's to hold.
	for _, k := range known {
		if has, want := tx.Bucket(k) != nil, since(k) <= from; has && !want {
			return 0, fmt.Errorf("%w: a %s bucket in a version %d file", ErrSchema, k, from)
		} else if want && !has {
			return 0, fmt.Errorf("%w: no %s bucket", ErrSchema, k)
		}
	}
	for at := from; at < SchemaVersion; at++ {
		convert, ok := conversions[at]
		if !ok {
			return 0, fmt.Errorf("%w: no way from schema %d", ErrSchema, at)
		}
		if err := convert(tx); err != nil {
			return 0, fmt.Errorf("%w: converting schema %d: %w", ErrSchema, at, err)
		}
	}
	if from != SchemaVersion {
		return from, tx.Bucket(Meta).Put(keySchema, binary.BigEndian.AppendUint32(nil, SchemaVersion))
	}
	return from, nil
}

// Update runs fn in one read-write transaction: all of it lands, or none.
func (s *Store) Update(fn func(*bolt.Tx) error) error {
	if err := s.db.Update(fn); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	close(s.changed)
	s.changed = make(chan struct{})
	return nil
}

// Changed returns a channel that closes once another Update has landed.
// Whoever keeps something as the store says takes it before reading, so no
// change is missed.
func (s *Store) Changed() <-chan struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.changed
}

// View runs fn in one read-only transaction.
func (s *Store) View(fn func(*bolt.Tx) error) error { return s.db.View(fn) }

// From is the version the file had when Open found it: SchemaVersion
// unless Open converted it, or made it.
func (s *Store) From() uint32 { return s.from }

// Close closes the file.
func (s *Store) Close() error { return s.db.Close() }
