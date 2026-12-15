package passkey

import (
	"bytes"
	"cmp"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/store"
)

// Errors from the store.
var (
	ErrNotFound = errors.New("no such passkey")
	ErrFull     = errors.New("the owner has as many passkeys as Borte keeps")
	ErrTaken    = errors.New("that passkey is kept already")
	ErrName     = errors.New("not a passkey's name")
	ErrOwner    = errors.New("no such person or admin")
	ErrRecord   = errors.New("a passkey record is damaged")
)

// Owner is whose passkeys they are: a person's or an admin's, by ID. One
// person's passkeys never stand in for another's, nor a person's for an
// admin's.
type Owner struct {
	kind byte
	id   string
}

const (
	ownerPerson = 'p'
	ownerAdmin  = 'a'
	ownerSize   = 2 + 32 // "p:" or "a:", then a store ID
)

// Person is a person's passkeys, by their ID.
func Person(id string) Owner { return Owner{kind: ownerPerson, id: id} }

// Admin is an admin's passkeys, by their ID.
func Admin(id string) Owner { return Owner{kind: ownerAdmin, id: id} }

// ID is the person's or admin's ID.
func (o Owner) ID() string { return o.id }

// IsAdmin reports whether these are an admin's passkeys.
func (o Owner) IsAdmin() bool { return o.kind == ownerAdmin }

func (o Owner) key() []byte { return append([]byte{o.kind, ':'}, o.id...) }

func (o Owner) valid() bool {
	return (o.kind == ownerPerson || o.kind == ownerAdmin) && store.ValidID([]byte(o.id))
}

// exists reports whether the person or admin is in the store. It reads
// their bucket alone, so this package needs neither people's nor admins'.
func (o Owner) exists(tx *bolt.Tx) bool {
	b := store.People
	if o.kind == ownerAdmin {
		b = store.Admins
	}
	return tx.Bucket(b).Get([]byte(o.id)) != nil
}

func ownerOf(k []byte) (Owner, bool) {
	if len(k) < ownerSize || k[1] != ':' {
		return Owner{}, false
	}
	o := Owner{kind: k[0], id: string(k[2:ownerSize])}
	return o, o.valid()
}

// Passkey is one passkey as Borte keeps it: the public key only, never a
// private one.
type Passkey struct {
	ID     []byte // the credential ID
	Name   string // what its owner calls it
	Alg    int
	Key    []byte // the public key, in canonical SPKI
	Synced bool   // eligible to be synced: kept by a password manager
	Count  uint32 // the signature counter; synced passkeys keep 0
	Added  int64
	Used   int64 // 0 until it is first used
}

// record is a passkey in the store, under its owner and credential ID.
type record struct {
	Name   string `json:"name"`
	Alg    int    `json:"alg"`
	Key    []byte `json:"key"`
	Synced bool   `json:"synced,omitempty"`
	Count  uint32 `json:"count,omitempty"`
	Added  int64  `json:"added"`
	Used   int64  `json:"used,omitempty"`
}

// maxRecord bounds a record: the largest key and name, with room.
const maxRecord = 4096

func storeKey(o Owner, id []byte) []byte { return append(o.key(), id...) }

// decode reads a record exactly as Add writes one, for an owner who is in
// the store.
func decode(tx *bolt.Tx, k, v []byte) (Owner, Passkey, error) {
	o, ok := ownerOf(k)
	if !ok || len(k) == ownerSize || len(k) > ownerSize+IDMax || len(v) > maxRecord || !o.exists(tx) {
		return Owner{}, Passkey{}, ErrRecord
	}
	d := json.NewDecoder(bytes.NewReader(v))
	d.DisallowUnknownFields()
	var r record
	if err := d.Decode(&r); err != nil {
		return Owner{}, Passkey{}, ErrRecord
	}
	if _, err := d.Token(); err != io.EOF {
		return Owner{}, Passkey{}, ErrRecord
	}
	if !ValidName(r.Name) || r.Added <= 0 || r.Used < 0 {
		return Owner{}, Passkey{}, ErrRecord
	}
	if _, canonical, err := PublicKey(r.Key, r.Alg); err != nil || !bytes.Equal(canonical, r.Key) {
		return Owner{}, Passkey{}, ErrRecord
	}
	return o, Passkey{ID: bytes.Clone(k[ownerSize:]), Name: r.Name, Alg: r.Alg, Key: r.Key, Synced: r.Synced,
		Count: r.Count, Added: r.Added, Used: r.Used}, nil
}

func put(tx *bolt.Tx, o Owner, p Passkey) error {
	v, err := json.Marshal(record{Name: p.Name, Alg: p.Alg, Key: p.Key, Synced: p.Synced, Count: p.Count, Added: p.Added, Used: p.Used})
	if err != nil {
		return err
	}
	return tx.Bucket(store.Passkeys).Put(storeKey(o, p.ID), v)
}

// List returns an owner's passkeys, oldest first. A damaged record fails
// the whole list rather than hide a passkey.
func List(tx *bolt.Tx, o Owner) ([]Passkey, error) {
	if !o.valid() {
		return nil, ErrOwner
	}
	var out []Passkey
	prefix := o.key()
	c := tx.Bucket(store.Passkeys).Cursor()
	for k, v := c.Seek(prefix); k != nil && bytes.HasPrefix(k, prefix); k, v = c.Next() {
		_, p, err := decode(tx, k, v)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	slices.SortFunc(out, func(a, b Passkey) int {
		return cmp.Or(cmp.Compare(a.Added, b.Added), strings.Compare(a.Name, b.Name), bytes.Compare(a.ID, b.ID))
	})
	return out, nil
}

// Count returns how many passkeys each owner of a kind has, by ID, for the
// lists: people's when admins is false, admins' when it is true. Every
// record is read whole, so a damaged one fails it.
func Count(tx *bolt.Tx, admins bool) (map[string]int, error) {
	out := map[string]int{}
	err := tx.Bucket(store.Passkeys).ForEach(func(k, v []byte) error {
		o, _, err := decode(tx, k, v)
		if err != nil {
			return err
		}
		if o.IsAdmin() == admins {
			out[o.id]++
		}
		return nil
	})
	return out, err
}

// Get returns an owner's passkey by its credential ID. Another owner's is
// not found.
func Get(tx *bolt.Tx, o Owner, id []byte) (Passkey, error) {
	if !o.valid() || len(id) == 0 || len(id) > IDMax {
		return Passkey{}, ErrNotFound
	}
	k := storeKey(o, id)
	v := tx.Bucket(store.Passkeys).Get(k)
	if v == nil {
		return Passkey{}, ErrNotFound
	}
	_, p, err := decode(tx, k, v)
	return p, err
}

// Add keeps a new passkey that CheckCreation passed, with its name, for
// an owner who is in the store. No passkey is kept twice, for anyone, and
// no owner has more than Max.
func Add(tx *bolt.Tx, o Owner, p Passkey, now time.Time) (Passkey, error) {
	if !o.valid() || !o.exists(tx) {
		return Passkey{}, ErrOwner
	}
	if !ValidName(p.Name) {
		return Passkey{}, ErrName
	}
	if len(p.ID) == 0 || len(p.ID) > IDMax {
		return Passkey{}, ErrRecord
	}
	if _, canonical, err := PublicKey(p.Key, p.Alg); err != nil || !bytes.Equal(canonical, p.Key) {
		return Passkey{}, ErrRecord
	}
	have, err := List(tx, o)
	if err != nil {
		return Passkey{}, err
	}
	if len(have) >= Max {
		return Passkey{}, ErrFull
	}
	taken := false
	if err := tx.Bucket(store.Passkeys).ForEach(func(k, _ []byte) error {
		if len(k) > ownerSize && bytes.Equal(k[ownerSize:], p.ID) {
			taken = true
		}
		return nil
	}); err != nil {
		return Passkey{}, err
	}
	if taken {
		return Passkey{}, ErrTaken
	}
	p.ID, p.Added, p.Used = bytes.Clone(p.ID), now.Unix(), 0
	return p, put(tx, o, p)
}

// Used notes that an owner's passkey signed now, with its new counter.
func Used(tx *bolt.Tx, o Owner, id []byte, count uint32, now time.Time) error {
	p, err := Get(tx, o, id)
	if err != nil {
		return err
	}
	p.Count, p.Used = count, now.Unix()
	return put(tx, o, p)
}

// Remove removes an owner's passkey and returns it as it was.
func Remove(tx *bolt.Tx, o Owner, id []byte) (Passkey, error) {
	p, err := Get(tx, o, id)
	if err != nil {
		return Passkey{}, err
	}
	return p, tx.Bucket(store.Passkeys).Delete(storeKey(o, id))
}

// RemoveAll removes every passkey of an owner, damaged or not, and returns
// how many there were. Their handle stays, so a passkey added again
// replaces the old one in a password manager.
func RemoveAll(tx *bolt.Tx, o Owner) (int, error) {
	if !o.valid() {
		return 0, ErrOwner
	}
	prefix := o.key()
	var keys [][]byte
	c := tx.Bucket(store.Passkeys).Cursor()
	for k, _ := c.Seek(prefix); k != nil && bytes.HasPrefix(k, prefix); k, _ = c.Next() {
		keys = append(keys, bytes.Clone(k))
	}
	for _, k := range keys {
		if err := tx.Bucket(store.Passkeys).Delete(k); err != nil {
			return 0, err
		}
	}
	return len(keys), nil
}

// Forget removes every passkey of an owner and their handle: for a person
// or an admin who is removed.
func Forget(tx *bolt.Tx, o Owner) error {
	if _, err := RemoveAll(tx, o); err != nil {
		return err
	}
	return tx.Bucket(store.PasskeyHandles).Delete(o.key())
}

// HandleOf returns an owner's handle, or nil while they have none.
func HandleOf(tx *bolt.Tx, o Owner) ([]byte, error) {
	if !o.valid() {
		return nil, ErrOwner
	}
	v := tx.Bucket(store.PasskeyHandles).Get(o.key())
	if v == nil {
		return nil, nil
	}
	if len(v) != HandleSize {
		return nil, ErrRecord
	}
	return bytes.Clone(v), nil
}

// Handle returns an owner's handle, made the first time it is asked for:
// HandleSize random bytes, which a passkey carries instead of any ID from
// the store.
func Handle(tx *bolt.Tx, o Owner) ([]byte, error) {
	h, err := HandleOf(tx, o)
	if err != nil || h != nil {
		return h, err
	}
	if !o.exists(tx) {
		return nil, ErrOwner
	}
	h = make([]byte, HandleSize)
	if _, err := rand.Read(h); err != nil {
		return nil, err
	}
	return h, tx.Bucket(store.PasskeyHandles).Put(o.key(), h)
}
