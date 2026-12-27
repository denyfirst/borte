// Package admins keeps borted's admins ([ADR 0007]): each admin's name,
// the admin device they sign in from, their sign-in key sealed under the
// credential systemd keeps, and their unused recovery codes as keyed
// hashes.
//
// Each admin is one record in the store's admins bucket under a random ID.
// Names are unique whatever their case, because root and the audit log name
// admins by them; a device is one admin's at most. A record is read only
// whole and as written: one that does not decode exactly, or holds a value
// out of shape, is refused rather than taken in part.
//
// The caller writes the audit record in the same transaction.
//
// [ADR 0007]: https://github.com/denyfirst/borte/blob/main/docs/adr/0007-admin-pages-and-sign-in.md
package admins

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"slices"
	"strings"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/factor"
	"github.com/denyfirst/borte/internal/names"
	"github.com/denyfirst/borte/internal/passkey"
	"github.com/denyfirst/borte/internal/seal"
	"github.com/denyfirst/borte/internal/store"
)

// Limits.
const (
	MaxAdmins = 64
	MaxName   = names.Max
)

// sealUse names what an admin's sealed value is.
const sealUse = "sign-in key"

var (
	ErrName     = errors.New("an admin's name is 1 to 64 bytes on one line, with no space at either end and nothing that looks like a key or a code")
	ErrTaken    = errors.New("an admin has that name already")
	ErrDevice   = errors.New("that device is another admin's admin device already")
	ErrFull     = errors.New("no room for another admin: Borte keeps at most 64")
	ErrNotFound = errors.New("no admin has that name")
	ErrRecord   = errors.New("an admin's record is damaged")
	ErrInput    = errors.New("not an admin this package adds")
	ErrCode     = errors.New("the code is not the one the sign-in key gives now: the app did not scan it, or its clock is wrong")
	ErrWait     = errors.New("too many wrong codes in a row: sign-in is closed for a while")
)

// Admin is what may be shown of an admin: nothing secret.
type Admin struct {
	ID           string // 32 hexadecimal digits
	Name         string
	Device       netip.Addr // the admin device's tunnel address
	DeviceKey    [32]byte   // and its public key
	Added        int64      // Unix seconds
	RecoveryLeft int
	SignedIn     int64 // the last sign-in, Unix seconds; 0 for never
	Failures     int   // wrong codes in a row
	Wait         int64 // no code is tried before then, Unix seconds; 0 for none
}

// New is an admin to add, with the code their app showed once it scanned
// the key: Add takes no admin without that proof.
type New struct {
	Name      string
	Device    netip.Addr
	DeviceKey [32]byte
	Seed      factor.Seed
	Code      string
}

// record is an admin as the store keeps them.
type record struct {
	Name      string     `json:"name"`
	Device    netip.Addr `json:"device"`
	DeviceKey []byte     `json:"device_key"`
	Seed      []byte     `json:"seed"`     // sealed
	Last      int64      `json:"last"`     // the last TOTP step taken
	Recovery  [][]byte   `json:"recovery"` // keyed hashes of the codes not used yet
	Added     int64      `json:"added"`
	SignedIn  int64      `json:"signed_in,omitempty"`
	Failures  int        `json:"failures,omitempty"` // wrong codes in a row
	Wait      int64      `json:"wait,omitempty"`     // no code is tried before then
}

// ValidName reports whether name can be an admin's: 1 to MaxName bytes of
// UTF-8 on one line, no control or format character, no space at either
// end, and nothing the log filter would take for a secret, because the
// audit log names admins by it.
func ValidName(name string) bool { return names.Valid(name) }

func validDevice(a netip.Addr) bool {
	return a.IsValid() && a.Zone() == "" && !a.Is4In6() && !a.IsUnspecified()
}

// Add adds an admin and returns them with their recovery codes, which
// exist nowhere else: the store keeps only their keyed hashes.
func Add(tx *bolt.Tx, keys *seal.Keys, n New, now time.Time) (Admin, factor.Codes, error) {
	if !ValidName(n.Name) {
		return Admin{}, nil, ErrName
	}
	if keys == nil || !validDevice(n.Device) || n.DeviceKey == ([32]byte{}) || n.Seed == (factor.Seed{}) || now.Unix() <= 0 {
		return Admin{}, nil, ErrInput
	}
	// The step of the proving code is the last one taken: it cannot sign
	// in afterwards.
	step, ok := factor.Check(n.Seed, n.Code, now, -1)
	if !ok {
		return Admin{}, nil, ErrCode
	}
	if err := Vacant(tx, n.Name, n.Device, n.DeviceKey); err != nil {
		return Admin{}, nil, err
	}
	id, err := store.NewID()
	if err != nil {
		return Admin{}, nil, err
	}
	r := record{Name: n.Name, Device: n.Device, DeviceKey: bytes.Clone(n.DeviceKey[:]), Last: step, Added: now.Unix()}
	codes, err := r.renew(keys, id)
	if err != nil {
		return Admin{}, nil, err
	}
	if r.Seed, err = keys.Seal(sealUse, id, n.Seed[:]); err != nil {
		return Admin{}, nil, err
	}
	v, err := json.Marshal(r)
	if err != nil {
		return Admin{}, nil, err
	}
	if err := tx.Bucket(store.Admins).Put([]byte(id), v); err != nil {
		return Admin{}, nil, err
	}
	return r.admin(id), codes, nil
}

// renew gives the admin id ten new recovery codes in place of any they have.
func (r *record) renew(keys *seal.Keys, id string) (factor.Codes, error) {
	codes, err := factor.NewRecovery()
	if err != nil {
		return nil, err
	}
	r.Recovery = make([][]byte, 0, len(codes))
	for _, c := range codes {
		letters, _ := factor.ParseRecovery(c)
		d, err := keys.Digest(id, letters)
		if err != nil {
			return nil, err
		}
		r.Recovery = append(r.Recovery, d[:])
	}
	return codes, nil
}

// RenewRecovery gives the admin with that ID ten new recovery codes, which
// exist nowhere else. None of the earlier ones works from then on; all else
// about the admin stays, a wait after wrong codes included.
func RenewRecovery(tx *bolt.Tx, keys *seal.Keys, id string) (factor.Codes, error) {
	b := tx.Bucket(store.Admins)
	v := b.Get([]byte(id))
	if v == nil {
		return nil, ErrNotFound
	}
	if keys == nil {
		return nil, ErrInput
	}
	r, err := decode([]byte(id), v)
	if err != nil {
		return nil, err
	}
	codes, err := r.renew(keys, id)
	if err != nil {
		return nil, err
	}
	if v, err = json.Marshal(r); err != nil {
		return nil, err
	}
	return codes, b.Put([]byte(id), v)
}

// Vacant reports whether an admin of that name, signing in from that
// device, could be added: the name is good and no admin has it in any case,
// the device is no admin's, and there is room. Add checks it again in its
// own transaction.
func Vacant(tx *bolt.Tx, name string, device netip.Addr, key [32]byte) error {
	if !ValidName(name) {
		return ErrName
	}
	all, err := List(tx)
	if err != nil {
		return err
	}
	for _, a := range all {
		switch {
		case names.Same(a.Name, name):
			return ErrTaken
		case a.Device == device || a.DeviceKey == key:
			return ErrDevice
		}
	}
	if len(all) >= MaxAdmins {
		return ErrFull
	}
	return nil
}

// List returns every admin, by name.
func List(tx *bolt.Tx) ([]Admin, error) {
	var out []Admin
	err := tx.Bucket(store.Admins).ForEach(func(k, v []byte) error {
		r, err := decode(k, v)
		if err != nil {
			return err
		}
		out = append(out, r.admin(string(k)))
		return nil
	})
	if err != nil {
		return nil, err
	}
	slices.SortFunc(out, func(a, b Admin) int {
		if c := strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)); c != 0 {
			return c
		}
		return strings.Compare(a.ID, b.ID)
	})
	return out, nil
}

// ByName returns the admin of that name, in any case.
func ByName(tx *bolt.Tx, name string) (Admin, error) {
	all, err := List(tx)
	if err != nil {
		return Admin{}, err
	}
	for _, a := range all {
		if names.Same(a.Name, name) {
			return a, nil
		}
	}
	return Admin{}, ErrNotFound
}

// Remove removes the admin with that ID, with their passkeys and handle.
func Remove(tx *bolt.Tx, id string) error {
	b := tx.Bucket(store.Admins)
	if b.Get([]byte(id)) == nil {
		return ErrNotFound
	}
	if err := passkey.Forget(tx, passkey.Admin(id)); err != nil {
		return err
	}
	return b.Delete([]byte(id))
}

func (r record) admin(id string) Admin {
	a := Admin{ID: id, Name: r.Name, Device: r.Device, Added: r.Added, RecoveryLeft: len(r.Recovery),
		SignedIn: r.SignedIn, Failures: r.Failures, Wait: r.Wait}
	copy(a.DeviceKey[:], r.DeviceKey)
	return a
}

// WithoutRecovery returns the record v of the admin id with no recovery
// code left in it, for a backup: a code used since would work again once
// the backup is restored.
func WithoutRecovery(id, v []byte) ([]byte, error) {
	r, err := decode(id, v)
	if err != nil {
		return nil, err
	}
	r.Recovery = [][]byte{}
	return json.Marshal(r)
}

// decode reads a record exactly as Add writes one.
func decode(id, v []byte) (record, error) {
	if !store.ValidID(id) || len(v) > 4096 {
		return record{}, ErrRecord
	}
	d := json.NewDecoder(bytes.NewReader(v))
	d.DisallowUnknownFields()
	var r record
	if err := d.Decode(&r); err != nil {
		return record{}, ErrRecord
	}
	if _, err := d.Token(); err != io.EOF {
		return record{}, ErrRecord
	}
	if !ValidName(r.Name) || !validDevice(r.Device) || len(r.DeviceKey) != 32 || bytes.Equal(r.DeviceKey, make([]byte, 32)) ||
		len(r.Seed) != factor.SeedSize+seal.Overhead || r.Last < 0 || r.Added <= 0 || len(r.Recovery) > factor.RecoveryCodes ||
		r.SignedIn < 0 || r.Failures < 0 || r.Failures > MaxFailures || r.Wait < 0 {
		return record{}, ErrRecord
	}
	for _, h := range r.Recovery {
		if len(h) != 32 {
			return record{}, ErrRecord
		}
	}
	return r, nil
}
