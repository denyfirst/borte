package places

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"strconv"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/store"
)

// maxBackend bounds one stored backend, an address and a port.
const maxBackend = 128

// ErrBackend is a damaged record of a web place's app borte-netd may hold.
var ErrBackend = errors.New("a record of a web place's app borte-netd holds is damaged")

// Number is how borte-netd knows the web place with that ID: the first 32
// bits of the ID, which are random. It is 0, which is no web place's, for
// what is no ID. No two web places have one number (freeID, List).
func Number(id string) uint32 {
	if !store.ValidID([]byte(id)) {
		return 0
	}
	n, err := strconv.ParseUint(id[:8], 16, 32)
	if err != nil {
		return 0
	}
	return uint32(n) // #nosec G115 -- ParseUint read at most 32 bits.
}

// maxDraws is how many IDs freeID draws. With 256 web places one draw in
// sixteen million has a number in use, so many in a row mean the numbers
// drawn are not random.
const maxDraws = 8

// drawID draws a web place's ID; a test draws its own.
var drawID = store.NewID

// freeID draws an ID whose number is not 0 and not in use.
func freeID(inUse map[uint32]bool, draw func() (string, error)) (string, error) {
	for range maxDraws {
		id, err := draw()
		if err != nil {
			return "", err
		}
		if n := Number(id); n != 0 && !inUse[n] {
			return id, nil
		}
	}
	return "", errors.New("no free number for a web place")
}

// numbers are the numbers in use: those of the web places in all, and those
// borte-netd may still hold for places since removed. A new web place takes
// none of them, so nothing borte-netd kept for another one can open it.
func numbers(tx *bolt.Tx, all []Place) (map[uint32]bool, error) {
	out := make(map[uint32]bool)
	for _, p := range all {
		if p.Web != nil {
			out[Number(p.ID)] = true
		}
	}
	held, err := Backends(tx)
	if err != nil {
		return nil, err
	}
	for id := range held {
		out[Number(id)] = true
	}
	return out, nil
}

// backendRecord is a web place's app as borte-netd holds it.
type backendRecord struct {
	Backend netip.AddrPort `json:"backend"`
}

// Backends returns the web places' apps borte-netd may let borte-proxy
// reach, by the places' IDs. A place may be gone and its app still here,
// until borte-netd has taken it back.
func Backends(tx *bolt.Tx) (map[string]netip.AddrPort, error) {
	out := make(map[string]netip.AddrPort)
	err := tx.Bucket(store.Backends).ForEach(func(k, v []byte) error {
		d := json.NewDecoder(bytes.NewReader(v))
		d.DisallowUnknownFields()
		var r backendRecord
		if Number(string(k)) == 0 || len(v) > maxBackend || d.Decode(&r) != nil || d.Decode(&struct{}{}) != io.EOF || r.Backend.Port() == 0 {
			return ErrBackend
		}
		if again, err := json.Marshal(r); err != nil || !bytes.Equal(again, v) {
			return ErrBackend
		}
		out[string(k)] = r.Backend
		return nil
	})
	return out, err
}

// SetBackend keeps that borte-netd is about to be asked to let borte-proxy
// reach p's app. It is written before borte-netd is asked, so Borte never
// loses sight of an app borte-netd holds.
func SetBackend(tx *bolt.Tx, p Place) error {
	if p.Web == nil || Number(p.ID) == 0 {
		return ErrInput
	}
	v, err := json.Marshal(backendRecord{Backend: p.Web.App.At})
	if err != nil {
		return err
	}
	return tx.Bucket(store.Backends).Put([]byte(p.ID), v)
}

// ForgetBackend drops the app kept for the place with that ID, once
// borte-netd no longer holds it.
func ForgetBackend(tx *bolt.Tx, id string) error {
	return tx.Bucket(store.Backends).Delete([]byte(id))
}
