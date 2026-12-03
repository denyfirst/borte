package people

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/names"
	"github.com/denyfirst/borte/internal/store"
)

// MaxDevices is the most devices Borte keeps: four for each person it
// keeps. borte-netd may hold more in a large block; past the bound they
// are not adopted, and Adopt says so.
const MaxDevices = 4 * MaxPeople

var (
	ErrNoDevice     = errors.New("no such device")
	ErrDeviceTaken  = errors.New("they have a device with that name already")
	ErrDeviceHeld   = errors.New("someone holds that device already")
	ErrDevicesFull  = errors.New("borte-netd holds more devices than the 4096 Borte keeps")
	ErrDeviceRecord = errors.New("a device's record is damaged")
)

// Device is a device borte-netd holds, as borted keeps it: by its public
// key and tunnel address, with the person who holds it and its name once
// an admin gives them. Until then it reaches nothing.
type Device struct {
	ID     string
	Key    [32]byte
	Addr   netip.Addr
	Person string // the person who holds it, by ID; "" until assigned
	Name   string // "" until assigned
	Found  int64  // when borted first saw it, Unix seconds
}

// Assigned reports whether the device has a person.
func (d Device) Assigned() bool { return d.Person != "" }

// Seen is a device as borte-netd holds it.
type Seen struct {
	Key  [32]byte
	Addr netip.Addr
}

type deviceRecord struct {
	Key    string `json:"key"`
	Addr   string `json:"addr"`
	Person string `json:"person"`
	Name   string `json:"name"`
	Found  int64  `json:"found"`
}

// Adopt makes the devices borted keeps match those borte-netd holds, given
// whole: each new one is kept, not yet assigned, and each one gone is
// dropped with the grants Borte sent it. It returns both, in address order.
// A device is known by its key and its address together, so a new device
// at a gone one's address is a new device. Past MaxDevices the rest wait,
// and Adopt returns ErrDevicesFull with what it did.
func Adopt(tx *bolt.Tx, seen []Seen, now time.Time) (found, gone []Device, err error) {
	if now.Unix() <= 0 {
		return nil, nil, ErrInput
	}
	kept, err := Devices(tx)
	if err != nil {
		return nil, nil, err
	}
	// borte-netd holds each key once and each address once.
	holds := make(map[Seen]bool, len(seen))
	keys, addrs := make(map[[32]byte]bool, len(seen)), make(map[netip.Addr]bool, len(seen))
	for _, s := range seen {
		if !validAddr(s.Addr) || s.Key == ([32]byte{}) || keys[s.Key] || addrs[s.Addr] {
			return nil, nil, ErrInput
		}
		holds[s], keys[s.Key], addrs[s.Addr] = true, true, true
	}
	known := make(map[Seen]bool, len(kept))
	n := 0
	for _, d := range kept {
		s := Seen{d.Key, d.Addr}
		if holds[s] {
			known[s] = true
			n++
			continue
		}
		if err := tx.Bucket(store.Devices).Delete([]byte(d.ID)); err != nil {
			return nil, nil, err
		}
		if err := tx.Bucket(store.Grants).Delete([]byte(d.ID)); err != nil {
			return nil, nil, err
		}
		gone = append(gone, d)
	}
	order := slices.Clone(seen)
	slices.SortFunc(order, func(a, b Seen) int { return a.Addr.Compare(b.Addr) })
	for _, s := range order {
		if known[s] {
			continue
		}
		if n >= MaxDevices {
			return found, gone, ErrDevicesFull
		}
		id, err := store.NewID()
		if err != nil {
			return nil, nil, err
		}
		d := Device{ID: id, Key: s.Key, Addr: s.Addr, Found: now.Unix()}
		if err := putDevice(tx, d); err != nil {
			return nil, nil, err
		}
		known[s] = true
		found = append(found, d)
		n++
	}
	return found, gone, nil
}

// Devices returns every device Borte keeps, in address order. A damaged
// record fails the whole list rather than hide a device.
func Devices(tx *bolt.Tx) ([]Device, error) {
	var out []Device
	err := tx.Bucket(store.Devices).ForEach(func(k, v []byte) error {
		d, err := decodeDevice(k, v)
		if err != nil {
			return err
		}
		out = append(out, d)
		return nil
	})
	if err != nil {
		return nil, err
	}
	slices.SortFunc(out, func(a, b Device) int { return a.Addr.Compare(b.Addr) })
	return out, nil
}

// DeviceByID returns one device.
func DeviceByID(tx *bolt.Tx, id string) (Device, error) {
	if !store.ValidID([]byte(id)) {
		return Device{}, ErrNoDevice
	}
	v := tx.Bucket(store.Devices).Get([]byte(id))
	if v == nil {
		return Device{}, ErrNoDevice
	}
	return decodeDevice([]byte(id), v)
}

// Held returns the devices a person holds, in address order.
func Held(tx *bolt.Tx, person string) ([]Device, error) {
	all, err := Devices(tx)
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(all, func(d Device) bool { return d.Person != person || person == "" }), nil
}

// Assign gives a device no one holds to a person, under a name no other
// device of theirs has in any case, and returns the device as it was and as
// it is. A device someone holds is not given again: a page loaded before it
// was given must not move it. A refusal still returns it as it was.
func Assign(tx *bolt.Tx, id, person, name string) (before, after Device, err error) {
	if before, err = DeviceByID(tx, id); err != nil {
		return Device{}, Device{}, err
	}
	if before.Assigned() {
		return before, Device{}, ErrDeviceHeld
	}
	if !names.Valid(name) {
		return before, Device{}, ErrName
	}
	if !store.ValidID([]byte(person)) || tx.Bucket(store.People).Get([]byte(person)) == nil {
		return before, Device{}, ErrNoPerson
	}
	theirs, err := Held(tx, person)
	if err != nil {
		return before, Device{}, err
	}
	if slices.ContainsFunc(theirs, func(d Device) bool { return names.Same(d.Name, name) }) {
		return before, Device{}, ErrDeviceTaken
	}
	after = before
	after.Person, after.Name = person, name
	return before, after, putDevice(tx, after)
}

// unassign leaves a person's devices with no one, as they were found: a
// removed person's devices reach nothing until someone else holds them.
func unassign(tx *bolt.Tx, person string) error {
	theirs, err := Held(tx, person)
	if err != nil {
		return err
	}
	for _, d := range theirs {
		d.Person, d.Name = "", ""
		if err := putDevice(tx, d); err != nil {
			return err
		}
	}
	return nil
}

func putDevice(tx *bolt.Tx, d Device) error {
	v, err := json.Marshal(deviceRecord{Key: base64.StdEncoding.EncodeToString(d.Key[:]), Addr: d.Addr.String(), Person: d.Person, Name: d.Name, Found: d.Found})
	if err != nil {
		return err
	}
	return tx.Bucket(store.Devices).Put([]byte(d.ID), v)
}

// decodeDevice takes a record only as putDevice wrote it: a key that is
// one, an address in its one written form, and a person and a name both
// given or neither.
func decodeDevice(id, v []byte) (Device, error) {
	var r deviceRecord
	if err := strict(id, v, maxRecord, &r); err != nil {
		return Device{}, ErrDeviceRecord
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(r.Key)
	addr, aerr := netip.ParseAddr(r.Addr)
	if err != nil || len(raw) != 32 || bytes.Equal(raw, make([]byte, 32)) || aerr != nil || !validAddr(addr) || addr.String() != r.Addr ||
		r.Found <= 0 || r.Person == "" && r.Name != "" || r.Person != "" && (!store.ValidID([]byte(r.Person)) || !names.Valid(r.Name)) {
		return Device{}, ErrDeviceRecord
	}
	return Device{ID: string(id), Key: [32]byte(raw), Addr: addr, Person: r.Person, Name: r.Name, Found: r.Found}, nil
}

// validAddr reports whether a is a device's tunnel address as borte-netd
// gives one: plain, with no zone and no IPv4 written as IPv6.
func validAddr(a netip.Addr) bool {
	return a.IsValid() && a.Zone() == "" && !a.Is4In6() && !a.IsUnspecified()
}
