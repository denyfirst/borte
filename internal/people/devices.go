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
	// Until is the device's own end, as borte-netd holds it: then
	// borte-netd revokes it, whatever its person's end. 0 for none.
	Until int64
	// Seen is the latest handshake Borte kept for it, Unix seconds; 0
	// for none. The kernel's count starts again when borte-netd or the
	// host restarts, so this is what outlives them (Saw).
	Seen int64
}

// Assigned reports whether the device has a person.
func (d Device) Assigned() bool { return d.Person != "" }

// Seen is a device as borte-netd holds it.
type Seen struct {
	Key   [32]byte
	Addr  netip.Addr
	Until int64 // its own end; 0 for none
}

// at is the device as borte-netd knows it, whatever its end.
func (s Seen) at() Seen { return Seen{Key: s.Key, Addr: s.Addr} }

type deviceRecord struct {
	Key    string `json:"key"`
	Addr   string `json:"addr"`
	Person string `json:"person"`
	Name   string `json:"name"`
	Found  int64  `json:"found"`
	Until  int64  `json:"until"`
	Seen   int64  `json:"seen,omitempty"`
}

// Adopt makes the devices borted keeps match those borte-netd holds, given
// whole: each new one is kept, not yet assigned, and each one gone is
// dropped with the grants Borte sent it. A kept device whose own end
// borte-netd holds otherwise takes borte-netd's: the kernel ends it then.
// It returns the three, each in address order. A device is known by its
// key and its address together, so a new device at a gone one's address is
// a new device. Past MaxDevices the rest wait, and Adopt returns
// ErrDevicesFull with what it did.
func Adopt(tx *bolt.Tx, seen []Seen, now time.Time) (found, gone, moved []Device, err error) {
	if now.Unix() <= 0 {
		return nil, nil, nil, ErrInput
	}
	kept, err := Devices(tx)
	if err != nil {
		return nil, nil, nil, err
	}
	// borte-netd holds each key once and each address once.
	holds := make(map[Seen]int64, len(seen))
	keys, addrs := make(map[[32]byte]bool, len(seen)), make(map[netip.Addr]bool, len(seen))
	for _, s := range seen {
		if !validAddr(s.Addr) || s.Key == ([32]byte{}) || s.Until < 0 || keys[s.Key] || addrs[s.Addr] {
			return nil, nil, nil, ErrInput
		}
		holds[s.at()], keys[s.Key], addrs[s.Addr] = s.Until, true, true
	}
	known := make(map[Seen]bool, len(kept))
	n := 0
	for _, d := range kept {
		s := Seen{Key: d.Key, Addr: d.Addr}
		if until, ok := holds[s]; ok {
			known[s] = true
			n++
			if until != d.Until {
				d.Until = until
				if err := putDevice(tx, d); err != nil {
					return nil, nil, nil, err
				}
				moved = append(moved, d)
			}
			continue
		}
		if err := forget(tx, d.ID); err != nil {
			return nil, nil, nil, err
		}
		gone = append(gone, d)
	}
	order := slices.Clone(seen)
	slices.SortFunc(order, func(a, b Seen) int { return a.Addr.Compare(b.Addr) })
	for _, s := range order {
		if known[s.at()] {
			continue
		}
		if n >= MaxDevices {
			return found, gone, moved, ErrDevicesFull
		}
		id, err := store.NewID()
		if err != nil {
			return nil, nil, nil, err
		}
		d := Device{ID: id, Key: s.Key, Addr: s.Addr, Found: now.Unix(), Until: s.Until}
		if err := putDevice(tx, d); err != nil {
			return nil, nil, nil, err
		}
		known[s.at()] = true
		found = append(found, d)
		n++
	}
	return found, gone, moved, nil
}

// SeenStep bounds how often a device's handshake is written. A connected
// device shakes hands about every two minutes; its record is rewritten
// at most once in SeenStep, so after a restart its last contact reads
// early by less than SeenStep and one handshake, never late.
const SeenStep = 5 * time.Minute

// Shook is a device's latest handshake as borte-netd reports it, Unix
// seconds; 0 for none since borte-netd or the host started.
type Shook struct {
	Key       [32]byte
	Addr      netip.Addr
	Handshake int64
}

// seenFor is the handshake Saw keeps for d, given what borte-netd
// reports, and whether it is due: the first one, or one SeenStep or more
// past the kept one. One past now is taken as now, and nothing lowers
// what is kept.
func seenFor(d Device, shook map[Seen]int64, now time.Time) (int64, bool) {
	h := min(shook[Seen{Key: d.Key, Addr: d.Addr}], now.Unix())
	if h <= 0 || h <= d.Seen {
		return d.Seen, false
	}
	return h, d.Seen == 0 || h-d.Seen >= int64(SeenStep/time.Second)
}

// handshakes indexes what borte-netd reports by device.
func handshakes(reported []Shook) map[Seen]int64 {
	out := make(map[Seen]int64, len(reported))
	for _, r := range reported {
		out[Seen{Key: r.Key, Addr: r.Addr}] = r.Handshake
	}
	return out
}

// SawDue reports whether Saw would write anything, so a read that brings
// nothing new writes nothing.
func SawDue(kept []Device, reported []Shook, now time.Time) bool {
	shook := handshakes(reported)
	return slices.ContainsFunc(kept, func(d Device) bool {
		_, due := seenFor(d, shook, now)
		return due
	})
}

// Saw keeps each kept device's latest handshake that borte-netd reports,
// by its key and address together, when it is due (seenFor). It returns
// how many records it wrote.
func Saw(tx *bolt.Tx, reported []Shook, now time.Time) (int, error) {
	if now.Unix() <= 0 {
		return 0, ErrInput
	}
	kept, err := Devices(tx)
	if err != nil {
		return 0, err
	}
	shook, n := handshakes(reported), 0
	for _, d := range kept {
		h, due := seenFor(d, shook, now)
		if !due {
			continue
		}
		d.Seen = h
		if err := putDevice(tx, d); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}

// Enrol keeps a device the pages just enrolled in borte-netd, given to a
// person under a name no other device of theirs has in any case, and
// returns it with its new ID. Its key and address must be no kept device's.
func Enrol(tx *bolt.Tx, d Device, now time.Time) (Device, error) {
	if now.Unix() <= 0 || !validAddr(d.Addr) || d.Key == ([32]byte{}) || d.Until < 0 {
		return Device{}, ErrInput
	}
	if !names.Valid(d.Name) {
		return Device{}, ErrName
	}
	if !store.ValidID([]byte(d.Person)) || tx.Bucket(store.People).Get([]byte(d.Person)) == nil {
		return Device{}, ErrNoPerson
	}
	kept, err := Devices(tx)
	if err != nil {
		return Device{}, err
	}
	for _, k := range kept {
		switch {
		case k.Key == d.Key || k.Addr == d.Addr:
			return Device{}, ErrInput
		case k.Person == d.Person && names.Same(k.Name, d.Name):
			return Device{}, ErrDeviceTaken
		}
	}
	if len(kept) >= MaxDevices {
		return Device{}, ErrDevicesFull
	}
	id, err := store.NewID()
	if err != nil {
		return Device{}, err
	}
	d.ID, d.Found = id, now.Unix()
	return d, putDevice(tx, d)
}

// Readdress moves a device enrolled in this transaction to another address,
// when borte-netd still held the first one in quarantine. The address must
// be no kept device's.
func Readdress(tx *bolt.Tx, id string, addr netip.Addr) (Device, error) {
	d, err := DeviceByID(tx, id)
	if err != nil {
		return Device{}, err
	}
	if !validAddr(addr) {
		return Device{}, ErrInput
	}
	kept, err := Devices(tx)
	if err != nil {
		return Device{}, err
	}
	if slices.ContainsFunc(kept, func(k Device) bool { return k.Addr == addr && k.ID != id }) {
		return Device{}, ErrInput
	}
	d.Addr = addr
	return d, putDevice(tx, d)
}

// SetUntil gives a device its own end, 0 for none, and returns the device
// as it was and as it is. An end must be after now and within five years.
func SetUntil(tx *bolt.Tx, id string, until int64, now time.Time) (before, after Device, err error) {
	if before, err = DeviceByID(tx, id); err != nil {
		return Device{}, Device{}, err
	}
	if until != 0 && (until <= now.Unix() || until > now.Add(MaxAhead).Unix()) {
		return before, Device{}, ErrUntil
	}
	after = before
	after.Until = until
	return before, after, putDevice(tx, after)
}

// Forget drops a device borte-netd no longer holds, with the grants Borte
// sent it, and returns it as it was.
func Forget(tx *bolt.Tx, id string) (Device, error) {
	d, err := DeviceByID(tx, id)
	if err != nil {
		return Device{}, err
	}
	return d, forget(tx, id)
}

func forget(tx *bolt.Tx, id string) error {
	if err := tx.Bucket(store.Devices).Delete([]byte(id)); err != nil {
		return err
	}
	return tx.Bucket(store.Grants).Delete([]byte(id))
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
	v, err := json.Marshal(deviceRecord{Key: base64.StdEncoding.EncodeToString(d.Key[:]), Addr: d.Addr.String(), Person: d.Person, Name: d.Name, Found: d.Found, Until: d.Until, Seen: d.Seen})
	if err != nil {
		return err
	}
	return tx.Bucket(store.Devices).Put([]byte(d.ID), v)
}

// decodeDevice takes a record only as putDevice wrote it: a key that is
// one, an address in its one written form, a person and a name both given
// or neither, an end that is one or none, and a handshake that is one or
// none.
func decodeDevice(id, v []byte) (Device, error) {
	var r deviceRecord
	if err := strict(id, v, maxRecord, &r); err != nil {
		return Device{}, ErrDeviceRecord
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(r.Key)
	addr, aerr := netip.ParseAddr(r.Addr)
	if err != nil || len(raw) != 32 || bytes.Equal(raw, make([]byte, 32)) || aerr != nil || !validAddr(addr) || addr.String() != r.Addr ||
		r.Found <= 0 || r.Until < 0 || r.Seen < 0 || r.Person == "" && r.Name != "" || r.Person != "" && (!store.ValidID([]byte(r.Person)) || !names.Valid(r.Name)) {
		return Device{}, ErrDeviceRecord
	}
	return Device{ID: string(id), Key: [32]byte(raw), Addr: addr, Person: r.Person, Name: r.Name, Found: r.Found, Until: r.Until, Seen: r.Seen}, nil
}

// validAddr reports whether a is a device's tunnel address as borte-netd
// gives one: plain, with no zone and no IPv4 written as IPv6.
func validAddr(a netip.Addr) bool {
	return a.IsValid() && a.Zone() == "" && !a.Is4In6() && !a.IsUnspecified()
}
