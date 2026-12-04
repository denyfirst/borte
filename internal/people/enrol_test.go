package people

import (
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/store"
)

func enrol(s *store.Store, d Device) (Device, error) {
	var out Device
	err := s.Update(func(tx *bolt.Tx) error {
		var err error
		out, err = Enrol(tx, d, now)
		return err
	})
	return out, err
}

func TestEnrolKeepsADeviceForItsPerson(t *testing.T) {
	s := open(t)
	rauf := must[Person](t)(addPerson(s, Details{Name: "Rauf"}))
	end := now.Unix() + 3600
	d := must[Device](t)(enrol(s, Device{Key: seen(7).Key, Addr: seen(7).Addr, Person: rauf.ID, Name: "Phone", Until: end}))
	if !store.ValidID([]byte(d.ID)) || d.Found != now.Unix() || d.Until != end || !d.Assigned() {
		t.Fatalf("%+v", d)
	}
	// It reads back as it was kept, held by its person.
	kept := devices(t, s)
	if len(kept) != 1 || kept[0] != d {
		t.Fatalf("%+v", kept)
	}
	var held []Device
	_ = s.View(func(tx *bolt.Tx) error { var err error; held, err = Held(tx, rauf.ID); return err })
	if len(held) != 1 || held[0].ID != d.ID {
		t.Fatalf("held %+v", held)
	}
	// Another person may use the same name; Rauf may use another.
	aysel := must[Person](t)(addPerson(s, Details{Name: "Aysel"}))
	must[Device](t)(enrol(s, Device{Key: seen(8).Key, Addr: seen(8).Addr, Person: aysel.ID, Name: "Phone"}))
	must[Device](t)(enrol(s, Device{Key: seen(9).Key, Addr: seen(9).Addr, Person: rauf.ID, Name: "Laptop"}))
	if got := addrs(devices(t, s)); got != "10.77.0.7 10.77.0.8 10.77.0.9" {
		t.Fatal(got)
	}
}

func TestEnrolRefusesWhatCannotBeKept(t *testing.T) {
	s := open(t)
	rauf := must[Person](t)(addPerson(s, Details{Name: "Rauf"}))
	must[Device](t)(enrol(s, Device{Key: seen(7).Key, Addr: seen(7).Addr, Person: rauf.ID, Name: "Phone"}))
	good := Device{Key: seen(8).Key, Addr: seen(8).Addr, Person: rauf.ID, Name: "Laptop"}
	with := func(change func(*Device)) Device { d := good; change(&d); return d }
	for name, c := range map[string]struct {
		d    Device
		want error
	}{
		"a zero key":              {with(func(d *Device) { d.Key = [32]byte{} }), ErrInput},
		"no address":              {with(func(d *Device) { d.Addr = netip.Addr{} }), ErrInput},
		"a zoned address":         {with(func(d *Device) { d.Addr = netip.MustParseAddr("fe80::8%eth0") }), ErrInput},
		"an IPv4 written as IPv6": {with(func(d *Device) { d.Addr = netip.MustParseAddr("::ffff:10.77.0.8") }), ErrInput},
		"the unspecified address": {with(func(d *Device) { d.Addr = netip.IPv4Unspecified() }), ErrInput},
		"a negative end":          {with(func(d *Device) { d.Until = -1 }), ErrInput},
		"a kept device's key":     {with(func(d *Device) { d.Key = seen(7).Key }), ErrInput},
		"a kept device's address": {with(func(d *Device) { d.Addr = seen(7).Addr }), ErrInput},
		"no name":                 {with(func(d *Device) { d.Name = "" }), ErrName},
		"a name with a tab":       {with(func(d *Device) { d.Name = "Lap\ttop" }), ErrName},
		"a name too long":         {with(func(d *Device) { d.Name = strings.Repeat("a", 65) }), ErrName},
		"their name in any case":  {with(func(d *Device) { d.Name = "PHONE" }), ErrDeviceTaken},
		"no one":                  {with(func(d *Device) { d.Person = "" }), ErrNoPerson},
		"someone not there":       {with(func(d *Device) { d.Person = strings.Repeat("c", 32) }), ErrNoPerson},
		"not an ID":               {with(func(d *Device) { d.Person = "../" + rauf.ID }), ErrNoPerson},
	} {
		if _, err := enrol(s, c.d); !errors.Is(err, c.want) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	// A clock before 1970 is refused.
	if err := s.Update(func(tx *bolt.Tx) error { _, err := Enrol(tx, good, time.Unix(0, 0)); return err }); !errors.Is(err, ErrInput) {
		t.Fatal(err)
	}
	// Nothing was kept on the way.
	if got := addrs(devices(t, s)); got != "10.77.0.7" {
		t.Fatal(got)
	}
}

func TestEnrolKeepsAtMostMaxDevices(t *testing.T) {
	s := open(t)
	all := make([]Seen, 0, MaxDevices)
	for i := range MaxDevices {
		var key [32]byte
		key[0], key[1], key[31] = byte(i>>8), byte(i), 2
		all = append(all, Seen{Key: key, Addr: netip.AddrFrom4([4]byte{10, 78, byte(i >> 8), byte(i)})})
	}
	adopt(t, s, all...)
	rauf := must[Person](t)(addPerson(s, Details{Name: "Rauf"}))
	if _, err := enrol(s, Device{Key: seen(7).Key, Addr: seen(7).Addr, Person: rauf.ID, Name: "Phone"}); !errors.Is(err, ErrDevicesFull) {
		t.Fatal(err)
	}
	if n := len(devices(t, s)); n != MaxDevices {
		t.Fatal(n)
	}
}

func TestReaddressMovesADeviceToAFreeAddress(t *testing.T) {
	s := open(t)
	rauf := must[Person](t)(addPerson(s, Details{Name: "Rauf"}))
	adopt(t, s, seen(4))
	d := must[Device](t)(enrol(s, Device{Key: seen(7).Key, Addr: seen(7).Addr, Person: rauf.ID, Name: "Phone"}))
	move := func(id string, to netip.Addr) (Device, error) {
		var out Device
		err := s.Update(func(tx *bolt.Tx) error { var err error; out, err = Readdress(tx, id, to); return err })
		return out, err
	}
	moved := must[Device](t)(move(d.ID, seen(9).Addr))
	if moved.ID != d.ID || moved.Key != d.Key || moved.Name != "Phone" || moved.Person != rauf.ID || moved.Addr != seen(9).Addr {
		t.Fatalf("%+v", moved)
	}
	if got := addrs(devices(t, s)); got != "10.77.0.4 10.77.0.9" {
		t.Fatal(got)
	}
	// Its own address again is no move at all.
	must[Device](t)(move(d.ID, seen(9).Addr))
	for name, c := range map[string]struct {
		id   string
		to   netip.Addr
		want error
	}{
		"another device's address": {d.ID, seen(4).Addr, ErrInput},
		"no address":               {d.ID, netip.Addr{}, ErrInput},
		"a zoned address":          {d.ID, netip.MustParseAddr("fe80::9%eth0"), ErrInput},
		"a device not there":       {strings.Repeat("d", 32), seen(10).Addr, ErrNoDevice},
	} {
		if _, err := move(c.id, c.to); !errors.Is(err, c.want) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if got := addrs(devices(t, s)); got != "10.77.0.4 10.77.0.9" {
		t.Fatal(got)
	}
}

func TestSetUntilGivesADeviceItsOwnEnd(t *testing.T) {
	s := open(t)
	adopt(t, s, seen(4))
	id := devices(t, s)[0].ID
	set := func(id string, until int64) (Device, Device, error) {
		var before, after Device
		err := s.Update(func(tx *bolt.Tx) error { var err error; before, after, err = SetUntil(tx, id, until, now); return err })
		return before, after, err
	}
	for _, until := range []int64{now.Unix() + 1, now.Add(MaxAhead).Unix(), 0} {
		before, after, err := set(id, until)
		if err != nil || after.Until != until || after.ID != id || devices(t, s)[0].Until != until {
			t.Fatalf("%d: %+v %+v %v", until, before, after, err)
		}
	}
	before, _, _ := set(id, now.Unix()+60)
	if before.Until != 0 {
		t.Fatalf("before %+v", before)
	}
	for _, until := range []int64{now.Unix(), now.Unix() - 1, -1, now.Add(MaxAhead).Unix() + 1, 1 << 62} {
		if _, _, err := set(id, until); !errors.Is(err, ErrUntil) {
			t.Fatalf("%d: %v", until, err)
		}
	}
	if devices(t, s)[0].Until != now.Unix()+60 {
		t.Fatal("a refused end was kept")
	}
	if _, _, err := set(strings.Repeat("d", 32), 0); !errors.Is(err, ErrNoDevice) {
		t.Fatal(err)
	}
}

func TestForgetDropsADeviceAndWhatBorteSentIt(t *testing.T) {
	s := open(t)
	adopt(t, s, seen(4), seen(5))
	kept := devices(t, s)
	_ = s.Update(func(tx *bolt.Tx) error {
		for _, d := range kept {
			if err := tx.Bucket(store.Grants).Put([]byte(d.ID), []byte("[]")); err != nil {
				return err
			}
		}
		return nil
	})
	var gone Device
	if err := s.Update(func(tx *bolt.Tx) error { var err error; gone, err = Forget(tx, kept[0].ID); return err }); err != nil || gone != kept[0] {
		t.Fatalf("%+v %v", gone, err)
	}
	_ = s.View(func(tx *bolt.Tx) error {
		if tx.Bucket(store.Grants).Get([]byte(kept[0].ID)) != nil || tx.Bucket(store.Grants).Get([]byte(kept[1].ID)) == nil {
			t.Fatal("the grants record stayed, or the other went")
		}
		return nil
	})
	if got := addrs(devices(t, s)); got != "10.77.0.5" {
		t.Fatal(got)
	}
	if err := s.Update(func(tx *bolt.Tx) error { _, err := Forget(tx, kept[0].ID); return err }); !errors.Is(err, ErrNoDevice) {
		t.Fatal(err)
	}
}

func TestAdoptTakesBorteNetdsEnd(t *testing.T) {
	s := open(t)
	end := now.Unix() + 7200
	ended := seen(5)
	ended.Until = end
	found, _ := adopt(t, s, seen(4), ended)
	if found[0].Until != 0 || found[1].Until != end {
		t.Fatalf("%+v", found)
	}
	// Root gave the first an end and took the second's away.
	first, second := seen(4), seen(5)
	first.Until = end + 1
	var moved []Device
	if err := s.Update(func(tx *bolt.Tx) error {
		var err error
		_, _, moved, err = Adopt(tx, []Seen{first, second}, now)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if len(moved) != 2 || moved[0].ID != found[0].ID || moved[0].Until != end+1 || moved[1].ID != found[1].ID || moved[1].Until != 0 {
		t.Fatalf("%+v", moved)
	}
	if kept := devices(t, s); kept[0].Until != end+1 || kept[1].Until != 0 || kept[0].ID != found[0].ID {
		t.Fatalf("%+v", kept)
	}
	// The same again moves nothing, and keeps each device as it was.
	if err := s.Update(func(tx *bolt.Tx) error {
		var err error
		_, _, moved, err = Adopt(tx, []Seen{first, second}, now)
		return err
	}); err != nil || len(moved) != 0 {
		t.Fatalf("%+v %v", moved, err)
	}
	// An end before 1970 is not one borte-netd gives.
	bad := seen(6)
	bad.Until = -1
	if err := s.Update(func(tx *bolt.Tx) error { _, _, _, err := Adopt(tx, []Seen{first, bad}, now); return err }); !errors.Is(err, ErrInput) {
		t.Fatal(err)
	}
}

func TestADeviceReachesUntilTheEarlierEnd(t *testing.T) {
	l := newReachLab(t)
	theirs := l.rauf.Until
	for name, c := range map[string]struct {
		own, want int64
	}{
		"no end of its own":   {0, theirs},
		"before the person's": {theirs - 600, theirs - 600},
		"after the person's":  {theirs + 600, theirs},
	} {
		_ = l.s.Update(func(tx *bolt.Tx) error { _, _, err := SetUntil(tx, l.laptop.ID, c.own, now); return err })
		got, err := reach(t, l.s, wide, now)
		if err != nil || len(got[l.laptop.ID]) != 4 {
			t.Fatalf("%s: %v %v", name, got, err)
		}
		for _, g := range got[l.laptop.ID] {
			if g.Until != c.want {
				t.Fatalf("%s: %s", name, said(got[l.laptop.ID]))
			}
		}
		var scopes map[string]Scope
		_ = l.s.View(func(tx *bolt.Tx) error { scopes, err = Scopes(tx, now); return err })
		if scopes[l.laptop.ID].Until != c.want || scopes[l.phone.ID].Until != theirs {
			t.Fatalf("%s: %+v", name, scopes)
		}
	}
	// Past its own end the device reaches nothing; its person's other device
	// still does.
	_ = l.s.Update(func(tx *bolt.Tx) error { _, _, err := SetUntil(tx, l.laptop.ID, now.Unix()+60, now); return err })
	for _, at := range []time.Time{now.Add(time.Minute), now.Add(time.Minute + time.Second)} {
		got, err := reach(t, l.s, wide, at)
		if err != nil || len(got[l.laptop.ID]) != 0 || len(got[l.phone.ID]) != 1 {
			t.Fatalf("at %v: %v %v", at, got, err)
		}
		var scopes map[string]Scope
		_ = l.s.View(func(tx *bolt.Tx) error { scopes, err = Scopes(tx, at); return err })
		if _, ok := scopes[l.laptop.ID]; ok {
			t.Fatalf("at %v: %+v", at, scopes)
		}
	}
	if got, _ := reach(t, l.s, wide, now.Add(time.Minute-time.Second)); len(got[l.laptop.ID]) != 4 || got[l.laptop.ID][0].Until != now.Unix()+60 {
		t.Fatalf("a second before: %s", said(got[l.laptop.ID]))
	}
	// A later end of its own widens what it reaches, as a fresh code asks.
	var before, after map[string]Scope
	_ = l.s.View(func(tx *bolt.Tx) error { var err error; before, err = Scopes(tx, now); return err })
	_ = l.s.Update(func(tx *bolt.Tx) error { _, _, err := SetUntil(tx, l.laptop.ID, 0, now); return err })
	_ = l.s.View(func(tx *bolt.Tx) error { var err error; after, err = Scopes(tx, now); return err })
	if w := Widened(before, after); len(w) != 1 || w[0] != l.laptop.ID {
		t.Fatalf("widened %v", w)
	}
	if w := Widened(after, before); len(w) != 0 {
		t.Fatalf("an earlier end widened %v", w)
	}
}

func TestEarliestTakesTheEarlierEnd(t *testing.T) {
	for _, c := range [][3]int64{{0, 0, 0}, {0, 5, 5}, {5, 0, 5}, {5, 9, 5}, {9, 5, 5}, {7, 7, 7}} {
		if got := Earliest(c[0], c[1]); got != c[2] {
			t.Fatalf("Earliest(%d, %d) = %d", c[0], c[1], got)
		}
	}
}
