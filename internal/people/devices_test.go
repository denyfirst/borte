package people

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/store"
)

// seen is a device borte-netd holds: key byte k at 10.77.0.k.
func seen(k byte) Seen {
	var key [32]byte
	key[0], key[31] = k, 1
	return Seen{Key: key, Addr: netip.AddrFrom4([4]byte{10, 77, 0, k})}
}

func adopt(t *testing.T, s *store.Store, all ...Seen) (found, gone []Device) {
	t.Helper()
	if err := s.Update(func(tx *bolt.Tx) error {
		var err error
		found, gone, _, err = Adopt(tx, all, now)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return found, gone
}

func devices(t *testing.T, s *store.Store) []Device {
	t.Helper()
	var out []Device
	if err := s.View(func(tx *bolt.Tx) error {
		var err error
		out, err = Devices(tx)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

func assign(s *store.Store, id, person, name string) (Device, error) {
	var d Device
	err := s.Update(func(tx *bolt.Tx) error {
		var err error
		_, d, err = Assign(tx, id, person, name)
		return err
	})
	return d, err
}

func addrs(ds []Device) string {
	out := make([]string, 0, len(ds))
	for _, d := range ds {
		out = append(out, d.Addr.String())
	}
	return strings.Join(out, " ")
}

func TestAdoptKeepsWhatBorteNetdHoldsAndDropsWhatItDoesNot(t *testing.T) {
	s := open(t)
	found, gone := adopt(t, s, seen(9), seen(3), seen(12))
	if addrs(found) != "10.77.0.3 10.77.0.9 10.77.0.12" || len(gone) != 0 {
		t.Fatalf("found %s, gone %d", addrs(found), len(gone))
	}
	kept := devices(t, s)
	if addrs(kept) != addrs(found) {
		t.Fatalf("kept %s", addrs(kept))
	}
	for i, d := range kept {
		if d.ID != found[i].ID || !store.ValidID([]byte(d.ID)) || d.Assigned() || d.Name != "" || d.Found != now.Unix() || d.Key != seen(d.Addr.As4()[3]).Key {
			t.Fatalf("%+v", d)
		}
	}
	// A read that finds the same devices changes nothing.
	if found, gone := adopt(t, s, seen(12), seen(3), seen(9)); len(found)+len(gone) != 0 {
		t.Fatalf("found %s, gone %s", addrs(found), addrs(gone))
	}
	// A device is known by its key and address together: a new key at a gone
	// device's address is a new device, and the gone one's grants go with it.
	p := must[Person](t)(addPerson(s, Details{Name: "Rauf"}))
	if _, err := assign(s, kept[0].ID, p.ID, "Laptop"); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *bolt.Tx) error { return SetSent(tx, kept[0].ID, []Grant{}) }); err != nil {
		t.Fatal(err)
	}
	other := seen(3)
	other.Key[1] = 7
	found, gone = adopt(t, s, other, seen(12))
	if len(found) != 1 || found[0].Key != other.Key || found[0].ID == kept[0].ID || found[0].Assigned() {
		t.Fatalf("found %+v", found)
	}
	if len(gone) != 2 || gone[0].ID != kept[0].ID || gone[0].Person != p.ID || gone[1].ID != kept[1].ID {
		t.Fatalf("gone %+v", gone)
	}
	if err := s.View(func(tx *bolt.Tx) error {
		if tx.Bucket(store.Grants).Get([]byte(kept[0].ID)) != nil {
			return errors.New("the gone device's grants stayed")
		}
		_, err := DeviceByID(tx, kept[0].ID)
		if !errors.Is(err, ErrNoDevice) {
			return fmt.Errorf("the gone device is still found: %v", err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if addrs(devices(t, s)) != "10.77.0.3 10.77.0.12" {
		t.Fatal(addrs(devices(t, s)))
	}
	// borte-netd holding nothing leaves nothing.
	if _, gone := adopt(t, s); len(gone) != 2 || len(devices(t, s)) != 0 {
		t.Fatalf("gone %d", len(gone))
	}
}

func TestAdoptRefusesWhatBorteNetdCannotHold(t *testing.T) {
	zoned := seen(5)
	zoned.Addr = netip.MustParseAddr("fe80::1%eth0")
	mapped := seen(5)
	mapped.Addr = netip.MustParseAddr("::ffff:10.77.0.5")
	nothing := seen(5)
	nothing.Addr = netip.Addr{}
	zero := seen(5)
	zero.Key = [32]byte{}
	unspecified := seen(5)
	unspecified.Addr = netip.IPv4Unspecified()
	sameKey := seen(6)
	sameKey.Key = seen(5).Key
	sameAddr := seen(6)
	sameAddr.Addr = seen(5).Addr
	for name, all := range map[string][]Seen{
		"a zoned address":          {zoned},
		"an IPv4 written as IPv6":  {mapped},
		"no address":               {nothing},
		"a zero key":               {zero},
		"the unspecified address":  {unspecified},
		"one key twice":            {seen(5), sameKey},
		"one address twice":        {seen(5), sameAddr},
		"the same device twice":    {seen(5), seen(5)},
		"good, then a bad one too": {seen(4), zero},
	} {
		s := open(t)
		adopt(t, s, seen(1))
		err := s.Update(func(tx *bolt.Tx) error { _, _, _, err := Adopt(tx, all, now); return err })
		if !errors.Is(err, ErrInput) || addrs(devices(t, s)) != "10.77.0.1" {
			t.Fatalf("%s: %v, kept %s", name, err, addrs(devices(t, s)))
		}
	}
	s := open(t)
	if err := s.Update(func(tx *bolt.Tx) error { _, _, _, err := Adopt(tx, []Seen{seen(1)}, time.Unix(0, 0)); return err }); !errors.Is(err, ErrInput) {
		t.Fatal(err)
	}
}

func TestAdoptKeepsAtMostMaxDevices(t *testing.T) {
	s := open(t)
	all := make([]Seen, 0, MaxDevices+1)
	for i := range MaxDevices + 1 {
		var key [32]byte
		key[0], key[1], key[31] = byte(i>>8), byte(i), 1
		all = append(all, Seen{Key: key, Addr: netip.AddrFrom4([4]byte{10, 77, byte(i >> 8), byte(i)})})
	}
	// borte-netd lists them in its own order; the lowest addresses are kept.
	down := slices.Clone(all)
	slices.Reverse(down)
	var found []Device
	if err := s.Update(func(tx *bolt.Tx) error {
		var err error
		if found, _, _, err = Adopt(tx, down, now); !errors.Is(err, ErrDevicesFull) {
			return fmt.Errorf("adopting one too many: %v", err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	kept := devices(t, s)
	if len(found) != MaxDevices || len(kept) != MaxDevices || kept[len(kept)-1].Addr != all[MaxDevices-1].Addr {
		t.Fatalf("found %d, kept %d", len(found), len(kept))
	}
	// The one left out waits: the next read still finds no room for it,
	// and keeps every device it has.
	if err := s.Update(func(tx *bolt.Tx) error {
		f, g, _, err := Adopt(tx, all, now)
		if !errors.Is(err, ErrDevicesFull) || len(f)+len(g) != 0 {
			return fmt.Errorf("found %d, gone %d: %v", len(f), len(g), err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	// Once one leaves, the one that waited is kept.
	if found, gone := adopt(t, s, all[1:]...); len(found) != 1 || found[0].Addr != all[MaxDevices].Addr || len(gone) != 1 {
		t.Fatalf("found %d, gone %d", len(found), len(gone))
	}
}

func TestAssignGivesADeviceAPersonAndAName(t *testing.T) {
	s := open(t)
	adopt(t, s, seen(1), seen(2), seen(3), seen(4))
	kept := devices(t, s)
	rauf := must[Person](t)(addPerson(s, Details{Name: "Rauf"}))
	aysel := must[Person](t)(addPerson(s, Details{Name: "Aysel"}))
	var before Device
	err := s.Update(func(tx *bolt.Tx) error {
		var err error
		before, _, err = Assign(tx, kept[0].ID, rauf.ID, "Rauf's laptop")
		return err
	})
	if err != nil || before != kept[0] {
		t.Fatalf("%+v %v", before, err)
	}
	d := must[Device](t)(assign(s, kept[1].ID, rauf.ID, "Phone"))
	if d.Person != rauf.ID || d.Name != "Phone" || d.Key != kept[1].Key || d.Addr != kept[1].Addr || d.Found != kept[1].Found {
		t.Fatalf("%+v", d)
	}
	// One person's devices have names of their own in any case; another
	// person may use the same name.
	if _, err := assign(s, kept[2].ID, rauf.ID, "PHONE"); !errors.Is(err, ErrDeviceTaken) {
		t.Fatal(err)
	}
	must[Device](t)(assign(s, kept[2].ID, aysel.ID, "Phone"))
	// A device someone holds is not given again: not to someone else, and
	// not to its holder under another name.
	for _, who := range []string{aysel.ID, rauf.ID} {
		var was Device
		err := s.Update(func(tx *bolt.Tx) error {
			var err error
			was, _, err = Assign(tx, kept[0].ID, who, "Laptop")
			return err
		})
		if !errors.Is(err, ErrDeviceHeld) || was.Person != rauf.ID {
			t.Fatalf("%+v %v", was, err)
		}
	}
	var raufs, aysels, none []Device
	_ = s.View(func(tx *bolt.Tx) error {
		raufs, _ = Held(tx, rauf.ID)
		aysels, _ = Held(tx, aysel.ID)
		none, _ = Held(tx, "")
		return nil
	})
	if addrs(raufs) != "10.77.0.1 10.77.0.2" || raufs[0].Name != "Rauf's laptop" || addrs(aysels) != "10.77.0.3" {
		t.Fatalf("Rauf %s, Aysel %s", addrs(raufs), addrs(aysels))
	}
	// No one holds a device no one was given.
	if len(none) != 0 {
		t.Fatalf("%d held by no one", len(none))
	}
}

func TestAssignRefusesWhatCannotBeGiven(t *testing.T) {
	s := open(t)
	adopt(t, s, seen(1))
	id := devices(t, s)[0].ID
	rauf := must[Person](t)(addPerson(s, Details{Name: "Rauf"}))
	for _, c := range []struct {
		id, person, name string
		want             error
	}{
		{"", rauf.ID, "Laptop", ErrNoDevice},
		{"short", rauf.ID, "Laptop", ErrNoDevice},
		{strings.Repeat("a", 32), rauf.ID, "Laptop", ErrNoDevice},
		{id, rauf.ID, "", ErrName},
		{id, rauf.ID, "   ", ErrName},
		{id, rauf.ID, strings.Repeat("x", 65), ErrName},
		{id, rauf.ID, "Lap\ttop", ErrName},
		{id, "", "Laptop", ErrNoPerson},
		{id, "short", "Laptop", ErrNoPerson},
		{id, strings.Repeat("a", 32), "Laptop", ErrNoPerson},
		{id, id, "Laptop", ErrNoPerson},
	} {
		var before Device
		err := s.Update(func(tx *bolt.Tx) error {
			var err error
			before, _, err = Assign(tx, c.id, c.person, c.name)
			return err
		})
		if !errors.Is(err, c.want) {
			t.Fatalf("%q %q %q: %v", c.id, c.person, c.name, err)
		}
		// A refusal still says which device it was, when there is one.
		if c.want != ErrNoDevice && before.ID != id {
			t.Fatalf("%q: %+v", c.name, before)
		}
	}
	if devices(t, s)[0].Assigned() {
		t.Fatal("a refusal assigned the device")
	}
}

func TestRemovingAPersonLeavesTheirDevicesWithNoOne(t *testing.T) {
	s := open(t)
	adopt(t, s, seen(1), seen(2), seen(3))
	kept := devices(t, s)
	rauf := must[Person](t)(addPerson(s, Details{Name: "Rauf"}))
	aysel := must[Person](t)(addPerson(s, Details{Name: "Aysel"}))
	must[Device](t)(assign(s, kept[0].ID, rauf.ID, "Laptop"))
	must[Device](t)(assign(s, kept[1].ID, rauf.ID, "Phone"))
	must[Device](t)(assign(s, kept[2].ID, aysel.ID, "Laptop"))
	if err := s.Update(func(tx *bolt.Tx) error { _, err := Remove(tx, rauf.ID); return err }); err != nil {
		t.Fatal(err)
	}
	after := devices(t, s)
	if after[0].Assigned() || after[0].Name != "" || after[1].Assigned() || after[1].Name != "" {
		t.Fatalf("%+v", after)
	}
	if after[2].Person != aysel.ID || after[2].Name != "Laptop" {
		t.Fatalf("Aysel's device changed: %+v", after[2])
	}
	// Each device stays enrolled, under its own ID, as it was found.
	for i, d := range after[:2] {
		if d.ID != kept[i].ID || d.Key != kept[i].Key || d.Found != kept[i].Found {
			t.Fatalf("%+v", d)
		}
	}
}

func TestADamagedDeviceRecordFailsTheList(t *testing.T) {
	id := strings.Repeat("a", 32)
	person := strings.Repeat("b", 32)
	key := base64.StdEncoding.EncodeToString(append([]byte{1}, make([]byte, 31)...))
	good := `{"key":"` + key + `","addr":"10.77.0.4","person":"` + person + `","name":"Laptop","found":1800000000}`
	free := `{"key":"` + key + `","addr":"10.77.0.4","person":"","name":"","found":1800000000}`
	for _, bad := range []string{
		`{}`,
		`not JSON`,
		good + `{}`,
		strings.Replace(good, `}`, `,"admin":true}`, 1),
		strings.Replace(good, key, base64.StdEncoding.EncodeToString(make([]byte, 32)), 1),
		strings.Replace(good, key, base64.StdEncoding.EncodeToString(make([]byte, 31)), 1),
		strings.Replace(good, key, base64.RawStdEncoding.EncodeToString(append([]byte{1}, make([]byte, 31)...)), 1),
		strings.Replace(good, key, strings.ReplaceAll(key, "A", "-"), 1),
		// The same bytes, with padding bits set: only one form is a key.
		strings.Replace(good, key, key[:42]+"B=", 1),
		strings.Replace(good, `10.77.0.4`, `::ffff:10.77.0.4`, 1),
		strings.Replace(good, `10.77.0.4`, `fd00::0004`, 1),
		strings.Replace(good, `10.77.0.4`, `fe80::4%eth0`, 1),
		strings.Replace(good, `10.77.0.4`, `0.0.0.0`, 1),
		strings.Replace(good, `10.77.0.4`, ``, 1),
		strings.Replace(good, `"found":1800000000`, `"found":0`, 1),
		strings.Replace(good, `"found":1800000000`, `"found":-1`, 1),
		strings.Replace(good, `"found":1800000000`, `"found":1800000000,"until":-1`, 1),
		strings.Replace(good, `"found":1800000000`, `"found":1800000000,"until":"soon"`, 1),
		strings.Replace(good, `"found":1800000000`, `"found":1800000000,"seen":-1`, 1),
		strings.Replace(good, `"found":1800000000`, `"found":1800000000,"seen":"now"`, 1),
		strings.Replace(good, `"found":1800000000`, `"found":1800000000,"seen":1.5`, 1),
		strings.Replace(good, `"name":"Laptop"`, `"name":""`, 1),
		strings.Replace(good, `"name":"Laptop"`, `"name":"Lap\ttop"`, 1),
		strings.Replace(good, `"`+person+`"`, `"x"`, 1),
		strings.Replace(free, `"name":""`, `"name":"Laptop"`, 1),
		good + strings.Repeat(" ", maxRecord),
	} {
		s := open(t)
		_ = s.Update(func(tx *bolt.Tx) error { return tx.Bucket(store.Devices).Put([]byte(id), []byte(bad)) })
		err := s.View(func(tx *bolt.Tx) error { _, err := Devices(tx); return err })
		if !errors.Is(err, ErrDeviceRecord) {
			t.Fatalf("%q: %v", bad, err)
		}
		if err := s.View(func(tx *bolt.Tx) error { _, err := DeviceByID(tx, id); return err }); !errors.Is(err, ErrDeviceRecord) {
			t.Fatalf("%q by ID: %v", bad, err)
		}
	}
	for _, ok := range []string{good, free, strings.Replace(good, `"found":1800000000`, `"found":1800000000,"until":1800003600`, 1),
		strings.Replace(good, `"found":1800000000`, `"found":1800000000,"seen":1800000600`, 1)} {
		s := open(t)
		_ = s.Update(func(tx *bolt.Tx) error { return tx.Bucket(store.Devices).Put([]byte(id), []byte(ok)) })
		if d := devices(t, s); len(d) != 1 || d[0].Addr.String() != "10.77.0.4" || d[0].Key[0] != 1 {
			t.Fatalf("%q: %+v", ok, d)
		}
		// The same record under a key Borte never writes is damage.
		_ = s.Update(func(tx *bolt.Tx) error { return tx.Bucket(store.Devices).Put([]byte("short"), []byte(ok)) })
		if err := s.View(func(tx *bolt.Tx) error { _, err := Devices(tx); return err }); !errors.Is(err, ErrDeviceRecord) {
			t.Fatalf("%q under a short key: %v", ok, err)
		}
		if err := s.View(func(tx *bolt.Tx) error { _, err := DeviceByID(tx, "short"); return err }); !errors.Is(err, ErrNoDevice) {
			t.Fatalf("%q by a short key: %v", ok, err)
		}
	}
	// What Adopt and Assign write reads back exactly.
	s := open(t)
	adopt(t, s, seen(4), Seen{Key: seen(5).Key, Addr: netip.MustParseAddr("fd00:77::5")})
	p := must[Person](t)(addPerson(s, Details{Name: "Rauf"}))
	must[Device](t)(assign(s, devices(t, s)[0].ID, p.ID, "Laptop"))
	if d := devices(t, s); len(d) != 2 || d[1].Addr.String() != "fd00:77::5" || d[0].Name != "Laptop" {
		t.Fatalf("%+v", d)
	}
}

// shook is what borte-netd reports of the device seen(k): a handshake at
// h, Unix seconds.
func shook(k byte, h int64) Shook {
	s := seen(k)
	return Shook{Key: s.Key, Addr: s.Addr, Handshake: h}
}

func saw(t *testing.T, s *store.Store, at time.Time, reported ...Shook) int {
	t.Helper()
	var n int
	if err := s.Update(func(tx *bolt.Tx) error {
		var err error
		n, err = Saw(tx, reported, at)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return n
}

func seenOf(t *testing.T, s *store.Store) map[string]int64 {
	t.Helper()
	out := map[string]int64{}
	for _, d := range devices(t, s) {
		out[d.Addr.String()] = d.Seen
	}
	return out
}

// Saw keeps each device's latest handshake, so its last contact outlives
// a restart that starts the kernel's count again: the first one at once,
// later ones once they are SeenStep or more past the kept one. Nothing
// lowers what is kept, one in the future is kept as now, and a handshake
// reported for a key at another address, or for no kept device, changes
// nothing. SawDue says beforehand whether Saw would write.
func TestSawKeepsEachDevicesLatestHandshakeAcrossRestarts(t *testing.T) {
	s := open(t)
	adopt(t, s, seen(1), seen(2), seen(3))
	step := int64(SeenStep / time.Second)
	t0 := now.Unix() - 3600
	due := func(at time.Time, reported ...Shook) bool {
		var out bool
		_ = s.View(func(tx *bolt.Tx) error {
			kept, err := Devices(tx)
			out = SawDue(kept, reported, at)
			return err
		})
		return out
	}
	// The first handshake is kept at once; a device with none keeps 0.
	if !due(now, shook(1, t0), shook(2, 0)) || saw(t, s, now, shook(1, t0), shook(2, 0)) != 1 {
		t.Fatal("the first handshake was not kept at once")
	}
	if got := seenOf(t, s); got["10.77.0.1"] != t0 || got["10.77.0.2"] != 0 || got["10.77.0.3"] != 0 {
		t.Fatalf("after the first: %v", got)
	}
	// A later one inside SeenStep waits; one SeenStep past is kept.
	if due(now, shook(1, t0+step-1)) || saw(t, s, now, shook(1, t0+step-1)) != 0 || seenOf(t, s)["10.77.0.1"] != t0 {
		t.Fatal("a handshake inside SeenStep was written")
	}
	if !due(now, shook(1, t0+step)) || saw(t, s, now, shook(1, t0+step)) != 1 || seenOf(t, s)["10.77.0.1"] != t0+step {
		t.Fatal("a handshake SeenStep past the kept one was not kept")
	}
	// A restart: the kernel reports none, or an older one. Nothing is lowered.
	for _, h := range []int64{0, -5, t0} {
		if due(now, shook(1, h)) || saw(t, s, now, shook(1, h)) != 0 || seenOf(t, s)["10.77.0.1"] != t0+step {
			t.Fatalf("a handshake of %d lowered or rewrote the kept one", h)
		}
	}
	// One in the future is kept as now.
	if saw(t, s, now, shook(3, now.Unix()+86400)) != 1 || seenOf(t, s)["10.77.0.3"] != now.Unix() {
		t.Fatalf("a future handshake: %v", seenOf(t, s))
	}
	// The same key at another address, and a device Borte does not keep,
	// change nothing.
	moved := shook(2, now.Unix())
	moved.Addr = netip.MustParseAddr("10.77.0.99")
	if due(now, moved, shook(9, now.Unix())) || saw(t, s, now, moved, shook(9, now.Unix())) != 0 || seenOf(t, s)["10.77.0.2"] != 0 {
		t.Fatalf("a handshake for another device was kept: %v", seenOf(t, s))
	}
	// What is kept is read back whole, with the rest of the record.
	if d := devices(t, s); d[0].Found != now.Unix() || d[0].Key != seen(1).Key {
		t.Fatalf("the record lost its other fields: %+v", d[0])
	}
	// A clock before 1970 is refused.
	if err := s.Update(func(tx *bolt.Tx) error { _, err := Saw(tx, nil, time.Unix(0, 0)); return err }); !errors.Is(err, ErrInput) {
		t.Fatalf("a zero clock: %v", err)
	}
}
