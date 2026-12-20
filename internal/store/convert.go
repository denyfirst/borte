package store

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	bolt "go.etcd.io/bbolt"
)

// conversions take a file from the version that keys them to the next one.
// Each runs in the transaction that opens the file, so a file converts
// whole or not at all. Each is written against the layouts of its two
// versions as they were, which no later change may touch: a conversion
// never reads a record through the code that reads today's.
var conversions = map[uint32]func(*bolt.Tx) error{
	1: fromVersion1,
	2: fromVersion2,
	3: fromVersion3,
	4: fromVersion4,
	5: fromVersion5,
}

// ConvertedWindowHours is the window version 2 gives every group it
// converts: the default the owner chose (ADR 0010).
const ConvertedWindowHours = 10

// errShape is a record an earlier version did not write.
var errShape = errors.New("a record is not as its version wrote it")

// group1 is a group as version 1 kept it, and group2 as version 2 does.
// Their name and places are copied as written, never decoded, so no value
// changes on the way.
type group1 struct {
	Name   json.RawMessage `json:"name"`
	Places json.RawMessage `json:"places"`
	Added  int64           `json:"added"`
}

type group2 struct {
	Name        json.RawMessage `json:"name"`
	Places      json.RawMessage `json:"places"`
	AlwaysOpen  json.RawMessage `json:"always_open"`
	WindowHours int             `json:"window_hours"`
	Added       int64           `json:"added"`
}

// fromVersion1 gives every group a window of ConvertedWindowHours and keeps
// every place it opens always open. Until version 2 every place was always
// open, so the conversion cuts no one off; the admin then chooses what
// needs a code.
func fromVersion1(tx *bolt.Tx) error {
	b := tx.Bucket(Groups)
	type kept struct{ k, v []byte }
	var out []kept
	err := b.ForEach(func(k, v []byte) error {
		var g group1
		d := json.NewDecoder(bytes.NewReader(v))
		d.DisallowUnknownFields()
		if err := d.Decode(&g); err != nil || d.Decode(&struct{}{}) != io.EOF || g.Name == nil || g.Places == nil {
			return fmt.Errorf("the group %q: %w", k, errShape)
		}
		w, err := json.Marshal(group2{Name: g.Name, Places: g.Places, AlwaysOpen: g.Places, WindowHours: ConvertedWindowHours, Added: g.Added})
		if err != nil {
			return err
		}
		out = append(out, kept{bytes.Clone(k), w})
		return nil
	})
	if err != nil {
		return err
	}
	// bbolt does not let a bucket change while ForEach walks it.
	for _, g := range out {
		if err := b.Put(g.k, g.v); err != nil {
			return err
		}
	}
	return nil
}

// fromVersion2 makes the bucket of people's codes, empty: no one had a
// code before version 3.
func fromVersion2(tx *bolt.Tx) error {
	_, err := tx.CreateBucket(Codes)
	return err
}

// fromVersion3 makes the buckets of passkeys and their owners' handles,
// empty: no one had a passkey before version 4.
func fromVersion3(tx *bolt.Tx) error {
	if _, err := tx.CreateBucket(Passkeys); err != nil {
		return err
	}
	_, err := tx.CreateBucket(PasskeyHandles)
	return err
}

// place4 is a place as version 4 kept it, and place5 as version 5 does,
// with its icon. Every field but the ports and the protocol is copied as
// written, never decoded; those two are read only to guess the icon, and
// copied as written too.
type place4 struct {
	Name    json.RawMessage `json:"name"`
	Proto   json.RawMessage `json:"proto"`
	Network json.RawMessage `json:"network"`
	Ports   json.RawMessage `json:"ports"`
	Added   json.RawMessage `json:"added"`
}

type place5 struct {
	Name    json.RawMessage `json:"name"`
	Icon    string          `json:"icon"`
	Proto   json.RawMessage `json:"proto"`
	Network json.RawMessage `json:"network"`
	Ports   json.RawMessage `json:"ports"`
	Added   json.RawMessage `json:"added"`
}

// icons4 are the icons version 4 showed for a place on one TCP port, as
// Borte guessed them then. LDAP's book is not among them: version 5 has no
// book, and a place over LDAP gets the plain icon, as any other place does.
var icons4 = map[uint16]string{
	22: "i-terminal", 80: "i-globe", 443: "i-globe", 445: "i-folder", 631: "i-printer",
	3389: "i-monitor", 5900: "i-monitor", 5432: "i-database", 3306: "i-database", 1433: "i-database",
	2049: "i-folder", 9418: "i-git", 27017: "i-database",
}

// guess4 is the icon version 5 gives a place version 4 kept: the one Borte
// showed for its ports.
func guess4(proto uint8, ports [][2]uint16) string {
	const tcp = 6
	switch {
	case proto != tcp:
	case len(ports) == 2 && ports[0] == [2]uint16{80, 80} && ports[1] == [2]uint16{443, 443}:
		return "i-globe"
	case len(ports) == 1 && ports[0][0] == ports[0][1] && icons4[ports[0][0]] != "":
		return icons4[ports[0][0]]
	}
	return "i-places"
}

// fromVersion4 gives every place the icon Borte showed for it, so no page
// changes; the admin chooses the icon of each place added after.
func fromVersion4(tx *bolt.Tx) error {
	b := tx.Bucket(Places)
	type kept struct{ k, v []byte }
	var out []kept
	err := b.ForEach(func(k, v []byte) error {
		var p place4
		d := json.NewDecoder(bytes.NewReader(v))
		d.DisallowUnknownFields()
		if err := d.Decode(&p); err != nil || d.Decode(&struct{}{}) != io.EOF ||
			p.Name == nil || p.Proto == nil || p.Network == nil || p.Ports == nil || p.Added == nil {
			return fmt.Errorf("the place %q: %w", k, errShape)
		}
		var proto uint8
		var ports [][2]uint16
		if json.Unmarshal(p.Proto, &proto) != nil || json.Unmarshal(p.Ports, &ports) != nil {
			return fmt.Errorf("the place %q: %w", k, errShape)
		}
		w, err := json.Marshal(place5{Name: p.Name, Icon: guess4(proto, ports), Proto: p.Proto, Network: p.Network, Ports: p.Ports, Added: p.Added})
		if err != nil {
			return err
		}
		out = append(out, kept{bytes.Clone(k), w})
		return nil
	})
	if err != nil {
		return err
	}
	// bbolt does not let a bucket change while ForEach walks it.
	for _, p := range out {
		if err := b.Put(p.k, p.v); err != nil {
			return err
		}
	}
	return nil
}

// fromVersion5 makes the bucket of web places' apps, empty: version 6 may
// also keep places Borte opens, and every place version 5 kept is one
// devices connect to, as it stays (ADR 0006).
func fromVersion5(tx *bolt.Tx) error {
	_, err := tx.CreateBucket(Backends)
	return err
}
