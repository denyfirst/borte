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
