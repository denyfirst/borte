package ceilings

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/ceiling"
	"github.com/denyfirst/borte/internal/store"
	"github.com/denyfirst/borte/internal/store/storetest"
)

func open(t *testing.T) *store.Store {
	t.Helper()
	db, err := store.Open(storetest.Dir(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func limit(t *testing.T, lines ...string) *ceiling.Ceiling {
	t.Helper()
	c, err := ceiling.Parse([]byte("borte-ceiling v1\nallow " + strings.Join(lines, "\nallow ") + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func networks(all ...string) (out []netip.Prefix) {
	for _, p := range all {
		out = append(out, netip.MustParsePrefix(p))
	}
	return out
}

func note(t *testing.T, db *store.Store, c *ceiling.Ceiling, sends []netip.Prefix, at int64) (changed []ceiling.Change, unread error) {
	t.Helper()
	if err := db.Update(func(tx *bolt.Tx) error {
		changed, unread = Note(tx, c, sends, time.Unix(at, 0))
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return changed, unread
}

func read(t *testing.T, db *store.Store) (s State) {
	t.Helper()
	if err := db.View(func(tx *bolt.Tx) (err error) { s, err = Read(tx); return err }); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestAChangeOfTheCeilingIsNoticedOnce(t *testing.T) {
	db := open(t)
	first := limit(t, "10.20.0.0/16 tcp 22,443")
	if c, err := note(t, db, first, networks("10.77.0.0/24", "10.20.0.0/16"), 100); len(c) != 0 || err != nil {
		t.Fatalf("the first time: %+v, %v", c, err)
	}
	if c, err := note(t, db, first, networks("10.77.0.0/24", "10.20.0.0/16"), 200); len(c) != 0 || err != nil {
		t.Fatalf("the same: %+v, %v", c, err)
	}
	second := limit(t, "10.20.0.0/16 tcp 443", "10.30.0.0/24 tcp 5432")
	c, err := note(t, db, second, networks("10.77.0.0/24", "10.20.0.0/16", "10.30.0.0/24"), 300)
	if err != nil || len(c) != 2 || c[0].Fate != ceiling.Went || c[0].Ports[0].First != 22 || c[1].Fate != ceiling.Came || c[1].Network != netip.MustParsePrefix("10.30.0.0/24") {
		t.Fatalf("a change: %+v, %v", c, err)
	}
	if c, _ := note(t, db, second, networks("10.77.0.0/24", "10.20.0.0/16", "10.30.0.0/24"), 400); len(c) != 0 {
		t.Fatalf("told again: %+v", c)
	}
}

// A device sends to what the ceiling was when it was added, for ever. The gate
// keeps since when that is so of each network.
func TestTheGateKnowsWhichDevicesSendWhere(t *testing.T) {
	db := open(t)
	old := netip.MustParsePrefix("10.20.3.7/32")
	if _, sends := read(t, db).Sends(100, old); !sends {
		t.Fatal("before anything is known, a device is said not to send")
	}
	note(t, db, limit(t, "10.20.0.0/16 tcp 22"), networks("10.77.0.0/24", "10.20.0.0/16"), 1000)
	is := func(when string, found int64, place, network string, want bool) {
		t.Helper()
		got, sends := read(t, db).Sends(found, netip.MustParsePrefix(place))
		if sends != want || network != "" && got != netip.MustParsePrefix(network) || network == "" && got.IsValid() {
			t.Errorf("%s: a device of %d to %s: %v, %v", when, found, place, got, sends)
		}
	}
	is("at first", 500, "10.20.3.7/32", "10.20.0.0/16", true)
	is("at first", 500, "10.30.0.5/32", "", false)

	// A network comes: only devices added from then on send to it.
	note(t, db, limit(t, "10.20.0.0/16 tcp 22", "10.30.0.0/24 tcp 22"), networks("10.77.0.0/24", "10.20.0.0/16", "10.30.0.0/24"), 2000)
	is("one came", 500, "10.20.3.7/32", "10.20.0.0/16", true)
	is("one came", 1999, "10.30.0.5/32", "10.30.0.0/24", false)
	is("one came", 2000, "10.30.0.5/32", "10.30.0.0/24", true)

	// A wider one takes in both: older devices still send to what they knew.
	note(t, db, limit(t, "10.0.0.0/8 tcp 22"), networks("10.77.0.0/24", "10.0.0.0/8"), 3000)
	is("a wider one", 500, "10.20.3.7/32", "10.20.0.0/16", true)
	is("a wider one", 500, "10.30.0.5/32", "10.30.0.0/24", false)
	is("a wider one", 2500, "10.30.0.5/32", "10.30.0.0/24", true)
	is("a wider one", 2500, "10.99.0.1/32", "10.0.0.0/8", false)
	is("a wider one", 3000, "10.99.0.1/32", "10.0.0.0/8", true)

	// A narrower one keeps the day of what it was part of.
	note(t, db, limit(t, "10.30.0.0/25 tcp 22", "10.99.0.0/16 tcp 22"), networks("10.77.0.0/24", "10.30.0.0/25", "10.99.0.0/16"), 4000)
	is("a narrower one", 1999, "10.30.0.5/32", "10.30.0.0/25", false)
	is("a narrower one", 2000, "10.30.0.5/32", "10.30.0.0/25", true)
	is("a narrower one", 3000, "10.99.0.1/32", "10.99.0.0/16", true)

	// One that left and came back is new: devices added while it was gone do
	// not send to it. Those of before do, and are said not to: that errs to
	// the side of the look, never of a wrong promise.
	note(t, db, limit(t, "10.99.0.0/16 tcp 22"), networks("10.77.0.0/24", "10.99.0.0/16"), 5000)
	note(t, db, limit(t, "10.99.0.0/16 tcp 22", "10.30.0.0/25 tcp 22"), networks("10.77.0.0/24", "10.99.0.0/16", "10.30.0.0/25"), 6000)
	is("one came back", 5500, "10.30.0.5/32", "10.30.0.0/25", false)
	is("one came back", 6000, "10.30.0.5/32", "10.30.0.0/25", true)
}

func TestADamagedStateIsRefusedAndBegunAnew(t *testing.T) {
	good := limit(t, "10.20.0.0/16 tcp 22")
	for _, kept := range []string{
		"", "{", `{"last":""}`, `{"last":"borte-ceiling v2\n"}`, `{"last":"borte-ceiling v1\nallow 127.0.0.0/8 tcp 22\n"}`,
		`{"last":"borte-ceiling v1\n","more":1}`, `{"last":"borte-ceiling v1\n","ways":[{"network":"10.20.0.1/16"}]}`,
		`{"last":"borte-ceiling v1\n","ways":[{"since":1}]}`, `{"last":"borte-ceiling v1\n","ways":[{"network":"10.20.0.0/16","since":-1}]}`,
		`{"last":"borte-ceiling v1\n","ways":[` + strings.Repeat(`{"network":"10.20.0.0/16"},`, maxWays) + `{"network":"10.20.0.0/16"}]}`,
	} {
		db := open(t)
		if err := db.Update(func(tx *bolt.Tx) error { return tx.Bucket(store.Meta).Put(key, []byte(kept)) }); err != nil {
			t.Fatal(err)
		}
		if err := db.View(func(tx *bolt.Tx) error { _, err := Read(tx); return err }); !errors.Is(err, ErrState) {
			t.Errorf("%.60q: %v", kept, err)
			continue
		}
		if c, err := note(t, db, good, networks("10.20.0.0/16"), 100); len(c) != 0 || !errors.Is(err, ErrState) {
			t.Errorf("%.60q begun anew: %+v, %v", kept, c, err)
		}
		if s := read(t, db); s.Last != string(good.Marshal()) || !slices.Equal(s.Ways, []Way{{Network: netip.MustParsePrefix("10.20.0.0/16")}}) {
			t.Errorf("%.60q left %+v", kept, s)
		}
	}
}

// The state stays small whatever root does with the ceiling, and what is kept
// of it can be read again.
func TestTheStateNeverOutgrowsItsBound(t *testing.T) {
	db := open(t)
	c := limit(t, "10.20.0.0/16 tcp 22")
	wide := netip.MustParsePrefix("2001:db8::/64")
	for i := range 12 { // each time one twice as wide, and what it takes in next
		sends := []netip.Prefix{wide}
		beside := wide.Addr().As16()
		beside[(wide.Bits()-1)/8] ^= 0x80 >> ((wide.Bits() - 1) % 8)
		for j := range 62 {
			beside[15] = byte(j)
			sends = append(sends, netip.PrefixFrom(netip.AddrFrom16(beside), 128))
		}
		note(t, db, c, sends, int64(i+1))
		wide = netip.PrefixFrom(wide.Addr(), wide.Bits()-1).Masked()
	}
	note(t, db, c, []netip.Prefix{wide}, 100)
	if s := read(t, db); len(s.Ways) != maxWays || s.Ways[0] != (Way{wide, 100}) {
		t.Fatalf("%d networks, the first %v", len(s.Ways), s.Ways[0])
	}
}
