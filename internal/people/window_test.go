package people

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/places"
	"github.com/denyfirst/borte/internal/store"
	"github.com/denyfirst/borte/internal/store/storetest"
)

// A group keeps the window an admin chose and the places it keeps always
// open, and a change replaces both.
func TestAGroupKeepsItsWindowAndAlwaysOpenPlaces(t *testing.T) {
	s := open(t)
	files := place(t, s, "File server", "10.20.1.20:445")
	wiki := place(t, s, "Wiki", "10.20.2.10:443")
	printer := place(t, s, "Printer", "10.20.3.5:631")
	for i, w := range Windows {
		g := must[Group](t)(addGroup(s, Opening{Name: "Group " + string(rune('A'+i)), Places: []string{wiki, files, printer}, AlwaysOpen: []string{printer, files}, Window: w}))
		want := slices.Sorted(slices.Values([]string{files, printer}))
		if g.Window != w || !slices.Equal(g.AlwaysOpen, want) {
			t.Fatalf("%+v", g)
		}
		got := groups(t, s)[i]
		if got.ID != g.ID || got.Window != w || !slices.Equal(got.AlwaysOpen, want) {
			t.Fatalf("read back: %+v", got)
		}
		if !got.KeepsOpen(files) || !got.KeepsOpen(printer) || got.KeepsOpen(wiki) || !got.Opens(wiki) {
			t.Fatalf("%+v", got)
		}
		_ = s.View(func(tx *bolt.Tx) error {
			var r map[string]any
			if err := json.Unmarshal(tx.Bucket(store.Groups).Get([]byte(g.ID)), &r); err != nil || r["window_hours"] != float64(w/time.Hour) || len(r) != 5 {
				t.Fatalf("%v %v", r, err)
			}
			return nil
		})
	}
	// A change replaces the window and the places kept open.
	first := groups(t, s)[0]
	var after Group
	if err := s.Update(func(tx *bolt.Tx) (err error) {
		_, _, after, err = ChangeGroup(tx, first.ID, Opening{Name: first.Name, Places: []string{wiki, files}, AlwaysOpen: []string{wiki}, Window: 24 * time.Hour})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if after.Window != 24*time.Hour || !slices.Equal(after.AlwaysOpen, []string{wiki}) || groups(t, s)[0].KeepsOpen(files) {
		t.Fatalf("%+v", after)
	}
	// Nothing kept open: every place needs a code.
	g := must[Group](t)(addGroup(s, Opening{Name: "Locked", Places: []string{wiki}, Window: time.Hour}))
	if g.AlwaysOpen == nil || len(g.AlwaysOpen) != 0 || g.KeepsOpen(wiki) {
		t.Fatalf("%+v", g)
	}
}

// A window that is not one of the four, or a place kept open that the group
// does not open, is refused, and nothing is written.
func TestAGroupRefusesAWindowOrAlwaysOpenPlaceItCannotHave(t *testing.T) {
	s := open(t)
	files := place(t, s, "File server", "10.20.1.20:445")
	wiki := place(t, s, "Wiki", "10.20.2.10:443")
	ops := must[Group](t)(addGroup(s, Opening{Name: "Ops", Places: []string{files}, AlwaysOpen: []string{files}, Window: 4 * time.Hour}))
	gone := "0123456789abcdef0123456789abcdef"
	for _, c := range []struct {
		o    Opening
		want error
	}{
		{Opening{Name: "Support"}, ErrWindow},
		{Opening{Name: "Support", Window: 2 * time.Hour}, ErrWindow},
		{Opening{Name: "Support", Window: 25 * time.Hour}, ErrWindow},
		{Opening{Name: "Support", Window: -10 * time.Hour}, ErrWindow},
		{Opening{Name: "Support", Window: 10*time.Hour + time.Nanosecond}, ErrWindow},
		{Opening{Name: "Support", Window: 10 * time.Minute}, ErrWindow},
		{Opening{Name: "Support", Window: 1 << 62}, ErrWindow},
		{Opening{Name: "Support", Window: DefaultWindow, AlwaysOpen: []string{wiki}}, ErrAlwaysOpen},
		{Opening{Name: "Support", Window: DefaultWindow, Places: []string{files}, AlwaysOpen: []string{wiki}}, ErrAlwaysOpen},
		{Opening{Name: "Support", Window: DefaultWindow, Places: []string{files}, AlwaysOpen: []string{gone}}, ErrAlwaysOpen},
		{Opening{Name: "Support", Window: DefaultWindow, Places: []string{files}, AlwaysOpen: []string{files, files}}, ErrInput},
		{Opening{Name: "Support", Window: DefaultWindow, Places: []string{files}, AlwaysOpen: []string{"../" + files[3:]}}, ErrInput},
		{Opening{Name: "Support", Window: DefaultWindow, Places: []string{files}, AlwaysOpen: distinct(places.MaxPlaces + 1)}, ErrInput},
	} {
		if _, err := addGroup(s, c.o); !errors.Is(err, c.want) {
			t.Errorf("adding %+v: %v, not %v", c.o, err, c.want)
		}
		c.o.Name = "Ops"
		var before Group
		err := s.Update(func(tx *bolt.Tx) (err error) {
			before, _, _, err = ChangeGroup(tx, ops.ID, c.o)
			return err
		})
		if !errors.Is(err, c.want) || before.ID != ops.ID {
			t.Errorf("changing to %+v: %v, not %v", c.o, err, c.want)
		}
	}
	if all := groups(t, s); len(all) != 1 || all[0].Window != 4*time.Hour || !slices.Equal(all[0].AlwaysOpen, []string{files}) {
		t.Fatalf("a refusal wrote: %+v", all)
	}
}

// Converting a version 1 store keeps today's grants: every group gets the
// default window and keeps every place it opens always open, and its
// people stay in it. The store test holds the conversion's bytes; this one
// reads them back as Borte does.
func TestConvertingVersion1KeepsEveryPlaceAlwaysOpen(t *testing.T) {
	dir := storetest.Dir(t)
	s, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	files := place(t, s, "File server", "10.20.1.20:445")
	wiki := place(t, s, "Wiki", "10.20.2.10:443")
	rauf := must[Person](t)(addPerson(s, Details{Name: "Rauf"}))
	finance := must[Group](t)(addGroup(s, Opening{Name: "Finance", Places: []string{files, wiki}, Window: time.Hour, People: []string{rauf.ID}}))
	empty := must[Group](t)(addGroup(s, Opening{Name: "Front desk", Window: 4 * time.Hour}))
	// Write the groups back as version 1 kept them, and say version 1.
	if err := s.Update(func(tx *bolt.Tx) error {
		for _, g := range []Group{finance, empty} {
			v, err := json.Marshal(struct {
				Name   string   `json:"name"`
				Places []string `json:"places"`
				Added  int64    `json:"added"`
			}{g.Name, append([]string{}, g.Places...), g.Added})
			if err != nil {
				return err
			}
			if err := tx.Bucket(store.Groups).Put([]byte(g.ID), v); err != nil {
				return err
			}
		}
		// Nor did a place have an icon before version 5.
		for _, id := range []string{files, wiki} {
			var p map[string]json.RawMessage
			if err := json.Unmarshal(tx.Bucket(store.Places).Get([]byte(id)), &p); err != nil {
				return err
			}
			delete(p, "icon")
			v, err := json.Marshal(p)
			if err != nil {
				return err
			}
			if err := tx.Bucket(store.Places).Put([]byte(id), v); err != nil {
				return err
			}
		}
		// Version 1 had no bucket for codes, passkeys or web places' apps.
		for _, b := range [][]byte{store.Codes, store.Passkeys, store.PasskeyHandles, store.Backends} {
			if err := tx.DeleteBucket(b); err != nil {
				return err
			}
		}
		return tx.Bucket(store.Meta).Put([]byte("schema"), binary.BigEndian.AppendUint32(nil, 1))
	}); err != nil {
		t.Fatal(err)
	}
	_ = s.Close()

	s, err = store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	if s.From() != 1 {
		t.Fatalf("found version %d", s.From())
	}
	all := groups(t, s)
	if len(all) != 2 || all[0].ID != finance.ID || all[1].ID != empty.ID {
		t.Fatalf("%+v", all)
	}
	for _, g := range all {
		if g.Window != DefaultWindow || !slices.Equal(g.AlwaysOpen, g.Places) || g.AlwaysOpen == nil {
			t.Errorf("%+v", g)
		}
		for _, p := range g.Places {
			if !g.KeepsOpen(p) {
				t.Errorf("%s does not keep %s open", g.Name, p)
			}
		}
	}
	if len(all[0].Places) != 2 {
		t.Errorf("%+v", all[0])
	}
	if p := everyone(t, s); len(p) != 1 || !p[0].In(finance.ID) {
		t.Errorf("%+v", p)
	}
}

// A person needs their code for the places their groups open that no group
// of theirs keeps always open: groups add up, a group they are not in
// counts for nothing, and a group that names a place no longer there adds
// nothing it does not name.
func TestBehindIsWhatNoGroupOfTheirsKeepsOpen(t *testing.T) {
	groups := []Group{
		{ID: "g1", Places: []string{"git", "files", "dns"}, AlwaysOpen: []string{"dns"}, Window: time.Hour},
		{ID: "g2", Places: []string{"files", "wiki"}, AlwaysOpen: []string{"files", "wiki"}, Window: 4 * time.Hour},
		{ID: "g3", Places: []string{"vault"}, AlwaysOpen: []string{}, Window: 10 * time.Hour},
	}
	for _, c := range []struct {
		in   []string
		want []string
	}{
		{nil, nil},
		{[]string{"g1"}, []string{"files", "git"}},
		{[]string{"g2"}, nil},
		{[]string{"g1", "g2"}, []string{"git"}},
		{[]string{"g2", "g3"}, []string{"vault"}},
		{[]string{"g1", "g2", "g3"}, []string{"git", "vault"}},
		{[]string{"gone"}, nil},
	} {
		if got := Behind(Person{ID: "p", Groups: c.in}, groups); !slices.Equal(got, c.want) {
			t.Errorf("%v: %v, want %v", c.in, got, c.want)
		}
	}
}
