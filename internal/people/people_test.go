package people

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/ceiling"
	"github.com/denyfirst/borte/internal/places"
	"github.com/denyfirst/borte/internal/store"
	"github.com/denyfirst/borte/internal/store/storetest"
)

var now = time.Unix(1_800_000_000, 0)

const lab = "borte-ceiling v1\nallow 10.20.0.0/16 tcp 22,80,443,445,631\nallow 10.20.0.0/16 udp 53\n"

func open(t *testing.T) *store.Store {
	t.Helper()
	s, err := store.Open(storetest.Dir(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

// place adds a place and returns its ID.
func place(t *testing.T, s *store.Store, name, typed string) string {
	t.Helper()
	c, err := ceiling.Parse([]byte(lab))
	if err != nil {
		t.Fatal(err)
	}
	w, err := places.ParseWhere(typed)
	if err != nil {
		t.Fatal(err)
	}
	var p places.Place
	if err := s.Update(func(tx *bolt.Tx) error { p, err = places.Add(tx, c, name, w, places.Guess(w), now); return err }); err != nil {
		t.Fatal(err)
	}
	return p.ID
}

func addPerson(s *store.Store, d Details) (Person, error) {
	var p Person
	err := s.Update(func(tx *bolt.Tx) error {
		var err error
		p, err = Add(tx, d, now)
		return err
	})
	return p, err
}

func addGroup(s *store.Store, o Opening) (Group, error) {
	var g Group
	err := s.Update(func(tx *bolt.Tx) error {
		var err error
		g, err = AddGroup(tx, o, now)
		return err
	})
	return g, err
}

func must[T any](t *testing.T) func(T, error) T {
	return func(v T, err error) T {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
}

func everyone(t *testing.T, s *store.Store) []Person {
	t.Helper()
	var all []Person
	if err := s.View(func(tx *bolt.Tx) error { var err error; all, err = List(tx); return err }); err != nil {
		t.Fatal(err)
	}
	return all
}

func groups(t *testing.T, s *store.Store) []Group {
	t.Helper()
	var all []Group
	if err := s.View(func(tx *bolt.Tx) error { var err error; all, err = ListGroups(tx); return err }); err != nil {
		t.Fatal(err)
	}
	return all
}

func TestAPersonIsKeptByARandomIDAndListedByName(t *testing.T) {
	s := open(t)
	finance := must[Group](t)(addGroup(s, Opening{Window: DefaultWindow, Name: "Finance"}))
	until := now.Add(48 * time.Hour).Unix()
	rauf := must[Person](t)(addPerson(s, Details{Name: "Rauf Aliyev", Email: "rauf@example.org", Groups: []string{finance.ID}, Until: until}))
	aysel := must[Person](t)(addPerson(s, Details{Name: "aysel Karimova"}))
	if rauf.ID == aysel.ID || !store.ValidID([]byte(rauf.ID)) || rauf.Added != now.Unix() {
		t.Fatalf("%+v %+v", rauf, aysel)
	}
	all := everyone(t, s)
	if len(all) != 2 || all[0].Name != "aysel Karimova" || all[1].Name != "Rauf Aliyev" {
		t.Fatalf("%+v", all)
	}
	got := all[1]
	if got.Email != "rauf@example.org" || got.Until != until || !slices.Equal(got.Groups, []string{finance.ID}) || !got.In(finance.ID) || all[0].In(finance.ID) {
		t.Fatalf("%+v", got)
	}
	// Someone with no email, no group and no end is kept as such.
	if all[0].Email != "" || len(all[0].Groups) != 0 || all[0].Until != 0 {
		t.Fatalf("%+v", all[0])
	}
}

func TestValidEmailTakesPlainAddressesOnly(t *testing.T) {
	for _, ok := range []string{"rauf@example.org", "r.aliyev+gate@mail.example.org", "x@localhost", "a@xn--bcher-kva.example", strings.Repeat("rauf.", 12) + "gate@example.org",
		"rauf@" + strings.Repeat("ab-", 20) + "abc.org", // a label of 63
	} {
		if !ValidEmail(ok) {
			t.Errorf("refused %q", ok)
		}
	}
	for _, bad := range []string{
		"", "rauf", "@example.org", "rauf@", "rauf@@example.org", "ra@uf@example.org", "rauf @example.org", "rauf@exa mple.org",
		`"rauf"@example.org`, "rauf@example..org", "rauf@.example.org", "rauf@example.org.", "rauf@-example.org", "rauf@example-.org",
		".rauf@example.org", "rauf.@example.org", "ra..uf@example.org", "rauf@exämple.org", "räuf@example.org", "rauf@example.org\n",
		"rauf@example_org", "<rauf@example.org>", "Rauf <rauf@example.org>", strings.Repeat("rauf.", 12) + "gates@example.org",
		"rauf@" + strings.Repeat("a", 64) + ".org", "rauf@" + strings.Repeat("ab-", 21) + "c.org", "rauf@" + strings.Repeat("abcdefghi.", 25) + "org",
		"ra\x7fuf@example.org", "ra<uf@example.org", "ra>uf@example.org", "ra\x00uf@example.org",
		"yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=@example.org",
	} {
		if ValidEmail(bad) {
			t.Errorf("took %q", bad)
		}
	}
}

func TestAddRefusesWhatCannotBeAPerson(t *testing.T) {
	s := open(t)
	finance := must[Group](t)(addGroup(s, Opening{Window: DefaultWindow, Name: "Finance"}))
	must[Person](t)(addPerson(s, Details{Name: "Rauf Aliyev"}))
	gone := strings.Repeat("a", 32)
	for _, c := range []struct {
		d    Details
		want error
	}{
		{Details{Name: "RAUF ALIYEV"}, ErrTaken},
		{Details{Name: ""}, ErrName},
		{Details{Name: " Aysel"}, ErrName},
		{Details{Name: "Aysel\nKarimova"}, ErrName},
		{Details{Name: "Ay" + string(rune(0x202e)) + "sel"}, ErrName}, // right-to-left override
		{Details{Name: strings.Repeat("x", 65)}, ErrName},
		{Details{Name: "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk="}, ErrName},
		{Details{Name: "Aysel", Email: "aysel"}, ErrEmail},
		{Details{Name: "Aysel", Until: now.Unix()}, ErrUntil},
		{Details{Name: "Aysel", Until: now.Unix() - 1}, ErrUntil},
		{Details{Name: "Aysel", Until: -1}, ErrUntil},
		{Details{Name: "Aysel", Until: now.Add(MaxAhead).Unix() + 1}, ErrUntil},
		{Details{Name: "Aysel", Groups: []string{gone}}, ErrNoGroup},
		{Details{Name: "Aysel", Groups: []string{finance.ID, finance.ID}}, ErrInput},
		{Details{Name: "Aysel", Groups: []string{"finance"}}, ErrInput},
		{Details{Name: "Aysel", Groups: []string{strings.ToUpper(finance.ID)}}, ErrInput},
		{Details{Name: "Aysel", Groups: distinct(MaxGroups + 1)}, ErrInput},
	} {
		if _, err := addPerson(s, c.d); !errors.Is(err, c.want) {
			t.Errorf("%+v: %v, want %v", c.d, err, c.want)
		}
	}
	// The furthest end allowed, and a group that is there, are taken.
	if _, err := addPerson(s, Details{Name: "Aysel", Groups: []string{finance.ID}, Until: now.Add(MaxAhead).Unix()}); err != nil {
		t.Fatal(err)
	}
	if n := len(everyone(t, s)); n != 2 {
		t.Fatalf("%d people", n)
	}
}

func TestAnEmptyListIsWrittenAsOneAndReadBack(t *testing.T) {
	s := open(t)
	person, group := strings.Repeat("a", 32), strings.Repeat("b", 32)
	if err := s.Update(func(tx *bolt.Tx) error {
		return errors.Join(putPerson(tx, Person{ID: person, Name: "Rauf", Added: now.Unix()}), putGroup(tx, Group{ID: group, Name: "Finance", Window: DefaultWindow, Added: now.Unix()}))
	}); err != nil {
		t.Fatal(err)
	}
	_ = s.View(func(tx *bolt.Tx) error {
		if p := string(tx.Bucket(store.People).Get([]byte(person))); !strings.Contains(p, `"groups":[]`) {
			t.Error(p)
		}
		if g := string(tx.Bucket(store.Groups).Get([]byte(group))); !strings.Contains(g, `"places":[]`) || !strings.Contains(g, `"always_open":[]`) {
			t.Error(g)
		}
		return nil
	})
	if p := everyone(t, s); len(p) != 1 || p[0].Groups == nil || len(p[0].Groups) != 0 {
		t.Fatalf("%+v", p)
	}
	if g := groups(t, s); len(g) != 1 || g[0].Places == nil || len(g[0].Places) != 0 || g[0].AlwaysOpen == nil || len(g[0].AlwaysOpen) != 0 {
		t.Fatalf("%+v", g)
	}
}

// distinct makes n different IDs of the form Borte writes, so a list of them
// meets its bound before any other check.
func distinct(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("%032x", i+1)
	}
	return out
}

func TestBorteKeepsAtMost1024People(t *testing.T) {
	s := open(t)
	// All but the last are written as Add writes them, to keep the test quick.
	if err := s.Update(func(tx *bolt.Tx) error {
		for i := range MaxPeople - 1 {
			id, err := store.NewID()
			if err != nil {
				return err
			}
			if err := putPerson(tx, Person{ID: id, Name: fmt.Sprintf("Person %d", i), Groups: []string{}, Added: now.Unix()}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := addPerson(s, Details{Name: "The last"}); err != nil {
		t.Fatal(err)
	}
	if _, err := addPerson(s, Details{Name: "One more"}); !errors.Is(err, ErrFull) {
		t.Fatal(err)
	}
}

func TestChangeReplacesWhatWasChosenAndKeepsAnEndThatHasPassed(t *testing.T) {
	s := open(t)
	finance := must[Group](t)(addGroup(s, Opening{Window: DefaultWindow, Name: "Finance"}))
	everyoneGroup := must[Group](t)(addGroup(s, Opening{Window: DefaultWindow, Name: "Everyone"}))
	sam := must[Person](t)(addPerson(s, Details{Name: "Sam Becker", Groups: []string{finance.ID}, Until: now.Add(time.Hour).Unix()}))
	must[Person](t)(addPerson(s, Details{Name: "Rauf Aliyev"}))
	change := func(at time.Time, d Details) (before, after Person, err error) {
		err = s.Update(func(tx *bolt.Tx) error {
			var err error
			before, after, err = Change(tx, sam.ID, d, at)
			return err
		})
		return
	}
	later := now.Add(2 * time.Hour)
	// Past its end, Sam's details can change while the end stays.
	before, after, err := change(later, Details{Name: "Sam B.", Email: "sam@contractor.example", Groups: []string{everyoneGroup.ID}, Until: sam.Until})
	if err != nil || before.Name != "Sam Becker" || after.Name != "Sam B." || after.Until != sam.Until || after.Added != sam.Added ||
		!slices.Equal(after.Groups, []string{everyoneGroup.ID}) || after.ID != sam.ID {
		t.Fatalf("%+v %+v %v", before, after, err)
	}
	// Another end already passed is refused; no end is taken.
	if _, _, err := change(later, Details{Name: "Sam B.", Until: sam.Until - 1}); !errors.Is(err, ErrUntil) {
		t.Fatal(err)
	}
	// Another's name is taken; their own in another case is not.
	if _, _, err := change(later, Details{Name: "rauf aliyev"}); !errors.Is(err, ErrTaken) {
		t.Fatal(err)
	}
	if _, after, err := change(later, Details{Name: "SAM B."}); err != nil || after.Until != 0 || len(after.Groups) != 0 || after.Email != "" {
		t.Fatalf("%+v %v", after, err)
	}
	if err := s.Update(func(tx *bolt.Tx) error {
		_, _, err := Change(tx, strings.Repeat("b", 32), Details{Name: "X"}, now)
		return err
	}); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	if n := len(everyone(t, s)); n != 2 {
		t.Fatalf("%d people", n)
	}
}

func TestAGroupOpensPlacesToThePeopleInIt(t *testing.T) {
	s := open(t)
	files := place(t, s, "File server", "10.20.1.20:445")
	wiki := place(t, s, "Wiki", "10.20.2.10:443")
	printer := place(t, s, "Printer", "10.20.1.40:631")
	aysel := must[Person](t)(addPerson(s, Details{Name: "Aysel Karimova"}))
	nigar := must[Person](t)(addPerson(s, Details{Name: "Nigar Rzayeva"}))
	tural := must[Person](t)(addPerson(s, Details{Name: "Tural Mammadov"}))

	support := must[Group](t)(addGroup(s, Opening{Window: DefaultWindow, Name: "Support", Places: []string{wiki, files}, People: []string{nigar.ID, aysel.ID}}))
	if !slices.IsSorted(support.Places) || !support.Opens(files) || !support.Opens(wiki) || support.Opens(printer) {
		t.Fatalf("%+v", support)
	}
	in := func(id string) []string {
		var out []string
		_ = s.View(func(tx *bolt.Tx) error {
			m, err := Members(tx, id)
			for _, p := range m {
				out = append(out, p.Name)
			}
			return err
		})
		return out
	}
	if got := in(support.ID); !slices.Equal(got, []string{"Aysel Karimova", "Nigar Rzayeva"}) {
		t.Fatal(got)
	}
	// Changing the group moves only who must move.
	var wereIn []Person
	var after Group
	if err := s.Update(func(tx *bolt.Tx) error {
		var err error
		_, wereIn, after, err = ChangeGroup(tx, support.ID, Opening{Window: DefaultWindow, Name: "Help desk", Places: []string{printer}, People: []string{tural.ID, nigar.ID}})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if len(wereIn) != 2 || after.Name != "Help desk" || !slices.Equal(after.Places, []string{printer}) || after.Added != support.Added {
		t.Fatalf("%+v %+v", wereIn, after)
	}
	if got := in(support.ID); !slices.Equal(got, []string{"Nigar Rzayeva", "Tural Mammadov"}) {
		t.Fatal(got)
	}
	// A second group leaves the first as it is.
	finance := must[Group](t)(addGroup(s, Opening{Window: DefaultWindow, Name: "Finance", People: []string{nigar.ID}}))
	for _, p := range everyone(t, s) {
		if p.Name == "Nigar Rzayeva" && (!p.In(finance.ID) || !p.In(support.ID) || !slices.IsSorted(p.Groups)) {
			t.Fatalf("%+v", p)
		}
	}
	if got := groups(t, s); len(got) != 2 || got[0].Name != "Finance" || got[1].Name != "Help desk" {
		t.Fatalf("%+v", got)
	}
}

func TestAddGroupRefusesWhatCannotBeAGroup(t *testing.T) {
	s := open(t)
	wiki := place(t, s, "Wiki", "10.20.2.10:443")
	aysel := must[Person](t)(addPerson(s, Details{Name: "Aysel Karimova"}))
	must[Group](t)(addGroup(s, Opening{Window: DefaultWindow, Name: "Finance"}))
	gone := strings.Repeat("c", 32)
	for _, c := range []struct {
		o    Opening
		want error
	}{
		{Opening{Window: DefaultWindow, Name: "FINANCE"}, ErrGroupTaken},
		{Opening{Window: DefaultWindow, Name: ""}, ErrName},
		{Opening{Window: DefaultWindow, Name: "Code 123456"}, ErrName},
		{Opening{Window: DefaultWindow, Name: "Support", Places: []string{gone}}, ErrNoPlace},
		{Opening{Window: DefaultWindow, Name: "Support", People: []string{gone}}, ErrNoPerson},
		{Opening{Window: DefaultWindow, Name: "Support", Places: []string{wiki, wiki}}, ErrInput},
		{Opening{Window: DefaultWindow, Name: "Support", People: []string{aysel.ID, aysel.ID}}, ErrInput},
		{Opening{Window: DefaultWindow, Name: "Support", People: []string{"../" + aysel.ID[3:]}}, ErrInput},
		{Opening{Window: DefaultWindow, Name: "Support", Places: distinct(places.MaxPlaces + 1)}, ErrInput},
		{Opening{Window: DefaultWindow, Name: "Support", People: distinct(MaxPeople + 1)}, ErrInput},
		// A person's ID is not a place's, nor a place's a person's.
		{Opening{Window: DefaultWindow, Name: "Support", Places: []string{aysel.ID}}, ErrNoPlace},
		{Opening{Window: DefaultWindow, Name: "Support", People: []string{wiki}}, ErrNoPerson},
	} {
		if _, err := addGroup(s, c.o); !errors.Is(err, c.want) {
			t.Errorf("%+v: %v, want %v", c.o, err, c.want)
		}
	}
	if got := groups(t, s); len(got) != 1 {
		t.Fatalf("%+v", got)
	}
	// A refused group puts no one in anything.
	if p := everyone(t, s)[0]; len(p.Groups) != 0 {
		t.Fatalf("%+v", p)
	}
	// A person's groups must be groups.
	if _, err := addPerson(s, Details{Name: "Rauf", Groups: []string{wiki}}); !errors.Is(err, ErrNoGroup) {
		t.Fatal(err)
	}
}

func TestBorteKeepsAtMost128Groups(t *testing.T) {
	s := open(t)
	for i := range MaxGroups {
		must[Group](t)(addGroup(s, Opening{Window: DefaultWindow, Name: fmt.Sprintf("Group %d", i)}))
	}
	if _, err := addGroup(s, Opening{Window: DefaultWindow, Name: "One more"}); !errors.Is(err, ErrGroupsFull) {
		t.Fatal(err)
	}
}

func TestAGroupKeepsItsOwnNameButNotAnothers(t *testing.T) {
	s := open(t)
	wiki := place(t, s, "Wiki", "10.20.2.10:443")
	finance := must[Group](t)(addGroup(s, Opening{Window: DefaultWindow, Name: "Finance"}))
	must[Group](t)(addGroup(s, Opening{Window: DefaultWindow, Name: "Support"}))
	change := func(o Opening) (Group, error) {
		var after Group
		err := s.Update(func(tx *bolt.Tx) error {
			var err error
			_, _, after, err = ChangeGroup(tx, finance.ID, o)
			return err
		})
		return after, err
	}
	// The same name, or the same in another case, with a new place.
	for _, name := range []string{"Finance", "FINANCE"} {
		if after, err := change(Opening{Window: DefaultWindow, Name: name, Places: []string{wiki}}); err != nil || after.Name != name || !after.Opens(wiki) {
			t.Fatalf("%q: %+v %v", name, after, err)
		}
	}
	if _, err := change(Opening{Window: DefaultWindow, Name: "support"}); !errors.Is(err, ErrGroupTaken) {
		t.Fatal(err)
	}
}

func TestRemovingAGroupTakesEveryoneOutOfIt(t *testing.T) {
	s := open(t)
	aysel := must[Person](t)(addPerson(s, Details{Name: "Aysel Karimova"}))
	nigar := must[Person](t)(addPerson(s, Details{Name: "Nigar Rzayeva"}))
	finance := must[Group](t)(addGroup(s, Opening{Window: DefaultWindow, Name: "Finance", People: []string{aysel.ID, nigar.ID}}))
	all := must[Group](t)(addGroup(s, Opening{Window: DefaultWindow, Name: "Everyone", People: []string{aysel.ID}}))
	var wereIn []Person
	if err := s.Update(func(tx *bolt.Tx) error {
		var err error
		_, wereIn, err = RemoveGroup(tx, finance.ID)
		return err
	}); err != nil || len(wereIn) != 2 {
		t.Fatal(wereIn, err)
	}
	for _, p := range everyone(t, s) {
		if p.In(finance.ID) || p.ID == aysel.ID && !p.In(all.ID) || p.ID == nigar.ID && len(p.Groups) != 0 {
			t.Fatalf("%+v", p)
		}
	}
	if err := s.Update(func(tx *bolt.Tx) error { _, _, err := RemoveGroup(tx, finance.ID); return err }); !errors.Is(err, ErrGroupNotFound) {
		t.Fatal(err)
	}
	// Removing a person changes no group.
	if err := s.Update(func(tx *bolt.Tx) error { _, err := Remove(tx, aysel.ID); return err }); err != nil {
		t.Fatal(err)
	}
	if got := groups(t, s); len(got) != 1 || got[0].ID != all.ID {
		t.Fatalf("%+v", got)
	}
	if err := s.Update(func(tx *bolt.Tx) error { _, err := Remove(tx, aysel.ID); return err }); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
}

// Removing a place takes it out of every group, and out of what each keeps
// always open.
func TestForgetPlaceTakesItOutOfEveryGroupThatOpensIt(t *testing.T) {
	s := open(t)
	files := place(t, s, "File server", "10.20.1.20:445")
	wiki := place(t, s, "Wiki", "10.20.2.10:443")
	must[Group](t)(addGroup(s, Opening{Window: DefaultWindow, Name: "Finance", Places: []string{files, wiki}, AlwaysOpen: []string{files, wiki}}))
	must[Group](t)(addGroup(s, Opening{Window: DefaultWindow, Name: "Everyone", Places: []string{wiki}, AlwaysOpen: []string{wiki}}))
	must[Group](t)(addGroup(s, Opening{Window: DefaultWindow, Name: "Engineering", Places: []string{files}}))
	var opened []Group
	if err := s.Update(func(tx *bolt.Tx) error { var err error; opened, err = ForgetPlace(tx, wiki); return err }); err != nil {
		t.Fatal(err)
	}
	if len(opened) != 2 || opened[0].Name != "Everyone" || opened[1].Name != "Finance" {
		t.Fatalf("%+v", opened)
	}
	for _, g := range groups(t, s) {
		if g.Opens(wiki) || g.Name != "Everyone" && !g.Opens(files) || g.KeepsOpen(wiki) ||
			g.Name == "Finance" && !g.KeepsOpen(files) || g.Name != "Finance" && len(g.AlwaysOpen) != 0 {
			t.Fatalf("%+v", g)
		}
	}
}

func TestADamagedRecordFailsTheList(t *testing.T) {
	id := strings.Repeat("a", 32)
	group := strings.Repeat("b", 32)
	person := `{"name":"Rauf Aliyev","email":"rauf@example.org","groups":["` + group + `"],"until":0,"added":1800000000}`
	for _, c := range []struct {
		bucket []byte
		good   string
		bad    []string
	}{
		{store.People, person, []string{
			strings.Replace(person, `"Rauf Aliyev"`, `""`, 1),
			strings.Replace(person, `rauf@example.org`, `rauf`, 1),
			strings.Replace(person, `"until":0`, `"until":-1`, 1),
			strings.Replace(person, `"added":1800000000`, `"added":0`, 1),
			strings.Replace(person, `["`+group+`"]`, `["`+group+`","`+group+`"]`, 1),
			strings.Replace(person, `["`+group+`"]`, `["`+group+`","`+id+`"]`, 1),
			strings.Replace(person, `["`+group+`"]`, `["x"]`, 1),
			strings.Replace(person, `["`+group+`"]`, `null`, 1),
			strings.Replace(person, `"groups":["`+group+`"],`, ``, 1),
			strings.Replace(person, `}`, `,"admin":true}`, 1),
			person + `{}`,
			person + strings.Repeat(" ", maxRecord),
		}},
		{store.Groups, `{"name":"Finance","places":["` + group + `"],"always_open":["` + group + `"],"window_hours":10,"added":1800000000}`, []string{
			`{"name":"","places":[],"always_open":[],"window_hours":10,"added":1800000000}`,
			`{"name":"Finance","places":["` + group + `","` + id + `"],"always_open":[],"window_hours":10,"added":1800000000}`,
			`{"name":"Finance","places":["X"],"always_open":[],"window_hours":10,"added":1800000000}`,
			`{"name":"Finance","places":null,"always_open":[],"window_hours":10,"added":1800000000}`,
			`{"name":"Finance","always_open":[],"window_hours":10,"added":1800000000}`,
			`{"name":"Finance","places":[],"always_open":[],"window_hours":10,"added":0}`,
			`{"name":"Finance","places":[],"always_open":[],"window_hours":10,"added":1800000000,"people":[]}`,
			// A version 1 group, which only the store's conversion reads.
			`{"name":"Finance","places":["` + group + `"],"added":1800000000}`,
			// Always open, but not a place the group opens.
			`{"name":"Finance","places":[],"always_open":["` + group + `"],"window_hours":10,"added":1800000000}`,
			`{"name":"Finance","places":["` + group + `"],"always_open":["` + id + `"],"window_hours":10,"added":1800000000}`,
			`{"name":"Finance","places":["` + group + `"],"always_open":["` + group + `","` + group + `"],"window_hours":10,"added":1800000000}`,
			`{"name":"Finance","places":["` + group + `"],"always_open":["X"],"window_hours":10,"added":1800000000}`,
			`{"name":"Finance","places":["` + group + `"],"always_open":null,"window_hours":10,"added":1800000000}`,
			`{"name":"Finance","places":["` + group + `"],"window_hours":10,"added":1800000000}`,
			// A window not among the four, or none.
			`{"name":"Finance","places":[],"always_open":[],"window_hours":0,"added":1800000000}`,
			`{"name":"Finance","places":[],"always_open":[],"window_hours":2,"added":1800000000}`,
			`{"name":"Finance","places":[],"always_open":[],"window_hours":-10,"added":1800000000}`,
			`{"name":"Finance","places":[],"always_open":[],"window_hours":25,"added":1800000000}`,
			`{"name":"Finance","places":[],"always_open":[],"window_hours":10.5,"added":1800000000}`,
			`{"name":"Finance","places":[],"always_open":[],"window_hours":"10","added":1800000000}`,
			`{"name":"Finance","places":[],"always_open":[],"window_hours":5124095576030441,"added":1800000000}`,
			`{"name":"Finance","places":[],"always_open":[],"added":1800000000}`,
		}},
	} {
		list := func(tx *bolt.Tx) error {
			if string(c.bucket) == string(store.People) {
				_, err := List(tx)
				return err
			}
			_, err := ListGroups(tx)
			return err
		}
		// A good record under a key Borte never writes is damage too.
		for _, bad := range append([]string{c.good}, c.bad...) {
			for _, key := range []string{id, "short"} {
				if key == id && bad == c.good {
					continue
				}
				s := open(t)
				_ = s.Update(func(tx *bolt.Tx) error { return tx.Bucket(c.bucket).Put([]byte(key), []byte(bad)) })
				if err := s.View(list); !errors.Is(err, ErrRecord) {
					t.Fatalf("%s %s %q: %v", c.bucket, key, bad, err)
				}
			}
		}
		s := open(t)
		_ = s.Update(func(tx *bolt.Tx) error { return tx.Bucket(c.bucket).Put([]byte(id), []byte(c.good)) })
		if err := s.View(list); err != nil {
			t.Fatal(err)
		}
	}
	// A lookup by a key Borte never writes finds nothing, even where a
	// record lies under one.
	s := open(t)
	_ = s.Update(func(tx *bolt.Tx) error {
		_ = tx.Bucket(store.People).Put([]byte("short"), []byte(person))
		return tx.Bucket(store.Groups).Put([]byte("short"), []byte(`{"name":"F","places":[],"always_open":[],"window_hours":10,"added":1}`))
	})
	if err := s.View(func(tx *bolt.Tx) error { _, err := ByID(tx, "short"); return err }); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	if err := s.View(func(tx *bolt.Tx) error { _, err := GroupByID(tx, "short"); return err }); !errors.Is(err, ErrGroupNotFound) {
		t.Fatal(err)
	}
	// What Add writes reads back exactly.
	s = open(t)
	p := must[Person](t)(addPerson(s, Details{Name: "Rauf Aliyev"}))
	_ = s.View(func(tx *bolt.Tx) error {
		var r map[string]any
		if err := json.Unmarshal(tx.Bucket(store.People).Get([]byte(p.ID)), &r); err != nil || len(r) != 5 || r["groups"] == nil {
			t.Fatalf("%v %v", r, err)
		}
		return nil
	})
}

func TestTwoAdminsCannotMakeOneGroupTwice(t *testing.T) {
	s := open(t)
	var wg sync.WaitGroup
	var mu sync.Mutex
	made := 0
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := addGroup(s, Opening{Window: DefaultWindow, Name: "Support"}); err == nil {
				mu.Lock()
				made++
				mu.Unlock()
			} else if !errors.Is(err, ErrGroupTaken) {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if made != 1 || len(groups(t, s)) != 1 {
		t.Fatalf("%d made", made)
	}
}
