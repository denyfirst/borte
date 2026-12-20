// Package people keeps the people who reach places through the door and
// the groups that open places to them. A person is in groups; a group opens
// places. borted keeps both in its store and is their only writer, and
// every ID one names is checked when it is written: a group a person is in,
// a place a group opens and a person a group takes in must all be there.
//
// A person reaches places from the devices they hold. borted adopts every
// device borte-netd holds, not yet assigned, and an admin gives each one a
// person. Reach turns all of it into each device's grants for borte-netd,
// and Scopes says what each device reaches, so a change that widens it can
// be told from one that does not.
package people

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/logsafe"
	"github.com/denyfirst/borte/internal/names"
	"github.com/denyfirst/borte/internal/passkey"
	"github.com/denyfirst/borte/internal/places"
	"github.com/denyfirst/borte/internal/store"
)

const (
	// MaxPeople and MaxGroups are the most of each Borte keeps.
	MaxPeople = 1024
	MaxGroups = 128
	// MaxEmail bounds an email address, as RFC 5321 does a path.
	MaxEmail = 254
	// MaxAhead is the furthest ahead a person's access may end.
	MaxAhead = 5 * 365 * 24 * time.Hour
	// DefaultWindow is how long one unlock lasts for a new group's people
	// until an admin chooses: the owner's default (ADR 0010).
	DefaultWindow = store.ConvertedWindowHours * time.Hour
	// maxRecord bounds one stored person or group: a group opening all 256
	// places is about 18 KiB, with each one always open.
	maxRecord = 24 << 10
)

var (
	ErrName          = errors.New("a name is 1 to 64 bytes on one line, with no space at either end and nothing that looks like a key or a code")
	ErrEmail         = errors.New("not an email address Borte keeps")
	ErrUntil         = errors.New("access must end after now and within five years")
	ErrTaken         = errors.New("someone has that name already")
	ErrGroupTaken    = errors.New("a group has that name already")
	ErrFull          = errors.New("no room for another person: Borte keeps at most 1024")
	ErrGroupsFull    = errors.New("no room for another group: Borte keeps at most 128")
	ErrNotFound      = errors.New("no such person")
	ErrGroupNotFound = errors.New("no such group")
	ErrWindow        = errors.New("an unlock lasts 1, 4, 10 or 24 hours")
	ErrAlwaysOpen    = errors.New("a place kept always open must be one the group opens, and not a web place")
	ErrNoGroup       = errors.New("a group named is not there")
	ErrNoPlace       = errors.New("a place named is not there")
	ErrNoPerson      = errors.New("a person named is not there")
	ErrInput         = errors.New("not a list of IDs this package takes")
	ErrRecord        = errors.New("a person's or a group's record is damaged")
)

// Person is someone who reaches places through the door.
type Person struct {
	ID     string
	Name   string
	Email  string   // only to tell people apart; "" for none
	Groups []string // the groups they are in, by ID, sorted
	Until  int64    // Unix seconds when their access ends; 0 for no end
	Added  int64
}

// Details are what an admin chooses for a person.
type Details struct {
	Name   string
	Email  string
	Groups []string
	Until  int64
}

// Windows are how long one unlock may last: the choices an admin has for a
// group.
var Windows = []time.Duration{time.Hour, 4 * time.Hour, 10 * time.Hour, 24 * time.Hour}

// Group opens places to the people in it. A place it opens needs the
// person's code, unless the group keeps it always open; one unlock opens
// such places for the group's Window.
type Group struct {
	ID         string
	Name       string
	Places     []string // the places it opens, by ID, sorted
	AlwaysOpen []string // those of them it keeps always open, by ID, sorted
	Window     time.Duration
	Added      int64
}

// Opening is what an admin chooses for a group: its name, the places it
// opens, those of them it keeps always open, how long one unlock lasts and
// the people in it.
type Opening struct {
	Name       string
	Places     []string
	AlwaysOpen []string
	Window     time.Duration
	People     []string
}

// personRecord and groupRecord are as the store keeps them, under their
// IDs. Every field is always written; decode takes only what is written.
type personRecord struct {
	Name   string   `json:"name"`
	Email  string   `json:"email"`
	Groups []string `json:"groups"`
	Until  int64    `json:"until"`
	Added  int64    `json:"added"`
}

type groupRecord struct {
	Name        string   `json:"name"`
	Places      []string `json:"places"`
	AlwaysOpen  []string `json:"always_open"`
	WindowHours int      `json:"window_hours"`
	Added       int64    `json:"added"`
}

// ValidEmail reports whether s is an address Borte keeps: plain ASCII, one
// @, a local part without quoting or spaces, and a domain of DNS labels. A
// domain with letters beyond ASCII is written in its xn-- form.
func ValidEmail(s string) bool {
	local, domain, ok := strings.Cut(s, "@")
	if !ok || len(s) > MaxEmail || local == "" || len(local) > 64 || domain == "" ||
		local[0] == '.' || local[len(local)-1] == '.' || strings.Contains(local, "..") {
		return false
	}
	for _, r := range local {
		if r <= ' ' || r >= 0x7f || strings.ContainsRune(`"(),:;<>@[\]`, r) {
			return false
		}
	}
	for _, label := range strings.Split(domain, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '-' {
				return false
			}
		}
	}
	return !logsafe.Secret(s)
}

// ids checks a list of IDs: each one Borte writes, none twice, at most max.
// It returns them sorted, and empty rather than nil.
func ids(list []string, max int) ([]string, error) {
	if len(list) > max {
		return nil, ErrInput
	}
	out := append([]string{}, list...)
	slices.Sort(out)
	for i, id := range out {
		if !store.ValidID([]byte(id)) || i > 0 && out[i-1] == id {
			return nil, ErrInput
		}
	}
	return out, nil
}

// sortedIDs reports whether a stored list is as ids returns one.
func sortedIDs(list []string, max int) bool {
	if len(list) > max {
		return false
	}
	for i, id := range list {
		if !store.ValidID([]byte(id)) || i > 0 && list[i-1] >= id {
			return false
		}
	}
	return true
}

// details checks what an admin chose for a person. The groups must all be
// there. An end already set may stay as it is, even once it has passed.
func details(tx *bolt.Tx, d Details, kept int64, now time.Time) (Details, error) {
	if !names.Valid(d.Name) {
		return Details{}, ErrName
	}
	if d.Email != "" && !ValidEmail(d.Email) {
		return Details{}, ErrEmail
	}
	if d.Until != 0 && d.Until != kept && (d.Until <= now.Unix() || d.Until > now.Add(MaxAhead).Unix()) {
		return Details{}, ErrUntil
	}
	groups, err := ids(d.Groups, MaxGroups)
	if err != nil {
		return Details{}, err
	}
	for _, g := range groups {
		if tx.Bucket(store.Groups).Get([]byte(g)) == nil {
			return Details{}, ErrNoGroup
		}
	}
	d.Groups = groups
	return d, nil
}

// Add keeps a new person, refusing a name someone has in any case and a
// 1025th person.
func Add(tx *bolt.Tx, d Details, now time.Time) (Person, error) {
	if now.Unix() <= 0 {
		return Person{}, ErrInput
	}
	d, err := details(tx, d, 0, now)
	if err != nil {
		return Person{}, err
	}
	all, err := List(tx)
	if err != nil {
		return Person{}, err
	}
	if slices.ContainsFunc(all, func(p Person) bool { return names.Same(p.Name, d.Name) }) {
		return Person{}, ErrTaken
	}
	if len(all) >= MaxPeople {
		return Person{}, ErrFull
	}
	id, err := store.NewID()
	if err != nil {
		return Person{}, err
	}
	p := Person{ID: id, Name: d.Name, Email: d.Email, Groups: d.Groups, Until: d.Until, Added: now.Unix()}
	return p, putPerson(tx, p)
}

// Change replaces what an admin chose for a person, and returns them as
// they were and as they are. A refusal still returns them as they were.
func Change(tx *bolt.Tx, id string, d Details, now time.Time) (before, after Person, err error) {
	if before, err = ByID(tx, id); err != nil {
		return Person{}, Person{}, err
	}
	if d, err = details(tx, d, before.Until, now); err != nil {
		return before, Person{}, err
	}
	all, err := List(tx)
	if err != nil {
		return before, Person{}, err
	}
	if slices.ContainsFunc(all, func(p Person) bool { return p.ID != id && names.Same(p.Name, d.Name) }) {
		return before, Person{}, ErrTaken
	}
	after = Person{ID: id, Name: d.Name, Email: d.Email, Groups: d.Groups, Until: d.Until, Added: before.Added}
	return before, after, putPerson(tx, after)
}

// Remove deletes a person and returns them as they were. Their devices
// stay enrolled and reach nothing until someone else holds them.
func Remove(tx *bolt.Tx, id string) (Person, error) {
	p, err := ByID(tx, id)
	if err != nil {
		return Person{}, err
	}
	if err := unassign(tx, id); err != nil {
		return Person{}, err
	}
	// Their code goes with them: package unlock keeps it under their ID.
	// So do their passkeys and their handle.
	if err := tx.Bucket(store.Codes).Delete([]byte(id)); err != nil {
		return Person{}, err
	}
	if err := passkey.Forget(tx, passkey.Person(id)); err != nil {
		return Person{}, err
	}
	return p, tx.Bucket(store.People).Delete([]byte(id))
}

// List returns everyone, by name in any case, then by ID. A damaged record
// fails the whole list rather than hide someone.
func List(tx *bolt.Tx) ([]Person, error) {
	var out []Person
	err := tx.Bucket(store.People).ForEach(func(k, v []byte) error {
		p, err := decodePerson(k, v)
		if err != nil {
			return err
		}
		out = append(out, p)
		return nil
	})
	if err != nil {
		return nil, err
	}
	slices.SortFunc(out, func(a, b Person) int { return byName(a.Name, a.ID, b.Name, b.ID) })
	return out, nil
}

// ByID returns one person.
func ByID(tx *bolt.Tx, id string) (Person, error) {
	if !store.ValidID([]byte(id)) {
		return Person{}, ErrNotFound
	}
	v := tx.Bucket(store.People).Get([]byte(id))
	if v == nil {
		return Person{}, ErrNotFound
	}
	return decodePerson([]byte(id), v)
}

// In reports whether p is in the group with that ID.
func (p Person) In(group string) bool {
	_, ok := slices.BinarySearch(p.Groups, group)
	return ok
}

// opening checks what an admin chose for a group. The places and the
// people must all be there, the window one of Windows, and every place kept
// always open one the group opens that devices connect to themselves: a web
// place always needs a code (ADR 0006).
func opening(tx *bolt.Tx, o Opening) (Opening, error) {
	if !names.Valid(o.Name) {
		return Opening{}, ErrName
	}
	opens, err := ids(o.Places, places.MaxPlaces)
	if err != nil {
		return Opening{}, err
	}
	if !validWindow(o.Window) {
		return Opening{}, ErrWindow
	}
	open, err := ids(o.AlwaysOpen, places.MaxPlaces)
	if err != nil {
		return Opening{}, err
	}
	for _, id := range open {
		if _, ok := slices.BinarySearch(opens, id); !ok {
			return Opening{}, ErrAlwaysOpen
		}
	}
	for _, id := range opens {
		p, err := places.ByID(tx, id)
		switch {
		case errors.Is(err, places.ErrNotFound):
			return Opening{}, ErrNoPlace
		case err != nil:
			return Opening{}, err
		case p.Web != nil && contains(open, id):
			return Opening{}, ErrAlwaysOpen
		}
	}
	in, err := ids(o.People, MaxPeople)
	if err != nil {
		return Opening{}, err
	}
	for _, id := range in {
		if tx.Bucket(store.People).Get([]byte(id)) == nil {
			return Opening{}, ErrNoPerson
		}
	}
	o.Places, o.AlwaysOpen, o.People = opens, open, in
	return o, nil
}

// AddGroup keeps a new group and puts the people chosen in it, refusing a
// name another group has in any case and a 129th group.
func AddGroup(tx *bolt.Tx, o Opening, now time.Time) (Group, error) {
	if now.Unix() <= 0 {
		return Group{}, ErrInput
	}
	o, err := opening(tx, o)
	if err != nil {
		return Group{}, err
	}
	all, err := ListGroups(tx)
	if err != nil {
		return Group{}, err
	}
	if slices.ContainsFunc(all, func(g Group) bool { return names.Same(g.Name, o.Name) }) {
		return Group{}, ErrGroupTaken
	}
	if len(all) >= MaxGroups {
		return Group{}, ErrGroupsFull
	}
	id, err := store.NewID()
	if err != nil {
		return Group{}, err
	}
	g := Group{ID: id, Name: o.Name, Places: o.Places, AlwaysOpen: o.AlwaysOpen, Window: o.Window, Added: now.Unix()}
	if err := putGroup(tx, g); err != nil {
		return Group{}, err
	}
	return g, setMembers(tx, id, o.People)
}

// ChangeGroup replaces all an admin chooses for a group, and returns the
// group and its people as they were, and the group as it is. A refusal
// still returns the group as it was.
func ChangeGroup(tx *bolt.Tx, id string, o Opening) (before Group, wereIn []Person, after Group, err error) {
	if before, err = GroupByID(tx, id); err != nil {
		return Group{}, nil, Group{}, err
	}
	if o, err = opening(tx, o); err != nil {
		return before, nil, Group{}, err
	}
	all, err := ListGroups(tx)
	if err != nil {
		return before, nil, Group{}, err
	}
	if slices.ContainsFunc(all, func(g Group) bool { return g.ID != id && names.Same(g.Name, o.Name) }) {
		return before, nil, Group{}, ErrGroupTaken
	}
	if wereIn, err = Members(tx, id); err != nil {
		return Group{}, nil, Group{}, err
	}
	after = Group{ID: id, Name: o.Name, Places: o.Places, AlwaysOpen: o.AlwaysOpen, Window: o.Window, Added: before.Added}
	if err := putGroup(tx, after); err != nil {
		return Group{}, nil, Group{}, err
	}
	return before, wereIn, after, setMembers(tx, id, o.People)
}

// RemoveGroup deletes a group, takes everyone out of it, and returns it and
// its people as they were.
func RemoveGroup(tx *bolt.Tx, id string) (Group, []Person, error) {
	g, err := GroupByID(tx, id)
	if err != nil {
		return Group{}, nil, err
	}
	wereIn, err := Members(tx, id)
	if err != nil {
		return Group{}, nil, err
	}
	if err := setMembers(tx, id, nil); err != nil {
		return Group{}, nil, err
	}
	return g, wereIn, tx.Bucket(store.Groups).Delete([]byte(id))
}

// ListGroups returns every group, by name in any case, then by ID.
func ListGroups(tx *bolt.Tx) ([]Group, error) {
	var out []Group
	err := tx.Bucket(store.Groups).ForEach(func(k, v []byte) error {
		g, err := decodeGroup(k, v)
		if err != nil {
			return err
		}
		out = append(out, g)
		return nil
	})
	if err != nil {
		return nil, err
	}
	slices.SortFunc(out, func(a, b Group) int { return byName(a.Name, a.ID, b.Name, b.ID) })
	return out, nil
}

// GroupByID returns one group.
func GroupByID(tx *bolt.Tx, id string) (Group, error) {
	if !store.ValidID([]byte(id)) {
		return Group{}, ErrGroupNotFound
	}
	v := tx.Bucket(store.Groups).Get([]byte(id))
	if v == nil {
		return Group{}, ErrGroupNotFound
	}
	return decodeGroup([]byte(id), v)
}

// Members returns the people in a group, by name.
func Members(tx *bolt.Tx, group string) ([]Person, error) {
	all, err := List(tx)
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(all, func(p Person) bool { return !p.In(group) }), nil
}

// Opens reports whether g opens the place with that ID.
func (g Group) Opens(place string) bool {
	_, ok := slices.BinarySearch(g.Places, place)
	return ok
}

// KeepsOpen reports whether g keeps the place with that ID always open.
func (g Group) KeepsOpen(place string) bool {
	_, ok := slices.BinarySearch(g.AlwaysOpen, place)
	return ok
}

// validWindow reports whether w is one of Windows.
func validWindow(w time.Duration) bool { return slices.Contains(Windows, w) }

// windowOf is the window of that many hours, if it is one of Windows. It
// compares hours, so no number of hours can overflow into a window.
func windowOf(hours int) (time.Duration, bool) {
	for _, w := range Windows {
		if int64(w/time.Hour) == int64(hours) {
			return w, true
		}
	}
	return 0, false
}

// ForgetPlace takes a place out of every group that opens it, and out of
// those it keeps always open, as removing the place must, and returns those
// groups as they were.
func ForgetPlace(tx *bolt.Tx, place string) ([]Group, error) {
	all, err := ListGroups(tx)
	if err != nil {
		return nil, err
	}
	var opened []Group
	for _, g := range all {
		if !g.Opens(place) {
			continue
		}
		opened = append(opened, g)
		gone := func(p string) bool { return p == place }
		g.Places = slices.DeleteFunc(slices.Clone(g.Places), gone)
		g.AlwaysOpen = slices.DeleteFunc(slices.Clone(g.AlwaysOpen), gone)
		if err := putGroup(tx, g); err != nil {
			return nil, err
		}
	}
	return opened, nil
}

// setMembers makes the people with those IDs, and no one else, the
// group's: each person's record changes only where it must.
func setMembers(tx *bolt.Tx, group string, in []string) error {
	all, err := List(tx)
	if err != nil {
		return err
	}
	for _, p := range all {
		_, want := slices.BinarySearch(in, p.ID)
		if want == p.In(group) {
			continue
		}
		if want {
			p.Groups = append(slices.Clone(p.Groups), group)
			slices.Sort(p.Groups)
		} else {
			p.Groups = slices.DeleteFunc(slices.Clone(p.Groups), func(g string) bool { return g == group })
		}
		if err := putPerson(tx, p); err != nil {
			return err
		}
	}
	return nil
}

func byName(a, aID, b, bID string) int {
	if c := strings.Compare(strings.ToLower(a), strings.ToLower(b)); c != 0 {
		return c
	}
	return strings.Compare(aID, bID)
}

func putPerson(tx *bolt.Tx, p Person) error {
	v, err := json.Marshal(personRecord{Name: p.Name, Email: p.Email, Groups: append([]string{}, p.Groups...), Until: p.Until, Added: p.Added})
	if err != nil {
		return err
	}
	return tx.Bucket(store.People).Put([]byte(p.ID), v)
}

func putGroup(tx *bolt.Tx, g Group) error {
	v, err := json.Marshal(groupRecord{Name: g.Name, Places: append([]string{}, g.Places...), AlwaysOpen: append([]string{}, g.AlwaysOpen...),
		WindowHours: int(g.Window / time.Hour), Added: g.Added})
	if err != nil {
		return err
	}
	return tx.Bucket(store.Groups).Put([]byte(g.ID), v)
}

// strict reads one JSON value exactly: no unknown field and nothing after.
func strict(id, v []byte, limit int, into any) error {
	if !store.ValidID(id) || len(v) > limit {
		return ErrRecord
	}
	d := json.NewDecoder(bytes.NewReader(v))
	d.DisallowUnknownFields()
	if err := d.Decode(into); err != nil || d.Decode(&struct{}{}) != io.EOF {
		return ErrRecord
	}
	return nil
}

// decodePerson and decodeGroup take a record only as put wrote it: a list
// is always written, empty as [], so null or no list at all is damage.
func decodePerson(id, v []byte) (Person, error) {
	var r personRecord
	if err := strict(id, v, maxRecord, &r); err != nil {
		return Person{}, err
	}
	if !names.Valid(r.Name) || r.Email != "" && !ValidEmail(r.Email) || r.Until < 0 || r.Added <= 0 || r.Groups == nil || !sortedIDs(r.Groups, MaxGroups) {
		return Person{}, ErrRecord
	}
	return Person{ID: string(id), Name: r.Name, Email: r.Email, Groups: r.Groups, Until: r.Until, Added: r.Added}, nil
}

func decodeGroup(id, v []byte) (Group, error) {
	var r groupRecord
	if err := strict(id, v, maxRecord, &r); err != nil {
		return Group{}, err
	}
	window, ok := windowOf(r.WindowHours)
	if !ok || !names.Valid(r.Name) || r.Added <= 0 || r.Places == nil || !sortedIDs(r.Places, places.MaxPlaces) ||
		r.AlwaysOpen == nil || !sortedIDs(r.AlwaysOpen, places.MaxPlaces) {
		return Group{}, ErrRecord
	}
	for _, p := range r.AlwaysOpen {
		if _, ok := slices.BinarySearch(r.Places, p); !ok {
			return Group{}, ErrRecord
		}
	}
	return Group{ID: string(id), Name: r.Name, Places: r.Places, AlwaysOpen: r.AlwaysOpen, Window: window, Added: r.Added}, nil
}
