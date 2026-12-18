// Package places keeps the places behind the door: each a name people know
// and where it is. borted keeps them in its store and is their only
// writer. A place must lie inside the ceiling root wrote at install: the
// pages refuse one outside it where it is typed, and borte-netd checks every
// grant against its own copy again.
package places

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/ceiling"
	"github.com/denyfirst/borte/internal/names"
	"github.com/denyfirst/borte/internal/store"
)

// MaxPlaces is the most places Borte keeps.
const MaxPlaces = 256

// maxRecord bounds one stored place.
const maxRecord = 2048

var (
	ErrName     = errors.New("a place's name is 1 to 64 bytes on one line, with no space at either end and nothing that looks like a key or a code")
	ErrTaken    = errors.New("a place has that name already")
	ErrFull     = errors.New("no room for another place: Borte keeps at most 256")
	ErrNotFound = errors.New("no such place")
	ErrRecord   = errors.New("a place's record is damaged")
	ErrOutside  = errors.New("outside the ceiling")
	ErrSame     = errors.New("another place is there already")
	ErrInput    = errors.New("not a place this package adds")
	ErrIcon     = errors.New("not one of Borte's icons")
)

// Place is one place behind the door.
type Place struct {
	ID    string
	Name  string
	Icon  string // one of Icons, by its ID in web/icons.svg
	Where Where
	Added int64 // Unix seconds
}

// record is a place as the store keeps it, under its ID. Every field is
// required; decode takes only what Add writes.
type record struct {
	Name    string       `json:"name"`
	Icon    string       `json:"icon"`
	Proto   uint8        `json:"proto"`
	Network netip.Prefix `json:"network"`
	Ports   [][2]uint16  `json:"ports"`
	Added   int64        `json:"added"`
}

// Add keeps a new place with one of Borte's icons, refusing a name another
// place has in any case, a place outside the ceiling or where another place
// is already, and a 257th. An error for the person says what to do in its
// text after the colon.
func Add(tx *bolt.Tx, c *ceiling.Ceiling, name string, w Where, icon string, now time.Time) (Place, error) {
	if !names.Valid(name) {
		return Place{}, ErrName
	}
	if !ValidIcon(icon) {
		return Place{}, ErrIcon
	}
	if !w.valid() || now.Unix() <= 0 {
		return Place{}, ErrInput
	}
	if say := Outside(c, w); say != "" {
		return Place{}, fmt.Errorf("%w: %s", ErrOutside, say)
	}
	all, err := List(tx)
	if err != nil {
		return Place{}, err
	}
	for _, p := range all {
		switch {
		case names.Same(p.Name, name):
			return Place{}, ErrTaken
		case p.Where.Same(w):
			return Place{}, fmt.Errorf("%w: %s", ErrSame, p.Name+" is there already.")
		}
	}
	if len(all) >= MaxPlaces {
		return Place{}, ErrFull
	}
	id, err := store.NewID()
	if err != nil {
		return Place{}, err
	}
	r := record{Name: name, Icon: icon, Proto: uint8(w.Proto), Network: w.Network, Added: now.Unix()}
	for _, p := range w.Ports {
		r.Ports = append(r.Ports, [2]uint16{p.First, p.Last})
	}
	v, err := json.Marshal(r)
	if err != nil {
		return Place{}, err
	}
	if err := tx.Bucket(store.Places).Put([]byte(id), v); err != nil {
		return Place{}, err
	}
	return r.place(id), nil
}

// List returns every place, by name in any case, then by ID. A damaged
// record fails the whole list rather than hide a place.
func List(tx *bolt.Tx) ([]Place, error) {
	var out []Place
	err := tx.Bucket(store.Places).ForEach(func(k, v []byte) error {
		r, err := decode(k, v)
		if err != nil {
			return err
		}
		out = append(out, r.place(string(k)))
		return nil
	})
	if err != nil {
		return nil, err
	}
	slices.SortFunc(out, func(a, b Place) int {
		if c := strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)); c != 0 {
			return c
		}
		return strings.Compare(a.ID, b.ID)
	})
	return out, nil
}

// ByID returns one place.
func ByID(tx *bolt.Tx, id string) (Place, error) {
	if !store.ValidID([]byte(id)) {
		return Place{}, ErrNotFound
	}
	v := tx.Bucket(store.Places).Get([]byte(id))
	if v == nil {
		return Place{}, ErrNotFound
	}
	r, err := decode([]byte(id), v)
	if err != nil {
		return Place{}, err
	}
	return r.place(id), nil
}

// Remove deletes a place and returns it as it was.
func Remove(tx *bolt.Tx, id string) (Place, error) {
	p, err := ByID(tx, id)
	if err != nil {
		return Place{}, err
	}
	return p, tx.Bucket(store.Places).Delete([]byte(id))
}

func (r record) place(id string) Place {
	p := Place{ID: id, Name: r.Name, Icon: r.Icon, Added: r.Added, Where: Where{Proto: ceiling.Proto(r.Proto), Network: r.Network}}
	for _, pr := range r.Ports {
		p.Where.Ports = append(p.Where.Ports, ceiling.PortRange{First: pr[0], Last: pr[1]})
	}
	return p
}

// decode reads a record exactly as Add writes one.
func decode(id, v []byte) (record, error) {
	if !store.ValidID(id) || len(v) > maxRecord {
		return record{}, ErrRecord
	}
	d := json.NewDecoder(bytes.NewReader(v))
	d.DisallowUnknownFields()
	var r record
	if err := d.Decode(&r); err != nil || d.Decode(&struct{}{}) != io.EOF {
		return record{}, ErrRecord
	}
	if !names.Valid(r.Name) || !ValidIcon(r.Icon) || r.Added <= 0 || !r.place(string(id)).Where.valid() {
		return record{}, ErrRecord
	}
	return r, nil
}

// Kind is what a place is, said for people, and its icon.
type Kind struct {
	Say  string
	Icon string // an icon's ID in web/icons.svg
}

// well-known ports, by what they are.
var known = map[ceiling.PortRange]Kind{
	{First: 22, Last: 22}:       {"SSH", "i-terminal"},
	{First: 80, Last: 80}:       {"A web app over plain HTTP", "i-globe"},
	{First: 443, Last: 443}:     {"A web app over HTTPS", "i-globe"},
	{First: 445, Last: 445}:     {"Windows file sharing", "i-folder"},
	{First: 631, Last: 631}:     {"Printing over IPP", "i-printer"},
	{First: 3389, Last: 3389}:   {"Remote desktop", "i-monitor"},
	{First: 5900, Last: 5900}:   {"Screen sharing", "i-monitor"},
	{First: 5432, Last: 5432}:   {"PostgreSQL", "i-database"},
	{First: 3306, Last: 3306}:   {"MySQL", "i-database"},
	{First: 1433, Last: 1433}:   {"SQL Server", "i-database"},
	{First: 53, Last: 53}:       {"DNS", "i-places"},
	{First: 389, Last: 389}:     {"A directory over LDAP", "i-places"},
	{First: 636, Last: 636}:     {"A directory over LDAPS", "i-places"},
	{First: 2049, Last: 2049}:   {"NFS file sharing", "i-folder"},
	{First: 9418, Last: 9418}:   {"Git", "i-git"},
	{First: 27017, Last: 27017}: {"MongoDB", "i-database"},
}

// KindOf says what a place is by its ports: a well-known service, or the
// ports themselves. A place that is a network says so.
func KindOf(w Where) Kind {
	k := Kind{Say: protoName(w.Proto) + " " + portList(w.Ports, "and", 4), Icon: "i-places"}
	switch {
	case len(w.Ports) == 1:
		if kn, ok := known[w.Ports[0]]; ok && (w.Proto == ceiling.TCP || w.Ports[0].First == 53) {
			k = kn
		}
	case slices.Equal(w.Ports, []ceiling.PortRange{{First: 80, Last: 80}, {First: 443, Last: 443}}) && w.Proto == ceiling.TCP:
		k = Kind{"A web app", "i-globe"}
	}
	if !w.Single() {
		k.Say += " on a whole network"
	}
	return k
}

// Icon is one of the icons an admin may give a place, by its ID in
// web/icons.svg, and what it shows, said for people.
type Icon struct{ ID, Say string }

// icons are Borte's own icons for places, in the order the add form offers
// them (ADR 0006). Never an app's own icon or an uploaded image: Borte would
// have to fetch or keep a file no admin looked at.
var icons = []Icon{
	{"i-globe", "Web"}, {"i-doc", "Docs"}, {"i-git", "Git"}, {"i-chart", "Dashboard"}, {"i-monitor", "Screen"},
	{"i-database", "Database"}, {"i-folder", "Files"}, {"i-terminal", "Terminal"}, {"i-printer", "Printer"}, {"i-places", "Other"},
}

// Icons returns the icons a place may have, in the add form's order.
func Icons() []Icon { return slices.Clone(icons) }

// ValidIcon reports whether id is one of Icons.
func ValidIcon(id string) bool {
	return slices.ContainsFunc(icons, func(i Icon) bool { return i.ID == id })
}

// Guess is the icon Borte offers for a place at w until the admin picks
// another: its kind's.
func Guess(w Where) string { return KindOf(w).Icon }

// Guesses are the guesses for TCP ports, keyed by the ports as the add form
// sorts them, numbers joined by commas, so the form can follow an address as
// it is typed. Every other address, UDP included, gets "i-places".
func Guesses() map[string]string {
	out := map[string]string{"80,443": "i-globe"}
	for p, k := range known {
		if p.First == p.Last && k.Icon != "i-places" {
			out[strconv.Itoa(int(p.First))] = k.Icon
		}
	}
	return out
}
