// Package places keeps the places behind the door: each a name people know
// and where it is. borted keeps them in its store and is their only
// writer. A place must lie inside the ceiling root set on the server: the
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

// maxRecord bounds one stored place: a stopped web place holds two
// certificates, and JSON writes some characters of a name as six.
const maxRecord = 4096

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

// Place is one place behind the door, reached one of two ways. Devices
// connect to Where themselves; or, for a web place, Borte opens Web for them
// and Where is empty, so that no device's grant can ever be made from it.
type Place struct {
	ID    string
	Name  string
	Icon  string // one of Icons, by its ID in web/icons.svg
	Where Where  // where devices connect; empty for a web place
	Web   *Web   // what Borte opens; nil for a place reached directly
	Added int64  // Unix seconds
}

// Outside says why the ceiling does not cover where p is, or "" when it
// does: where devices connect, or where a web place's app is.
func (p Place) Outside(c *ceiling.Ceiling) string { return Outside(c, p.where()) }

// Widen is root's command that has the ceiling cover where p is.
func (p Place) Widen(c *ceiling.Ceiling) string { return Widen(c, p.where()) }

func (p Place) where() Where {
	if p.Web != nil {
		return p.Web.App.where()
	}
	return p.Where
}

// Kind says what p is, for people.
func (p Place) Kind() string {
	if p.Web != nil {
		return "A web app Borte opens"
	}
	return KindOf(p.Where).Say
}

// record is a place as the store keeps it, under its ID: proto, network and
// ports for a place reached directly, or web for a web place, never both
// and never neither. Every other field is required; decode takes only what
// write writes.
type record struct {
	Name    string       `json:"name"`
	Icon    string       `json:"icon"`
	Proto   uint8        `json:"proto,omitzero"`
	Network netip.Prefix `json:"network,omitzero"`
	Ports   [][2]uint16  `json:"ports,omitzero"`
	Web     *webRecord   `json:"web,omitzero"`
	Added   int64        `json:"added"`
}

// webRecord is a web place's name in the browser and its app's address, each
// in its one form, what an https:// app is held to, and what it showed
// instead while the place is stopped.
type webRecord struct {
	Label   string      `json:"label"`
	App     string      `json:"app"`
	Cert    *certRecord `json:"cert,omitzero"`
	Stopped *certRecord `json:"stopped,omitzero"`
}

// Add keeps a new place devices connect to themselves, with one of Borte's
// icons. It refuses a name another place has in any case, a place outside
// the ceiling or where another place is already, and a 257th. An error for
// the person says what to do in its text after the colon.
func Add(tx *bolt.Tx, c *ceiling.Ceiling, name string, w Where, icon string, now time.Time) (Place, error) {
	return keep(tx, c, Place{Name: name, Icon: icon, Where: w}, now)
}

// AddWeb keeps a new web place, as Add does: its app must be inside the
// ceiling, an https:// app must have the certificate it is held to, and no
// other web place may have its name in the browser. Two web
// places may share one app's address, since the app tells them apart by the
// name asked for.
func AddWeb(tx *bolt.Tx, c *ceiling.Ceiling, name string, w Web, icon string, now time.Time) (Place, error) {
	return keep(tx, c, Place{Name: name, Icon: icon, Web: &w}, now)
}

// keep checks a place Add or AddWeb made and writes it under a new ID.
func keep(tx *bolt.Tx, c *ceiling.Ceiling, p Place, now time.Time) (Place, error) {
	if !names.Valid(p.Name) {
		return Place{}, ErrName
	}
	if !ValidIcon(p.Icon) {
		return Place{}, ErrIcon
	}
	if !p.valid() || now.Unix() <= 0 {
		return Place{}, ErrInput
	}
	if say := p.Outside(c); say != "" {
		return Place{}, fmt.Errorf("%w: %s", ErrOutside, say)
	}
	if p.Web != nil && (!p.Web.held() || p.Web.Stopped != 0) {
		return Place{}, ErrCert
	}
	all, err := List(tx)
	if err != nil {
		return Place{}, err
	}
	for _, o := range all {
		switch {
		case names.Same(o.Name, p.Name):
			return Place{}, ErrTaken
		case o.Web != nil && p.Web != nil && o.Web.Label == p.Web.Label:
			return Place{}, fmt.Errorf("%w: %s", ErrLabelTaken, o.Name+" has that name in the browser. Choose another.")
		case o.Web == nil && p.Web == nil && o.Where.Same(p.Where):
			return Place{}, fmt.Errorf("%w: %s", ErrSame, o.Name+" is there already.")
		}
	}
	if len(all) >= MaxPlaces {
		return Place{}, ErrFull
	}
	if p.Web == nil {
		p.ID, err = store.NewID()
	} else if inUse, nerr := numbers(tx, all); nerr != nil {
		err = nerr
	} else {
		p.ID, err = freeID(inUse, drawID)
	}
	if err != nil {
		return Place{}, err
	}
	p.Added = now.Unix()
	return p, write(tx, p)
}

// write puts p in the store, under its ID.
func write(tx *bolt.Tx, p Place) error {
	r := record{Name: p.Name, Icon: p.Icon, Added: p.Added}
	if p.Web != nil {
		r.Web = p.Web.record()
	} else {
		r.Proto, r.Network = uint8(p.Where.Proto), p.Where.Network
		for _, pr := range p.Where.Ports {
			r.Ports = append(r.Ports, [2]uint16{pr.First, pr.Last})
		}
	}
	v, err := json.Marshal(r)
	if err != nil {
		return err
	}
	return tx.Bucket(store.Places).Put([]byte(p.ID), v)
}

// valid reports whether p is reached in exactly one way, at what ParseWhere
// or ParseLabel and ParseApp return.
func (p Place) valid() bool {
	if p.Web != nil {
		return p.Web.valid() && p.Where.Proto == 0 && p.Where.Network == netip.Prefix{} && p.Where.Ports == nil
	}
	return p.Where.valid()
}

// List returns every place, by name in any case, then by ID. A damaged
// record fails the whole list rather than hide a place, and so do two web
// places borte-netd could not tell apart.
func List(tx *bolt.Tx) ([]Place, error) {
	var out []Place
	taken := make(map[uint32]bool)
	err := tx.Bucket(store.Places).ForEach(func(k, v []byte) error {
		p, err := decode(k, v)
		if err != nil {
			return err
		}
		if p.Web != nil {
			n := Number(p.ID)
			if taken[n] {
				return ErrRecord
			}
			taken[n] = true
		}
		out = append(out, p)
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

// HasWeb reports whether Borte keeps a web place.
func HasWeb(tx *bolt.Tx) (bool, error) {
	all, err := List(tx)
	return slices.ContainsFunc(all, func(p Place) bool { return p.Web != nil }), err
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
	return decode([]byte(id), v)
}

// Remove deletes a place and returns it as it was.
func Remove(tx *bolt.Tx, id string) (Place, error) {
	p, err := ByID(tx, id)
	if err != nil {
		return Place{}, err
	}
	return p, tx.Bucket(store.Places).Delete([]byte(id))
}

// place is the place a record holds, or false when no place can be what it
// holds.
func (r record) place(id string) (Place, bool) {
	p := Place{ID: id, Name: r.Name, Icon: r.Icon, Added: r.Added, Where: Where{Proto: ceiling.Proto(r.Proto), Network: r.Network}}
	for _, pr := range r.Ports {
		p.Where.Ports = append(p.Where.Ports, ceiling.PortRange{First: pr[0], Last: pr[1]})
	}
	if r.Web != nil {
		var ok bool
		if p.Web, ok = r.Web.web(); !ok || r.Ports != nil || Number(id) == 0 {
			return Place{}, false
		}
	}
	return p, names.Valid(p.Name) && ValidIcon(p.Icon) && p.Added > 0 && p.valid()
}

// decode reads a place exactly as write writes one.
func decode(id, v []byte) (Place, error) {
	if !store.ValidID(id) || len(v) > maxRecord {
		return Place{}, ErrRecord
	}
	d := json.NewDecoder(bytes.NewReader(v))
	d.DisallowUnknownFields()
	var r record
	if err := d.Decode(&r); err != nil || d.Decode(&struct{}{}) != io.EOF {
		return Place{}, ErrRecord
	}
	p, ok := r.place(string(id))
	if !ok {
		return Place{}, ErrRecord
	}
	return p, nil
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
