package pages

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/audit"
	"github.com/denyfirst/borte/internal/ceiling"
	"github.com/denyfirst/borte/internal/names"
	"github.com/denyfirst/borte/internal/people"
	"github.com/denyfirst/borte/internal/places"
)

// Sentences of the places' API.
const (
	sayPlaceName = "A name is 1 to 64 characters on one line, and nothing that looks like a key or a code."
	sayTaken     = "A place has that name already. Choose another."
	sayFull      = "Borte keeps at most 256 places. Remove one first."
	sayGone      = "That place is gone already."
)

type placeRow struct {
	ID, Name   string
	Kind, Icon string
	Where      string
	Outside    string   // why the ceiling no longer covers it, or ""
	Groups     []string // the groups that open it, by name
}

// iconPick is one icon the add form offers, and whether it is chosen.
type iconPick struct {
	places.Icon
	Checked bool
}

type placesView struct {
	shell
	Ceiling []string
	List    []placeRow
	Full    bool
	Icons   []iconPick
	Guesses string // Borte's guesses by ports, as JSON, for the form to follow the address typed
}

// guesses are places.Guesses as the add form reads them.
var guesses = func() string {
	b, err := json.Marshal(places.Guesses())
	if err != nil {
		panic(err)
	}
	return string(b)
}()

// ceilingRules are the ceiling's rules as the Places page shows them.
func ceilingRules(c *ceiling.Ceiling) []string {
	var out []string
	for _, r := range c.Rules() {
		out = append(out, places.Where{Proto: r.Proto, Network: r.Network, Ports: r.Ports}.String())
	}
	return out
}

// placesPage lists the places and the ceiling, with the form that adds one.
func (a *adminPages) placesPage(w http.ResponseWriter, r *http.Request, in signedIn) {
	v := placesView{Ceiling: ceilingRules(a.Ceiling), Guesses: guesses}
	// Until an address is typed, Borte's guess is the plain icon.
	for _, i := range places.Icons() {
		v.Icons = append(v.Icons, iconPick{Icon: i, Checked: i.ID == "i-places"})
	}
	if err := a.Store.View(func(tx *bolt.Tx) error {
		all, err := places.List(tx)
		if err != nil {
			return err
		}
		groups, err := people.ListGroups(tx)
		if err != nil {
			return err
		}
		v.shell = a.shellFor(r, tx, in, "places", "Places")
		for _, p := range all {
			k := places.KindOf(p.Where)
			row := placeRow{ID: p.ID, Name: p.Name, Kind: k.Say, Icon: p.Icon, Where: p.Where.String(),
				Outside: places.Outside(a.Ceiling, p.Where)}
			for _, g := range groups {
				if g.Opens(p.ID) {
					row.Groups = append(row.Groups, g.Name)
				}
			}
			v.List = append(v.List, row)
		}
		v.Full = len(all) >= places.MaxPlaces
		return nil
	}); err != nil {
		a.Log.Error("reading the places", "why", err.Error())
		plain(w, http.StatusInternalServerError, "Borte could not read its places.")
		return
	}
	a.render(w, http.StatusOK, "places", v)
}

// addPlace keeps a new place with the icon the admin chose. A place the
// ceiling does not cover, or one whose name or address another place has, is
// refused with a sentence for the field it is about, and the refusal is in
// the audit log. An icon that is not one of Borte's is refused unread.
func (a *adminPages) addPlace(w http.ResponseWriter, r *http.Request, in signedIn) {
	body, ok := object(r, "name", "where", "icon")
	if !ok || !places.ValidIcon(body["icon"]) {
		answer(w, http.StatusBadRequest, reply{Say: sayRead})
		return
	}
	if !validTyped(body["name"]) || !validTyped(body["where"]) {
		answer(w, http.StatusBadRequest, reply{Say: sayRead})
		return
	}
	name := strings.TrimSpace(body["name"])
	if !names.Valid(name) {
		answer(w, http.StatusBadRequest, reply{Say: sayPlaceName, Field: "name"})
		return
	}
	where, err := places.ParseWhere(body["where"])
	if err != nil {
		answer(w, http.StatusBadRequest, reply{Say: places.Say(err), Field: "where"})
		return
	}
	now := a.Now()
	// A refusal is recorded in the same transaction, which then commits.
	var refused error
	err = a.Store.Update(func(tx *bolt.Tx) error {
		_, err := places.Add(tx, a.Ceiling, name, where, body["icon"], now)
		rec := audit.Record{Time: now.Unix(), Actor: in.admin.Name, Device: in.Device, Action: "place-add", Outcome: audit.Done,
			Say: in.admin.Name + " added the place " + name + ", at " + where.String() + "."}
		switch {
		case err == nil:
		case errors.Is(err, places.ErrOutside), errors.Is(err, places.ErrTaken), errors.Is(err, places.ErrSame), errors.Is(err, places.ErrFull):
			refused = err
			rec.Outcome = audit.Refused
			rec.Say = in.admin.Name + " could not add the place " + name + ", at " + where.String() + ": " + refusedBecause(err)
		default:
			return err
		}
		_, err = audit.Append(tx, rec)
		return err
	})
	if err == nil {
		err = refused
	}
	switch {
	case err == nil:
		answer(w, http.StatusOK, reply{Next: "/places"})
	case errors.Is(err, places.ErrOutside):
		answer(w, http.StatusForbidden, reply{Say: places.Say(err), Field: "where"})
	case errors.Is(err, places.ErrSame):
		answer(w, http.StatusConflict, reply{Say: places.Say(err), Field: "where"})
	case errors.Is(err, places.ErrTaken):
		answer(w, http.StatusConflict, reply{Say: sayTaken, Field: "name"})
	case errors.Is(err, places.ErrFull):
		answer(w, http.StatusConflict, reply{Say: sayFull})
	default:
		a.Log.Error("adding a place", "why", err.Error())
		answer(w, http.StatusInternalServerError, reply{Say: sayFailed})
	}
}

// refusedBecause is a refusal's reason as the audit log says it.
func refusedBecause(err error) string {
	switch {
	case errors.Is(err, places.ErrOutside):
		return "it is outside the ceiling."
	case errors.Is(err, places.ErrTaken):
		return "another place has that name."
	case errors.Is(err, places.ErrSame):
		return places.Say(err)
	default:
		return "Borte keeps at most 256 places."
	}
}

// removePlace deletes a place by its ID.
func (a *adminPages) removePlace(w http.ResponseWriter, r *http.Request, in signedIn) {
	body, ok := object(r, "id")
	if !ok {
		answer(w, http.StatusBadRequest, reply{Say: sayRead})
		return
	}
	now := a.Now()
	err := a.Store.Update(func(tx *bolt.Tx) error {
		gone, err := places.Remove(tx, body["id"])
		if err != nil {
			return err
		}
		// No group may keep opening a place that is gone.
		opened, err := people.ForgetPlace(tx, gone.ID)
		if err != nil {
			return err
		}
		say := in.admin.Name + " removed the place " + gone.Name + ", at " + gone.Where.String() + "."
		if len(opened) > 0 {
			var groups []string
			for _, g := range opened {
				groups = append(groups, g.Name)
			}
			say += stop(" It left " + list(byName(groups), audit.MaxSay-len(say)-10))
		}
		_, err = audit.Append(tx, audit.Record{Time: now.Unix(), Actor: in.admin.Name, Device: in.Device, Action: "place-remove",
			Outcome: audit.Done, Say: say})
		return err
	})
	switch {
	case err == nil:
		// The groups that opened it no longer do: their people's devices
		// lose its grants now.
		a.sync()
		answer(w, http.StatusOK, reply{Next: "/places"})
	case errors.Is(err, places.ErrNotFound):
		answer(w, http.StatusNotFound, reply{Say: sayGone})
	default:
		a.Log.Error("removing a place", "why", err.Error())
		answer(w, http.StatusInternalServerError, reply{Say: sayFailed})
	}
}

// validTyped is what a field of the API may hold at all: at most a few
// hundred bytes of text on one line. What it means is checked after.
func validTyped(s string) bool {
	return len(s) <= 256 && !strings.ContainsAny(s, "\r\n\x00")
}
