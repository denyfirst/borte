package pages

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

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
	sayLongName  = "With this gate's name after it, that name is longer than a name on the network may be. Choose a shorter one."
)

type placeRow struct {
	ID, Name   string
	Kind, Icon string
	Where      string    // where devices connect, or "" for a web place
	Web        string    // a web place's whole name in the browser, or ""
	App        string    // and its app's address
	Wait       string    // why no browser opens it yet, as webWait says it, or ""
	CertName   string    // the name an https:// app's public certificate is for, or ""
	Trusted    time.Time // when an admin trusted the app's own certificate, or zero
	Stopped    time.Time // when Borte stopped opening it, or zero
	Changed    string    // and both certificates, as JSON for the dialog
	Outside    string    // why the ceiling no longer covers it, or ""
	Widen      string    // and root's command that would have it do so
	Groups     []string  // the groups that open it, by name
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
	// WebPlaces offers places Borte opens, chosen until the admin chooses
	// Direct: borted can look at an app's certificate.
	WebPlaces  bool
	MaxLabel   int
	FreshUntil int64 // when the session's last code stops counting; 0 for never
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
	v := placesView{Ceiling: ceilingRules(a.Ceiling), Guesses: guesses, WebPlaces: a.Look != nil, MaxLabel: places.MaxLabel}
	// Borte's guess is the globe for a web place, and the plain icon for a
	// place reached directly until its address is typed.
	guess := "i-places"
	if v.WebPlaces {
		guess = "i-globe"
	}
	for _, i := range places.Icons() {
		v.Icons = append(v.Icons, iconPick{Icon: i, Checked: i.ID == guess})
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
		if !in.Fresh.IsZero() {
			v.FreshUntil = in.FreshUntil().Unix()
		}
		wait := webWaitIn(tx, a.PlacesCertificate, a.Now())
		for _, p := range all {
			row := placeRow{ID: p.ID, Name: p.Name, Kind: p.Kind(), Icon: p.Icon}
			if why := p.Outside(a.Ceiling); why != "" {
				row.Outside, row.Widen = why+places.NobodyIn, p.Widen(a.Ceiling)
			}
			if p.Web != nil {
				row.Web, row.App, row.Wait = p.Web.Label+"."+a.Name, p.Web.App.String(), wait
				row.CertName = p.Web.Cert.Name
				if p.Web.App.TLS && !p.Web.Cert.Public() {
					row.Trusted = time.Unix(p.Web.Trusted, 0)
				}
				if p.Web.Stopped != 0 {
					row.Stopped = time.Unix(p.Web.Stopped, 0)
					if row.Changed, err = changedOf(*p.Web, a.Now()); err != nil {
						return err
					}
				}
			} else {
				row.Where = p.Where.String()
			}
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

// addPlace keeps a new place with the icon the admin chose: one devices
// connect to at "where", or one Borte opens, with its name in the browser
// and its app's address. A place the ceiling does not cover, or one whose
// name, name in the browser or address another place has, is refused with a
// sentence for the field it is about, and the refusal is in the audit log.
// An https:// app is added only with the certificate the admin took, which
// Borte looks at once more first. An icon that is not one of Borte's, or a
// field of the other kind of place, is refused unread.
func (a *adminPages) addPlace(w http.ResponseWriter, r *http.Request, in signedIn) {
	body, ok := object(r, "name", "icon", "how", "where", "label", "app", "cert")
	web := body["how"] == "web" && a.Look != nil
	if !ok || !places.ValidIcon(body["icon"]) ||
		!validTyped(body["name"]) || !validTyped(body["where"]) || !validTyped(body["label"]) || !validTyped(body["app"]) || !validTyped(body["cert"]) ||
		!web && body["how"] != "direct" || web && body["where"] != "" || !web && body["label"]+body["app"]+body["cert"] != "" {
		answer(w, http.StatusBadRequest, reply{Say: sayRead})
		return
	}
	name := strings.TrimSpace(body["name"])
	if !names.Valid(name) {
		answer(w, http.StatusBadRequest, reply{Say: sayPlaceName, Field: "name"})
		return
	}
	// p is the place as typed, which the audit log names; add keeps it.
	p := places.Place{Name: name}
	now := a.Now()
	var add func(tx *bolt.Tx) error
	at := "where" // the field its address was typed in
	if web {
		at = "app"
		typed, ok := a.webTyped(w, body)
		if !ok {
			return
		}
		if !typed.App.TLS && body["cert"] != "" {
			answer(w, http.StatusBadRequest, reply{Say: sayRead})
			return
		}
		// Borte connects to no app outside the ceiling: AddWeb refuses one
		// below, with no certificate looked at.
		if typed.App.TLS && typed.App.Outside(a.Ceiling) == "" && !a.hold(w, r, &typed, body["cert"], now) {
			return
		}
		p.Web = &typed
		add = func(tx *bolt.Tx) error {
			_, err := places.AddWeb(tx, a.Ceiling, name, *p.Web, body["icon"], now)
			return err
		}
	} else {
		where, err := places.ParseWhere(body["where"])
		if err != nil {
			answer(w, http.StatusBadRequest, reply{Say: places.Say(err), Field: at})
			return
		}
		p.Where = where
		add = func(tx *bolt.Tx) error {
			_, err := places.Add(tx, a.Ceiling, name, where, body["icon"], now)
			return err
		}
	}
	// A refusal is recorded in the same transaction, which then commits.
	var refused error
	err := a.Store.Update(func(tx *bolt.Tx) error {
		err := add(tx)
		rec := audit.Record{Time: now.Unix(), Actor: in.admin.Name, Device: in.Device, Action: "place-add", Outcome: audit.Done,
			Say: in.admin.Name + " added the " + placeSays(p) + "."}
		switch {
		case err == nil && p.Web != nil && p.Web.App.TLS:
			if _, err := audit.Append(tx, rec); err != nil {
				return err
			}
			rec.Action, rec.Say = "place-trust", trustSays(in.admin.Name, p)
		case err == nil:
		case errors.Is(err, places.ErrOutside), errors.Is(err, places.ErrTaken), errors.Is(err, places.ErrLabelTaken), errors.Is(err, places.ErrSame), errors.Is(err, places.ErrFull):
			refused = err
			rec.Outcome = audit.Refused
			if errors.Is(err, places.ErrOutside) {
				rec.Action = placeOutside
			}
			rec.Say = in.admin.Name + " could not add the " + placeSays(p) + ": " + refusedBecause(err)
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
		answer(w, http.StatusForbidden, reply{Say: places.Say(err) + places.IfNeeded, Run: p.Widen(a.Ceiling), Field: at})
	case errors.Is(err, places.ErrSame):
		answer(w, http.StatusConflict, reply{Say: places.Say(err), Field: at})
	case errors.Is(err, places.ErrLabelTaken):
		answer(w, http.StatusConflict, reply{Say: places.Say(err), Field: "label"})
	case errors.Is(err, places.ErrTaken):
		answer(w, http.StatusConflict, reply{Say: sayTaken, Field: "name"})
	case errors.Is(err, places.ErrFull):
		answer(w, http.StatusConflict, reply{Say: sayFull})
	default:
		a.Log.Error("adding a place", "why", err.Error())
		answer(w, http.StatusInternalServerError, reply{Say: sayFailed})
	}
}

// placeSays names a place and where it is, as the audit log says them. It
// leaves out the gate's own name, which every web place's name ends with.
func placeSays(p places.Place) string {
	if p.Web != nil {
		return "web place " + p.Name + ", named " + p.Web.Label + " in the browser, from " + p.Web.App.String()
	}
	return "place " + p.Name + ", at " + p.Where.String()
}

// refusedBecause is a refusal's reason as the audit log says it.
func refusedBecause(err error) string {
	switch {
	case errors.Is(err, places.ErrOutside):
		return "it is outside the ceiling."
	case errors.Is(err, places.ErrTaken):
		return "another place has that name."
	case errors.Is(err, places.ErrLabelTaken):
		return "another web place has that name in the browser."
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
		say := in.admin.Name + " removed the " + placeSays(gone) + "."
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
