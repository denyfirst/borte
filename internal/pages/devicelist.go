package pages

import (
	"net/http"
	"slices"
	"strings"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/admins"
	"github.com/denyfirst/borte/internal/people"
	"github.com/denyfirst/borte/internal/places"
)

// deviceItem is one device as the Devices page says it: its state in a
// sentence, whose it is, and when it stops reaching anything.
type deviceItem struct {
	ID, Title, Addr string
	Icon            string // its icon in the sprite
	State           string // the state's word: "Connected", "Not seen" or "Never connected."
	Lit             string // the state's colour: on or off
	After           string // the rest of the first sentence
	Admin           bool   // an admin's device: it reaches the admin page
	Reach           string // the places it reaches, said as a list
	Nothing         string // the sentence said instead when it reaches nothing
	Assigned        bool
	Person          string
	face
	Here      bool      // the session is on it
	Until     time.Time // when it stops reaching anything; zero for no end
	Ended     bool
	Own       int64 // its own end, for the dialog; 0 for none
	Theirs    int64 // its person's end; 0 for none
	Connected bool
}

// ownerPick is a person the Add device dialog offers.
type ownerPick struct {
	ID, Name string
	Devices  int  // how many they hold, for the name it suggests
	Reaches  bool // they reach a place now, so a new device widens and asks for a code
}

type devicesView struct {
	shell
	Devices                    []deviceItem
	Show                       string // "", "on", "unassigned" or "admin"
	All, On, Unassigned, Admin int
	Owners                     []ownerPick
	Full                       bool  // Borte keeps as many devices as it may
	FreshUntil                 int64 // when the session's last code stops counting; 0 for never
}

// kindIcon guesses a device's icon from its name: a phone or tablet by
// the words people call one, a laptop otherwise, and the plain device
// while no one holds it.
func kindIcon(d people.Device) string {
	if !d.Assigned() {
		return "i-devices"
	}
	name := strings.ToLower(d.Name)
	for _, w := range []string{"phone", "mobile", "tablet", "ipad", "android", "pixel", "galaxy"} {
		if strings.Contains(name, w) {
			return "i-phone"
		}
	}
	return "i-laptop"
}

// devicesPage lists every device Borte keeps, each with its state in a
// sentence, and the dialogs that add one and set its end.
func (a *adminPages) devicesPage(w http.ResponseWriter, r *http.Request) {
	in, ok := a.session(r)
	if !ok {
		http.Redirect(w, r, "/sign-in", http.StatusSeeOther)
		return
	}
	now := a.Now()
	v := devicesView{Show: r.URL.Query().Get("show")}
	if !slices.Contains([]string{"", "on", "unassigned", "admin"}, v.Show) {
		v.Show = ""
	}
	if err := a.Store.View(func(tx *bolt.Tx) error {
		devices, err := people.Devices(tx)
		if err != nil {
			return err
		}
		everyone, err := people.List(tx)
		if err != nil {
			return err
		}
		scopes, err := people.Scopes(tx, now)
		if err != nil {
			return err
		}
		all, err := places.List(tx)
		if err != nil {
			return err
		}
		known, err := admins.List(tx)
		if err != nil {
			return err
		}
		named := make(map[string]string, len(all))
		for _, p := range all {
			named[p.ID] = p.Name
		}
		whose := make(map[string]people.Person, len(everyone))
		held := make(map[string]int, len(everyone))
		for _, p := range everyone {
			whose[p.ID] = p
		}
		for _, d := range devices {
			held[d.Person]++
		}
		seen := a.seenNow()
		for _, d := range devices {
			item := deviceItem{ID: d.ID, Addr: d.Addr.String(), Icon: kindIcon(d), Assigned: d.Assigned(), Own: d.Until,
				Here: d.Addr == in.Device && d.Key == in.Key}
			p, live := seen[d.Key]
			switch {
			case live && on(p, now):
				item.State, item.Lit, item.Connected = "Connected", "on", true
				item.After = " " + strings.Replace(ago(time.Unix(p.Handshake, 0), now), "just now", "now", 1)
				if p.Endpoint.IsValid() {
					item.After += ", from " + p.Endpoint.Addr().Unmap().String()
				}
				item.After += "."
			case live && p.Handshake > 0:
				item.State, item.Lit, item.After = "Not seen", "off", " for "+span(now.Sub(time.Unix(p.Handshake, 0)))+"."
			default:
				item.State, item.Lit = "Never connected.", "off"
			}
			for _, ad := range known {
				item.Admin = item.Admin || ad.Device == d.Addr && ad.DeviceKey == d.Key
			}
			item.Admin = item.Admin || live && p.Admin
			end := d.Until
			if d.Assigned() {
				owner := whose[d.Person]
				item.Title, item.Person, item.face, item.Theirs = d.Name, owner.Name, face{initials(owner.Name), tint(owner.ID)}, owner.Until
				end = people.Earliest(owner.Until, d.Until)
				var reached []string
				for _, id := range scopes[d.ID].Places {
					reached = append(reached, named[id])
				}
				switch {
				case len(reached) > 0:
					item.Reach = list(byName(reached), 160)
				case owner.Until != 0 && owner.Until <= now.Unix():
					item.Nothing = owner.Name + "'s access has ended, so it reaches nothing."
				default:
					item.Nothing = "Reaches nothing yet: " + owner.Name + "'s groups open no place."
				}
			} else {
				item.Title = "Unnamed device · " + d.Addr.String()
				item.Nothing = "Reaches nothing until it has a person."
			}
			if end != 0 {
				item.Until = time.Unix(end, 0)
				item.Ended = end <= now.Unix()
			}
			v.All++
			if item.Connected {
				v.On++
			}
			if !item.Assigned {
				v.Unassigned++
			}
			if item.Admin {
				v.Admin++
			}
			if v.Show == "" || v.Show == "on" && item.Connected || v.Show == "unassigned" && !item.Assigned || v.Show == "admin" && item.Admin {
				v.Devices = append(v.Devices, item)
			}
		}
		groups, err := people.ListGroups(tx)
		if err != nil {
			return err
		}
		opens := make(map[string]bool, len(groups))
		for _, g := range groups {
			opens[g.ID] = len(g.Places) > 0
		}
		for _, p := range everyone {
			// A new device reaches what its person's groups open, as keep
			// counts it: a place outside the ceiling too.
			live := p.Until == 0 || p.Until > now.Unix()
			v.Owners = append(v.Owners, ownerPick{ID: p.ID, Name: p.Name, Devices: held[p.ID],
				Reaches: live && slices.ContainsFunc(p.Groups, func(g string) bool { return opens[g] })})
		}
		v.Full = len(devices) >= people.MaxDevices
		if !in.Fresh.IsZero() {
			v.FreshUntil = in.FreshUntil().Unix()
		}
		v.shell = a.shellFor(r, tx, in, "devices", "Devices")
		return nil
	}); err != nil {
		a.Log.Error("reading the devices", "why", err.Error())
		plain(w, http.StatusInternalServerError, "Borte could not read its devices.")
		return
	}
	a.render(w, http.StatusOK, "devices", v)
}
