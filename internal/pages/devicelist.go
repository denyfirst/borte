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

// deviceItem is one device as the Devices page shows it: its state as a
// mark, the places it reaches as chips, whose it is, and when it stops
// reaching anything.
type deviceItem struct {
	ID, Title, Addr string
	Name            string      // what the row calls it: its name, its admin's, or none yet
	AdminNamed      bool        // the name already says whose admin device it is
	Icon            string      // its icon in the sprite
	State           string      // the state's word: "Tunnel on", "Tunnel off" or "Never connected"
	When            string      // when a tunnel that is off was last seen: "last seen 2 h ago"
	From            string      // the address it connects from, while its tunnel is on
	Lit             string      // the state's mark: on or off
	Admin           bool        // an admin's device: it reaches the admin page
	Reach           []placeChip // the first places it reaches, by name
	More            int         // how many more it reaches
	MoreSay         string      // their names, for the +N chip
	Nothing         string      // why it reaches nothing, behind the Nothing chip
	Assigned        bool
	Person          string
	face
	Here      bool      // the session is on it
	Until     time.Time // when it stops reaching anything; zero for no end
	Ended     bool
	Own       int64 // its own end, for the dialog; 0 for none
	Theirs    int64 // its person's end; 0 for none
	Connected bool
	// Lock is "locked" or "open" for a device that reaches a place needing
	// its person's code, and "" for any other. While open, OpenUntil is
	// when its window ends, and LockAsk what locking it now would end.
	Lock      string
	OpenUntil time.Time
	LockAsk   string
}

// firstName is the first word of a person's name, as a sentence calls
// them a second time.
func firstName(name string) string {
	if f := strings.Fields(name); len(f) > 0 {
		return f[0]
	}
	return name
}

// ownerPick is a person the Add device dialog offers.
type ownerPick struct {
	ID, Name string
	Devices  int  // how many they hold, for the name it suggests
	Reaches  bool // they reach a place now, so a new device widens and asks for a code
}

type devicesView struct {
	shell
	// The devices shown, in two lists: the admins' devices, which open
	// these pages, and everyone else's. A tab narrows both.
	AdminDevices, PeopleDevices []deviceItem
	Show                        string // "", "on" or "unassigned"
	All, On, Unassigned         int
	Owners                      []ownerPick
	Full                        bool  // Borte keeps as many devices as it may
	FreshUntil                  int64 // when the session's last code stops counting; 0 for never
}

// placeChip is a place as a chip shows it: its icon and its name, and an
// open lock when a group keeps it always open. Go is a web place's name in
// the browser, where the chip leads to it: on an unlocked device alone.
type placeChip struct {
	Name, Icon string
	Open       bool
	Go         string
}

// chipsShown is how many places a row shows as chips before "+N".
const chipsShown = 2

// chipsOf orders places by name and keeps the first few as chips; the rest
// are counted, and named for the +N chip's title.
func chipsOf(all []placeChip) (shown []placeChip, more int, rest string) {
	slices.SortStableFunc(all, func(a, b placeChip) int { return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)) })
	if len(all) <= chipsShown {
		return all, 0, ""
	}
	var names []string
	for _, p := range all[chipsShown:] {
		names = append(names, p.Name)
	}
	return all[:chipsShown], len(all) - chipsShown, list(names, 400)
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
func (a *adminPages) devicesPage(w http.ResponseWriter, r *http.Request, in signedIn) {
	now := a.Now()
	v := devicesView{Show: r.URL.Query().Get("show")}
	if !slices.Contains([]string{"", "on", "unassigned"}, v.Show) {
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
		named := make(map[string]placeChip, len(all))
		for _, p := range all {
			named[p.ID] = placeChip{Name: p.Name, Icon: p.Icon}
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
			switch last := lastSeen(d, p, live); {
			case live && on(p, now):
				// The tunnel is on while its WireGuard shook hands within
				// why.OnWithin: a device sends a keepalive every 25 seconds, so an
				// idle tunnel still renews its keys every two minutes. Whether
				// its person has unlocked is the lock beside it.
				item.State, item.Lit, item.Connected = "Tunnel on", "on", true
				if p.Endpoint.IsValid() {
					item.From = p.Endpoint.Addr().Unmap().String()
				}
			case last > 0:
				item.State, item.Lit, item.When = "Tunnel off", "off", "last seen "+lately(time.Unix(last, 0), now)
			default:
				item.State, item.Lit = "Never connected", "off"
			}
			// A device with no person yet is called by the admin whose
			// device it is, as Borte already knows them, or by nothing.
			item.Name = "Unnamed device"
			for _, ad := range known {
				if ad.Device == d.Addr && ad.DeviceKey == d.Key {
					item.Admin = true
					if !d.Assigned() {
						item.Name, item.AdminNamed = ad.Name+"'s admin device", true
					}
				}
			}
			item.Admin = item.Admin || live && p.Admin
			end := d.Until
			if d.Assigned() {
				owner := whose[d.Person]
				item.Name, item.Title, item.Person, item.face, item.Theirs = d.Name, d.Name, owner.Name, face{initials(owner.Name), tint(owner.ID)}, owner.Until
				end = people.Earliest(owner.Until, d.Until)
				var reached []placeChip
				for _, id := range scopes[d.ID].Places {
					reached = append(reached, named[id])
				}
				if s := scopes[d.ID]; len(s.Places) > 0 && s.Window != 0 {
					item.Lock = "locked"
					if live && p.Unlocked > now.Unix() {
						var behind []string
						for _, id := range s.Places {
							if !slices.Contains(s.Open, id) {
								behind = append(behind, named[id].Name)
							}
						}
						item.Lock, item.OpenUntil = "open", time.Unix(p.Unlocked, 0)
						item.LockAsk = "Lock " + owner.Name + "'s " + d.Name + " now? Its connections to " + list(byName(behind), 200) +
							" end at once, until " + firstName(owner.Name) + " unlocks it again with a code."
					}
				}
				switch {
				case len(reached) > 0:
					item.Reach, item.More, item.MoreSay = chipsOf(reached)
				case owner.Until != 0 && owner.Until <= now.Unix():
					item.Nothing = owner.Name + "'s access has ended, so it reaches nothing."
				case d.Until != 0 && d.Until <= now.Unix():
					item.Nothing = "Its own end has passed, so it reaches nothing."
				default:
					item.Nothing = owner.Name + "'s groups open no place yet."
				}
			} else {
				item.Title = item.Name + " · " + d.Addr.String()
				item.Nothing = "Reaches nothing until it has a person."
				if item.Admin {
					item.Nothing = "It opens these pages; it reaches no place until it has a person."
				}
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
			switch {
			case v.Show == "on" && !item.Connected, v.Show == "unassigned" && item.Assigned:
				// The tab chosen leaves it out.
			case item.Admin:
				v.AdminDevices = append(v.AdminDevices, item)
			default:
				v.PeopleDevices = append(v.PeopleDevices, item)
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
