package pages

import (
	"cmp"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/people"
	"github.com/denyfirst/borte/internal/places"
)

// reachShown is how many people "Who can reach what" draws lines from. The
// rest are on the People page.
const reachShown = 8

// endsSoon is how near the end of a person's reach is when their state
// says it: within the days the page names by their weekday.
const endsSoon = 6 * 24 * time.Hour

// reachPerson is one person as "Who can reach what" shows them: what they
// reach through the door, in a sentence and as the places' IDs the page
// draws lines to.
type reachPerson struct {
	ID, Name string
	face
	Sub     string // their groups and how many devices they hold
	Reaches string // the places they reach, by ID, separated by spaces
	Locked  string // those of them behind their code, the same way
	// Say is what they reach as a sentence. While Until is set it stops
	// short of its end, which the page says in the reader's own zone.
	Say   string
	Until time.Time // when the last of their reach ends; zero for no end, or nothing reached
	State string    // "On", "Off" or "Ended", unless Ends is set
	Lit   string    // the state's colour
	Ends  time.Time // their reach ends within endsSoon, then; zero otherwise
	on    bool      // a device they hold is connected now
}

// reachPlace is one place as the page shows it.
type reachPlace struct {
	ID, Name, Icon, Where string
	Reached               bool // by the person the page chooses first
	Locked                bool // behind that person's code
	Outside               bool // the ceiling does not cover it, so no one reaches it
}

type reachView struct {
	shell
	Tally   []tally
	Port    string // the one UDP port the internet sees, from the settings
	People  []reachPerson
	More    string // "N more people", past those shown
	Places  []reachPlace
	Say     string // the first person's sentence, until the page's script says it again
	EndSays string // and each reached place's end, as the place says it
}

// reachPage is "Who can reach what", where a signed-in admin lands: each
// person, the one door, and the places their devices reach through it, as
// borte-netd lets them through.
func (a *adminPages) reachPage(w http.ResponseWriter, r *http.Request, in signedIn) {
	now := a.Now()
	var v reachView
	if _, port, err := net.SplitHostPort(a.Enrol.Endpoint); err == nil {
		v.Port = port
	}
	if err := a.Store.View(func(tx *bolt.Tx) error {
		everyone, err := people.List(tx)
		if err != nil {
			return err
		}
		groups, err := people.ListGroups(tx)
		if err != nil {
			return err
		}
		all, err := places.List(tx)
		if err != nil {
			return err
		}
		devices, err := people.Devices(tx)
		if err != nil {
			return err
		}
		reached, err := people.Reached(tx, a.Ceiling, now)
		if err != nil {
			return err
		}
		v.shell = a.shellFor(r, tx, in, "reach", "Who can reach what")
		named := make(map[string]string, len(all))
		for _, p := range all {
			named[p.ID] = p.Name
		}
		byID := make(map[string]people.Group, len(groups))
		for _, g := range groups {
			byID[g.ID] = g
		}
		seen := a.seenNow()
		held := make(map[string][]people.Device, len(everyone))
		connected := 0
		for _, d := range devices {
			if on(seen[d.Key], now) {
				connected++
			}
			if d.Assigned() {
				held[d.Person] = append(held[d.Person], d)
			}
		}
		var rows []reachPerson
		for _, p := range everyone {
			row := reachPerson{ID: p.ID, Name: p.Name, face: face{initials(p.Name), tint(p.ID)}}
			var groupsIn []string
			opens := false
			for _, id := range p.Groups {
				groupsIn = append(groupsIn, byID[id].Name)
				opens = opens || len(byID[id].Places) > 0
			}
			row.Sub = "No group"
			if len(groupsIn) > 0 {
				row.Sub = strings.Join(byName(groupsIn), ", ")
			}
			row.Sub += " · " + many(len(held[p.ID]), "device", "devices", "No device")
			reachedBy, endless, live := 0, false, 0
			var last int64
			var ids, open []string
			var window time.Duration
			for _, d := range held[p.ID] {
				row.on = row.on || on(seen[d.Key], now)
				if end := people.Earliest(p.Until, d.Until); end == 0 || end > now.Unix() {
					live++
				}
				s, ok := reached[d.ID]
				if !ok {
					continue
				}
				reachedBy++
				ids = append(ids, s.Places...)
				open = append(open, s.Open...)
				window = max(window, s.Window)
				endless = endless || s.Until == 0
				last = max(last, s.Until)
			}
			slices.Sort(ids)
			ids = slices.Compact(ids)
			row.Reaches = strings.Join(ids, " ")
			var locked []string
			for _, id := range ids {
				if !slices.Contains(open, id) {
					locked = append(locked, id)
				}
			}
			row.Locked = strings.Join(locked, " ")
			ended := p.Until != 0 && p.Until <= now.Unix()
			switch {
			case len(ids) > 0:
				var behind, always []string
				for _, id := range ids {
					if slices.Contains(locked, id) {
						behind = append(behind, named[id])
					} else {
						always = append(always, named[id])
					}
				}
				row.Say = p.Name + " reaches " + opensSays(byName(behind), byName(always), window, 280) + ", from " + many(reachedBy, "device", "devices", "")
				if endless {
					row.Say += ", with no end date."
				} else {
					row.Until = time.Unix(last, 0)
				}
			case ended:
				row.Say = p.Name + "'s access has ended, so they reach nothing."
			case len(held[p.ID]) == 0:
				row.Say = p.Name + " holds no device yet, so they reach nothing."
			case live == 0:
				row.Say = "Every device " + p.Name + " holds has ended, so they reach nothing."
			case len(p.Groups) == 0:
				row.Say = p.Name + " is in no group yet, so they reach nothing."
			case !opens:
				row.Say = p.Name + "'s groups open no place yet, so they reach nothing."
			default:
				row.Say = p.Name + " reaches nothing: the gate lets none of the places their groups open through."
			}
			switch {
			case row.on:
				row.State, row.Lit = "On", "on"
			case ended:
				row.State, row.Lit = "Ended", "off"
			case !row.Until.IsZero() && row.Until.Sub(now) < endsSoon:
				row.Ends = row.Until
			default:
				row.State, row.Lit = "Off", "off"
			}
			rows = append(rows, row)
		}
		// Those connected now come first, then those who reach something;
		// each by name, as the list keeps them.
		rank := func(p reachPerson) int {
			switch {
			case p.on:
				return 0
			case p.Reaches != "":
				return 1
			}
			return 2
		}
		slices.SortStableFunc(rows, func(x, y reachPerson) int { return cmp.Compare(rank(x), rank(y)) })
		if len(rows) > reachShown {
			v.More = many(len(rows)-reachShown, "more person", "more people", "")
			rows = rows[:reachShown]
		}
		v.People = rows
		chosen := map[string]bool{}
		behind := map[string]bool{}
		if len(rows) > 0 {
			first := rows[0]
			for _, id := range strings.Fields(first.Reaches) {
				chosen[id] = true
			}
			for _, id := range strings.Fields(first.Locked) {
				behind[id] = true
			}
			v.Say, v.EndSays = first.Say, "No end"
			if !first.Until.IsZero() {
				v.Say += ", until " + when(first.Until) + "."
				v.EndSays = "Until " + when(first.Until)
			}
		}
		for _, p := range all {
			row := reachPlace{ID: p.ID, Name: p.Name, Icon: p.Icon, Reached: chosen[p.ID], Locked: behind[p.ID], Outside: p.Outside(a.Ceiling) != ""}
			if p.Web != nil {
				row.Where = p.Web.Label + "." + a.Name
			} else {
				row.Where = p.Where.String()
			}
			v.Places = append(v.Places, row)
		}
		v.Tally = reachTally(v.Counts, connected)
		return nil
	}); err != nil {
		a.Log.Error("reading who can reach what", "why", err.Error())
		plain(w, http.StatusInternalServerError, "Borte could not read who can reach what.")
		return
	}
	a.render(w, http.StatusOK, "reach", v)
}

// many says n things: "1 device", "3 devices", and none as none says it.
func many(n int, one, more, none string) string {
	switch n {
	case 0:
		if none != "" {
			return none
		}
	case 1:
		return "1 " + one
	}
	return strconv.Itoa(n) + " " + more
}

// tally is one count under the page's title, a link to its own page; On
// is how many devices are connected now, on the devices' count only.
type tally struct {
	Href, Icon, Say string
	On              int
}

// reachTally counts the people, the devices, with those connected now, and
// the places.
func reachTally(c counts, connected int) []tally {
	return []tally{
		{"/people", "i-people", many(c.People, "person", "people", ""), 0},
		{"/devices", "i-devices", many(c.Devices, "device", "devices", ""), connected},
		{"/places", "i-places", many(c.Places, "place", "places", ""), 0},
	}
}

// when is a moment as a page says it before its script says it in the
// reader's own zone.
func when(t time.Time) string { return t.UTC().Format("2 Jan 2006, 15:04 UTC") }
