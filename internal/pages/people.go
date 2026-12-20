package pages

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/admins"
	"github.com/denyfirst/borte/internal/audit"
	"github.com/denyfirst/borte/internal/grants"
	"github.com/denyfirst/borte/internal/passkey"
	"github.com/denyfirst/borte/internal/people"
	"github.com/denyfirst/borte/internal/places"
	"github.com/denyfirst/borte/internal/session"
	"github.com/denyfirst/borte/internal/unlock"
)

// maxListJSON bounds a request that names people, groups or places by their
// IDs: a group of all 1,024 people and 256 places is about 45 KiB.
const maxListJSON = 64 << 10

// syncWithin bounds the sync that follows a change.
const syncWithin = 10 * time.Second

// Sentences of the people's and groups' API.
const (
	sayName        = "A name is 1 to 64 characters on one line, and nothing that looks like a key or a code."
	sayEmail       = "That is not an email address Borte keeps, such as rauf@example.org."
	sayUntil       = "Access must end after now, and within five years."
	sayPersonTaken = "Someone has that name already. Add something that tells them apart."
	sayPeopleFull  = "Borte keeps at most 1,024 people. Remove someone first."
	sayPersonGone  = "That person is gone already."
	sayGroupTaken  = "A group has that name already. Choose another."
	sayGroupsFull  = "Borte keeps at most 128 groups. Remove one first."
	sayGroupGone   = "That group is gone already."
	sayChoiceGone  = "Something you chose is gone. Reload the page and choose again."
	sayPorts       = "Together, the places one device would reach open more than 64 ports or ranges on one network. Make one place cover a range instead."
	sayDeviceGone  = "That device is gone already: root revoked it, or its enrolment ended."
	sayDeviceName  = "A device's name is 1 to 64 characters on one line, such as Rauf's laptop."
	sayDeviceTaken = "They have a device with that name already. Choose another."
	sayDeviceHeld  = "Someone was given that device already. Reload the page to see who."
	sayWhoseGone   = "That person is gone. Reload the page and choose again."
)

type groupTag struct {
	ID, Name string
	Opens    string // the names of the places it opens, one per line, for the page's sentence
}

type face struct {
	Initials string
	Tint     int
}

type personRow struct {
	ID, Name, Email string
	face
	Groups   []string // the names of their groups
	GroupIDs string   // their groups' IDs, separated by spaces, for the dialog
	Until    time.Time
	Ended    bool
	Devices  string // how many they hold and how many are on, as the row says it
	Lit      bool   // at least one of them is on
	Held     int
	Code     codeRow
}

type groupCard struct {
	ID, Name  string
	Faces     []face
	More      int         // people beyond the faces shown
	Places    []placeChip // the places it opens, by name; Open for those it keeps always open
	PlaceIDs  string
	OpenIDs   string // the places it keeps always open, for the dialog
	PeopleIDs string
	Hours     string // how long each unlock lasts, in hours, for the dialog
	Window    string // and as the card says it, while a place it opens needs a code
}

type placePick struct {
	ID, Name, Icon string
	Host, Service  string // where it is, in two parts, so the ports wrap whole
	Web            string // or a web place's whole name in the browser; it always needs a code
}

type personPick struct {
	ID, Name string
	face
	Groups string // the names of their groups, for the pick's second line
}

type peopleView struct {
	shell
	People     []personRow
	Groups     []groupCard
	Tags       []groupTag
	Places     []placePick
	WebPlaces  bool // one of them is a web place
	Picks      []personPick
	PeopleFull bool
	GroupsFull bool
	Unassigned []deviceRow // devices no one holds yet
	Unclaimed  int         // of those, the ones that are no admin's: they reach nothing yet
	Waiting    int         // devices whose grants borte-netd has not taken yet
	FreshUntil int64       // when the session's last code stops counting; 0 for never
	Windows    []windowChoice
	Default    string // a new group's window, in hours
}

// facesShown is how many faces a group's card shows before "+N".
const facesShown = 4

// list says names as a sentence does, "A, B and C", in at most budget
// bytes: past that, it ends "and N more", and with no room for even one
// name it is "N more".
func list(all []string, budget int) string {
	say := func(shown []string, more int) string {
		if more > 0 {
			shown = append(shown[:len(shown):len(shown)], strconv.Itoa(more)+" more")
		}
		switch len(shown) {
		case 0:
			return ""
		case 1:
			return shown[0]
		}
		return strings.Join(shown[:len(shown)-1], ", ") + " and " + shown[len(shown)-1]
	}
	for n := len(all); n > 0; n-- {
		if s := say(all[:n], len(all)-n); len(s) <= budget {
			return s
		}
	}
	return say(nil, len(all))
}

// peoplePage lists the people and the groups, with the dialogs that add and
// change them.
func (a *adminPages) peoplePage(w http.ResponseWriter, r *http.Request, in signedIn) {
	now := a.Now()
	var v peopleView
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
		known, err := admins.List(tx)
		if err != nil {
			return err
		}
		if v.Waiting, err = grants.Waiting(tx, a.Ceiling, now); err != nil {
			return err
		}
		codes, err := unlock.All(tx)
		if err != nil {
			return err
		}
		seen := a.seenNow()
		for _, d := range devices {
			if !d.Assigned() {
				row := unassignedRow(d, known, seen, now)
				v.Unassigned = append(v.Unassigned, row)
				if !row.Admin {
					v.Unclaimed++
				}
			}
		}
		if !in.Fresh.IsZero() {
			v.FreshUntil = in.FreshUntil().Unix()
		}
		v.shell = a.shellFor(r, tx, in, "people", "People")
		for _, p := range all {
			pick := placePick{ID: p.ID, Name: p.Name, Icon: p.Icon}
			if p.Web != nil {
				pick.Web, v.WebPlaces = p.Web.Label+"."+a.Name, true
			} else {
				pick.Host, pick.Service = p.Where.Host(), p.Where.Service()
			}
			v.Places = append(v.Places, pick)
		}
		// Names are said in the order the lists keep them, by name.
		for _, g := range groups {
			card := groupCard{ID: g.ID, Name: g.Name, PlaceIDs: strings.Join(g.Places, " "), OpenIDs: strings.Join(g.AlwaysOpen, " "),
				Hours: strconv.Itoa(int(g.Window / time.Hour))}
			var opens []string
			for _, p := range all {
				if g.Opens(p.ID) {
					open := g.KeepsOpen(p.ID)
					card.Places = append(card.Places, placeChip{Name: p.Name, Icon: p.Icon, Open: open})
					opens = append(opens, p.Name)
					if !open {
						card.Window = hours(g.Window)
					}
				}
			}
			var in []string
			for _, p := range everyone {
				if !p.In(g.ID) {
					continue
				}
				in = append(in, p.ID)
				if len(card.Faces) < facesShown {
					card.Faces = append(card.Faces, face{initials(p.Name), tint(p.ID)})
				} else {
					card.More++
				}
			}
			card.PeopleIDs = strings.Join(in, " ")
			v.Groups = append(v.Groups, card)
			v.Tags = append(v.Tags, groupTag{ID: g.ID, Name: g.Name, Opens: strings.Join(opens, "\n")})
		}
		for _, p := range everyone {
			row := personRow{ID: p.ID, Name: p.Name, Email: p.Email, face: face{initials(p.Name), tint(p.ID)}, GroupIDs: strings.Join(p.Groups, " ")}
			var mine []people.Group
			for _, g := range groups {
				if p.In(g.ID) {
					row.Groups = append(row.Groups, g.Name)
					mine = append(mine, g)
				}
			}
			var held []people.Device
			for _, d := range devices {
				if d.Person == p.ID {
					held = append(held, d)
				}
			}
			row.Devices, row.Lit = heldSays(held, seen, now)
			row.Held = len(held)
			keys, err := passkey.List(tx, passkey.Person(p.ID))
			if err != nil {
				return err
			}
			row.Code = codeOf(codes[p.ID], len(people.Behind(p, mine)) > 0, held, seen, keys, now)
			if p.Until != 0 {
				row.Until = time.Unix(p.Until, 0)
				row.Ended = p.Until <= now.Unix()
			}
			v.People = append(v.People, row)
			v.Picks = append(v.Picks, personPick{ID: p.ID, Name: p.Name, face: row.face, Groups: strings.Join(row.Groups, " · ")})
		}
		v.PeopleFull = len(everyone) >= people.MaxPeople
		v.GroupsFull = len(groups) >= people.MaxGroups
		v.Windows, v.Default = windowChoices, strconv.Itoa(int(people.DefaultWindow/time.Hour))
		return nil
	}); err != nil {
		a.Log.Error("reading the people", "why", err.Error())
		plain(w, http.StatusInternalServerError, "Borte could not read its people.")
		return
	}
	a.render(w, http.StatusOK, "people", v)
}

// personBody reads what the person dialog sends. The end is Unix seconds
// as digits, or nothing for no end.
func personBody(r *http.Request, withID bool) (id string, d people.Details, field string, ok bool) {
	text := []string{"name", "email", "until"}
	if withID {
		text = append(text, "id")
	}
	f, ok := read(r, maxListJSON, text, []string{"groups"})
	if !ok || withID != (f.text["id"] != "") || !validTyped(f.text["name"]) || !validTyped(f.text["email"]) || !validTyped(f.text["until"]) {
		return "", people.Details{}, "", false
	}
	d = people.Details{Name: strings.TrimSpace(f.text["name"]), Email: strings.TrimSpace(f.text["email"]), Groups: f.lists["groups"]}
	if u := f.text["until"]; u != "" {
		n, err := strconv.ParseInt(u, 10, 64)
		if err != nil || n <= 0 || len(u) > 12 || strconv.FormatInt(n, 10) != u {
			return "", people.Details{}, "until", true
		}
		d.Until = n
	}
	return f.text["id"], d, "", true
}

// refusedPerson answers a person the store did not take.
func (a *adminPages) refusedPerson(w http.ResponseWriter, err error) {
	if refusedReach(w, err) {
		return
	}
	switch {
	case errors.Is(err, people.ErrName):
		answer(w, http.StatusBadRequest, reply{Say: sayName, Field: "name"})
	case errors.Is(err, people.ErrEmail):
		answer(w, http.StatusBadRequest, reply{Say: sayEmail, Field: "email"})
	case errors.Is(err, people.ErrUntil):
		answer(w, http.StatusBadRequest, reply{Say: sayUntil, Field: "until"})
	case errors.Is(err, people.ErrInput):
		answer(w, http.StatusBadRequest, reply{Say: sayRead})
	case errors.Is(err, people.ErrTaken):
		answer(w, http.StatusConflict, reply{Say: sayPersonTaken, Field: "name"})
	case errors.Is(err, people.ErrFull):
		answer(w, http.StatusConflict, reply{Say: sayPeopleFull})
	case errors.Is(err, people.ErrNoGroup):
		answer(w, http.StatusConflict, reply{Say: sayChoiceGone})
	case errors.Is(err, people.ErrNotFound):
		answer(w, http.StatusNotFound, reply{Say: sayPersonGone})
	default:
		a.Log.Error("keeping a person", "why", err.Error())
		answer(w, http.StatusInternalServerError, reply{Say: sayFailed})
	}
}

// storeRefused reports whether err is a refusal the store made, which the
// audit log records, rather than input that names no change.
func storeRefused(err error) bool {
	for _, e := range []error{people.ErrTaken, people.ErrFull, people.ErrNoGroup, people.ErrGroupTaken, people.ErrGroupsFull, people.ErrNoPlace, people.ErrNoPerson, people.ErrDeviceTaken, people.ErrDeviceHeld} {
		if errors.Is(err, e) {
			return true
		}
	}
	return false
}

// because is a refusal's reason as the audit log says it.
func because(err error) string {
	switch {
	case errors.Is(err, people.ErrTaken):
		return "someone has that name already."
	case errors.Is(err, people.ErrFull):
		return "Borte keeps at most 1,024 people."
	case errors.Is(err, people.ErrGroupTaken):
		return "a group has that name already."
	case errors.Is(err, people.ErrGroupsFull):
		return "Borte keeps at most 128 groups."
	case errors.Is(err, people.ErrDeviceTaken):
		return "they have a device with that name already."
	case errors.Is(err, people.ErrDeviceHeld):
		return "someone holds it already."
	default:
		return "something chosen was gone."
	}
}

// stop ends a sentence with one full stop: one that ends with a name that
// has its own, such as "Nərmin Ə.", is not given a second.
func stop(s string) string {
	if strings.HasSuffix(s, ".") {
		return s
	}
	return s + "."
}

// byName puts names in the order the pages list them, case aside.
func byName(names []string) []string {
	slices.SortFunc(names, func(a, b string) int { return strings.Compare(strings.ToLower(a), strings.ToLower(b)) })
	return names
}

// groupNames are the names of the groups with those IDs, by name.
func groupNames(tx *bolt.Tx, ids []string) ([]string, error) {
	var out []string
	for _, id := range ids {
		g, err := people.GroupByID(tx, id)
		if err != nil {
			return nil, err
		}
		out = append(out, g.Name)
	}
	return byName(out), nil
}

// personSays is a person's groups and end as the audit log says them.
func personSays(groups []string, until int64, budget int) string {
	in := "in no group"
	ends := "with no end"
	if until != 0 {
		ends = "until " + clock(time.Unix(until, 0))
	}
	if len(groups) > 0 {
		in = "in " + list(groups, budget-len(ends)-5)
	}
	return in + ", " + ends
}

// keep runs one change to people, groups or devices in one transaction with
// its audit record, then sends borte-netd the grants it makes. A refusal
// the store makes is recorded too, and the transaction then commits; input
// that names no change writes nothing. So does a change that widens what
// some device reaches without a fresh code (ADR 0007), and one after which
// a device would need a grant borte-netd cannot take.
func (a *adminPages) keep(in signedIn, action string, change func(tx *bolt.Tx, now time.Time) (string, error)) error {
	return a.keepWith(in, action, change, nil)
}

// tellNetd asks borte-netd for a change to its devices once the store's
// change passed keep's checks, inside the same transaction, and returns the
// audit record's sentence if it says more than the change did. A failure
// undoes the store's change. undo, if not nil, takes back what borte-netd
// did when the transaction fails after all.
type tellNetd func(ctx context.Context, tx *bolt.Tx) (say string, undo func(), err error)

// keepDevice runs one change to borte-netd's devices as keep runs a change,
// asking borte-netd within it, one at a time and never while a read of
// borte-netd's devices is adopted.
func (a *adminPages) keepDevice(in signedIn, action string, change func(tx *bolt.Tx, now time.Time) (string, error), tell tellNetd) error {
	return a.Grants.Devices(func() error { return a.keepWith(in, action, change, tell) })
}

// netdWithin bounds what one change asks borte-netd.
const netdWithin = 10 * time.Second

func (a *adminPages) keepWith(in signedIn, action string, change func(tx *bolt.Tx, now time.Time) (string, error), tell tellNetd) error {
	now := a.Now()
	var refused error
	var undo func()
	err := a.Store.Update(func(tx *bolt.Tx) error {
		before, err := people.Scopes(tx, now)
		if err != nil {
			return err
		}
		say, err := change(tx, now)
		rec := audit.Record{Time: now.Unix(), Actor: in.admin.Name, Device: in.Device, Action: action, Outcome: audit.Done, Say: say}
		switch {
		case err == nil:
			if err := a.reachable(tx, in, before, now); err != nil {
				return err
			}
			if tell != nil {
				ctx, cancel := context.WithTimeout(context.Background(), netdWithin)
				defer cancel()
				said, u, err := tell(ctx, tx)
				undo = u
				if err != nil {
					return err
				}
				if said != "" {
					rec.Say = said
				}
			}
		case storeRefused(err):
			refused, rec.Outcome = err, audit.Refused
		default:
			return err
		}
		_, err = audit.Append(tx, rec)
		return err
	})
	if err != nil && undo != nil {
		undo()
	}
	if err == nil {
		a.sync()
		err = refused
	}
	return err
}

// notFresh is a change that widens what some device reaches, asked for
// without a fresh code. Nothing of it is kept; the page asks for a code and
// sends it again.
type notFresh struct{ say string }

func (*notFresh) Error() string { return "the change needs a fresh code" }

// reachable checks a change about to be kept: it may widen what a device
// reaches only with a fresh code, and must leave each device grants that
// borte-netd takes.
func (a *adminPages) reachable(tx *bolt.Tx, in signedIn, before map[string]people.Scope, now time.Time) error {
	after, err := people.Scopes(tx, now)
	if err != nil {
		return err
	}
	if widened := people.Widened(before, after); len(widened) > 0 && !in.IsFresh(now) {
		// Each person whose device gains is named once.
		var whose []string
		for _, id := range widened {
			d, err := people.DeviceByID(tx, id)
			if err != nil {
				return err
			}
			p, err := people.ByID(tx, d.Person)
			if err != nil {
				return err
			}
			if !slices.Contains(whose, p.Name) {
				whose = append(whose, p.Name)
			}
		}
		return &notFresh{say: freshSay(in.Session, byName(whose), now)}
	}
	_, err = people.Reach(tx, a.Ceiling, now)
	return err
}

// freshSay asks for a fresh code, saying whose reach the change widens and
// when the last code was typed.
func freshSay(s session.Session, whose []string, now time.Time) string {
	what := "what " + strconv.Itoa(len(whose)) + " people reach"
	switch {
	case len(whose) == 1:
		what = "what " + whose[0] + " reaches"
	case len(whose) <= 3:
		what = "what " + list(whose, 200) + " reach"
	}
	return "This change widens " + what + ", so it needs a fresh check. " + lastCode(s, now)
}

// lastCode says when the admin last proved it is them in the session, with
// a code or a passkey, and why that no longer counts.
func lastCode(s session.Session, now time.Time) string {
	if s.Fresh.IsZero() {
		return "You signed in with a recovery code, which does not count."
	}
	if ago := int(now.Sub(s.Fresh) / time.Minute); ago < 60 {
		return "Your last check was " + strconv.Itoa(ago) + " minutes ago, and Borte asks again after ten."
	}
	return "Your last check was over an hour ago, and Borte asks again after ten minutes."
}

// refusedReach answers a change keep would not keep for what it does to
// devices' reach, and reports whether it did.
func refusedReach(w http.ResponseWriter, err error) bool {
	var f *notFresh
	switch {
	case errors.As(err, &f):
		answer(w, http.StatusForbidden, reply{Say: f.say, Fresh: true})
	case errors.Is(err, people.ErrPorts):
		answer(w, http.StatusConflict, reply{Say: sayPorts})
	default:
		return false
	}
	return true
}

// sync sends borte-netd the grants a kept change makes. A failure is logged
// and tried again at the next read of borte-netd's devices, every 30
// seconds; until then the People page says how many devices wait.
func (a *adminPages) sync() {
	ctx, cancel := context.WithTimeout(context.Background(), syncWithin)
	defer cancel()
	waiting, err := a.Grants.Sync(ctx)
	switch {
	case err != nil:
		a.Log.Warn("borte-netd did not take the grants a change makes; Borte tries again", "why", err.Error())
	case waiting > 0:
		a.Log.Warn("borte-netd did not take some grants; Borte tries again", "devices", waiting)
	}
}

// addPerson keeps a new person.
func (a *adminPages) addPerson(w http.ResponseWriter, r *http.Request, in signedIn) {
	_, d, field, ok := personBody(r, false)
	if !ok {
		answer(w, http.StatusBadRequest, reply{Say: sayRead})
		return
	}
	if field != "" {
		answer(w, http.StatusBadRequest, reply{Say: sayUntil, Field: field})
		return
	}
	err := a.keep(in, "person-add", func(tx *bolt.Tx, now time.Time) (string, error) {
		p, err := people.Add(tx, d, now)
		if err != nil {
			return in.admin.Name + " could not add " + d.Name + ": " + because(err), err
		}
		groups, err := groupNames(tx, p.Groups)
		if err != nil {
			return "", err
		}
		lead := in.admin.Name + " added " + p.Name + ", "
		return lead + personSays(groups, p.Until, audit.MaxSay-len(lead)-1) + ".", nil
	})
	if err != nil {
		a.refusedPerson(w, err)
		return
	}
	answer(w, http.StatusOK, reply{Next: "/people"})
}

// changePerson replaces what was chosen for a person.
func (a *adminPages) changePerson(w http.ResponseWriter, r *http.Request, in signedIn) {
	id, d, field, ok := personBody(r, true)
	if !ok {
		answer(w, http.StatusBadRequest, reply{Say: sayRead})
		return
	}
	if field != "" {
		answer(w, http.StatusBadRequest, reply{Say: sayUntil, Field: field})
		return
	}
	err := a.keep(in, "person-change", func(tx *bolt.Tx, now time.Time) (string, error) {
		before, after, err := people.Change(tx, id, d, now)
		if err != nil {
			return in.admin.Name + " could not change " + before.Name + ": " + because(err), err
		}
		groups, err := groupNames(tx, after.Groups)
		if err != nil {
			return "", err
		}
		lead := in.admin.Name + " changed " + after.Name + ": "
		if before.Name != after.Name {
			lead = in.admin.Name + " changed " + before.Name + ", now " + after.Name + ": "
		}
		return lead + personSays(groups, after.Until, audit.MaxSay-len(lead)-1) + ".", nil
	})
	if err != nil {
		a.refusedPerson(w, err)
		return
	}
	answer(w, http.StatusOK, reply{Next: "/people"})
}

// removePerson deletes a person.
func (a *adminPages) removePerson(w http.ResponseWriter, r *http.Request, in signedIn) {
	body, ok := object(r, "id")
	if !ok {
		answer(w, http.StatusBadRequest, reply{Say: sayRead})
		return
	}
	err := a.keep(in, "person-remove", func(tx *bolt.Tx, _ time.Time) (string, error) {
		held, err := people.Held(tx, body["id"])
		if err != nil {
			return "", err
		}
		gone, err := people.Remove(tx, body["id"])
		say := stop(in.admin.Name + " removed " + gone.Name)
		switch len(held) {
		case 0:
		case 1:
			say += " Their device reaches nothing until someone else holds it."
		default:
			say += " Their " + strconv.Itoa(len(held)) + " devices reach nothing until someone else holds them."
		}
		return say, err
	})
	if err != nil {
		a.refusedPerson(w, err)
		return
	}
	answer(w, http.StatusOK, reply{Next: "/people"})
}

// windowChoice is one length the group dialog offers for an unlock: Value
// as the dialog sends it, in hours, and Say as it reads.
type windowChoice struct {
	Value, Say string
	Window     time.Duration
}

// windowChoices are the windows ADR 0010 allows, shortest first.
var windowChoices = func() []windowChoice {
	var out []windowChoice
	for _, w := range people.Windows {
		out = append(out, windowChoice{Value: strconv.Itoa(int(w / time.Hour)), Say: hours(w), Window: w})
	}
	return out
}()

// groupBody reads what the group dialog sends: its name, the places it
// opens and those of them it keeps always open, how long an unlock lasts,
// in hours, and its people. The window is always sent; a place left out of
// "open" needs a code.
func groupBody(r *http.Request, withID bool) (id string, o people.Opening, ok bool) {
	text := []string{"name", "window"}
	if withID {
		text = append(text, "id")
	}
	f, ok := read(r, maxListJSON, text, []string{"places", "open", "people"})
	if !ok || withID != (f.text["id"] != "") || !validTyped(f.text["name"]) {
		return "", people.Opening{}, false
	}
	o = people.Opening{Name: strings.TrimSpace(f.text["name"]), Places: f.lists["places"], AlwaysOpen: f.lists["open"], People: f.lists["people"]}
	for _, c := range windowChoices {
		if f.text["window"] == c.Value {
			o.Window = c.Window
		}
	}
	if o.Window == 0 {
		return "", people.Opening{}, false
	}
	if o.AlwaysOpen == nil {
		o.AlwaysOpen = []string{}
	}
	return f.text["id"], o, true
}

// refusedGroup answers a group the store did not take.
func (a *adminPages) refusedGroup(w http.ResponseWriter, err error) {
	if refusedReach(w, err) {
		return
	}
	switch {
	case errors.Is(err, people.ErrName):
		answer(w, http.StatusBadRequest, reply{Say: sayName, Field: "name"})
	case errors.Is(err, people.ErrInput), errors.Is(err, people.ErrWindow), errors.Is(err, people.ErrAlwaysOpen):
		answer(w, http.StatusBadRequest, reply{Say: sayRead})
	case errors.Is(err, people.ErrGroupTaken):
		answer(w, http.StatusConflict, reply{Say: sayGroupTaken, Field: "name"})
	case errors.Is(err, people.ErrGroupsFull):
		answer(w, http.StatusConflict, reply{Say: sayGroupsFull})
	case errors.Is(err, people.ErrNoPlace), errors.Is(err, people.ErrNoPerson):
		answer(w, http.StatusConflict, reply{Say: sayChoiceGone})
	case errors.Is(err, people.ErrGroupNotFound):
		answer(w, http.StatusNotFound, reply{Say: sayGroupGone})
	default:
		a.Log.Error("keeping a group", "why", err.Error())
		answer(w, http.StatusInternalServerError, reply{Say: sayFailed})
	}
}

// opensSays says the places that need a code and those always open, in
// budget bytes: "A and B with a code, 10 hours at a time, and C always".
func opensSays(locked, open []string, window time.Duration, budget int) string {
	tail := " with a code, " + hours(window) + " at a time"
	switch {
	case len(locked) > 0 && len(open) > 0:
		return list(locked, budget/2-len(tail)) + tail + ", and " + list(open, budget/2-14) + " always"
	case len(locked) > 0:
		return list(locked, budget-len(tail)) + tail
	}
	return list(open, budget-7) + " always"
}

// groupSays is what a group opens, how, and who is in it, as the audit log
// says them.
func groupSays(tx *bolt.Tx, g people.Group, budget int) (string, error) {
	var locked, open, in []string
	for _, id := range g.Places {
		p, err := places.ByID(tx, id)
		if err != nil {
			return "", err
		}
		if slices.Contains(g.AlwaysOpen, p.ID) {
			open = append(open, p.Name)
		} else {
			locked = append(locked, p.Name)
		}
	}
	members, err := people.Members(tx, g.ID)
	if err != nil {
		return "", err
	}
	for _, p := range members {
		in = append(in, p.Name)
	}
	what, who := "opening nothing", "no one"
	if len(g.Places) > 0 {
		what = "opening " + opensSays(byName(locked), byName(open), g.Window, budget/2-10)
	}
	if len(in) > 0 {
		who = list(in, budget/2-20)
	}
	return what + ", with " + who + " in it", nil
}

// addGroup keeps a new group and puts the people chosen in it. Until people
// have devices, this changes nothing anyone reaches.
func (a *adminPages) addGroup(w http.ResponseWriter, r *http.Request, in signedIn) {
	_, o, ok := groupBody(r, false)
	if !ok {
		answer(w, http.StatusBadRequest, reply{Say: sayRead})
		return
	}
	err := a.keep(in, "group-add", func(tx *bolt.Tx, now time.Time) (string, error) {
		g, err := people.AddGroup(tx, o, now)
		if err != nil {
			return in.admin.Name + " could not make the group " + o.Name + ": " + because(err), err
		}
		lead := in.admin.Name + " made the group " + g.Name + ", "
		says, err := groupSays(tx, g, audit.MaxSay-len(lead)-1)
		return lead + says + ".", err
	})
	if err != nil {
		a.refusedGroup(w, err)
		return
	}
	answer(w, http.StatusOK, reply{Next: "/people"})
}

// changeGroup replaces a group's name, places, window and people. A window
// changed applies from each device's next unlock (ADR 0010).
func (a *adminPages) changeGroup(w http.ResponseWriter, r *http.Request, in signedIn) {
	id, o, ok := groupBody(r, true)
	if !ok {
		answer(w, http.StatusBadRequest, reply{Say: sayRead})
		return
	}
	err := a.keep(in, "group-change", func(tx *bolt.Tx, _ time.Time) (string, error) {
		before, _, after, err := people.ChangeGroup(tx, id, o)
		if err != nil {
			return in.admin.Name + " could not change the group " + before.Name + ": " + because(err), err
		}
		lead := in.admin.Name + " changed the group " + after.Name + ", now "
		if before.Name != after.Name {
			lead = in.admin.Name + " changed the group " + before.Name + ", now " + after.Name + ", "
		}
		says, err := groupSays(tx, after, audit.MaxSay-len(lead)-1)
		return lead + says + ".", err
	})
	if err != nil {
		a.refusedGroup(w, err)
		return
	}
	answer(w, http.StatusOK, reply{Next: "/people"})
}

// removeGroup deletes a group and takes everyone out of it.
func (a *adminPages) removeGroup(w http.ResponseWriter, r *http.Request, in signedIn) {
	body, ok := object(r, "id")
	if !ok {
		answer(w, http.StatusBadRequest, reply{Say: sayRead})
		return
	}
	err := a.keep(in, "group-remove", func(tx *bolt.Tx, _ time.Time) (string, error) {
		gone, wereIn, err := people.RemoveGroup(tx, body["id"])
		say := stop(in.admin.Name + " removed the group " + gone.Name)
		switch len(wereIn) {
		case 0:
		case 1:
			say = in.admin.Name + " removed the group " + gone.Name + ", which had 1 person in it."
		default:
			say = in.admin.Name + " removed the group " + gone.Name + ", which had " + strconv.Itoa(len(wereIn)) + " people in it."
		}
		return say, err
	})
	if err != nil {
		a.refusedGroup(w, err)
		return
	}
	answer(w, http.StatusOK, reply{Next: "/people"})
}
