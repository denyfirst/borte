package pages

// The page that says why a device does not connect (ADR 0017). It opens
// from "Why?" beside a device whose tunnel is off, and from a device's name.
// It says how far the device gets, what stops it there and what to try, as
// package why answers, and once nothing the gate sees stops the device, what
// the gate knows of each place. It changes nothing and asks for no fresh
// code. While it is open it looks every five seconds, and borted reads
// borte-netd's devices anew for it.

import (
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/admins"
	"github.com/denyfirst/borte/internal/appcert"
	"github.com/denyfirst/borte/internal/ceilings"
	"github.com/denyfirst/borte/internal/netwire"
	"github.com/denyfirst/borte/internal/people"
	"github.com/denyfirst/borte/internal/places"
	"github.com/denyfirst/borte/internal/unlock"
	"github.com/denyfirst/borte/internal/why"
)

// whyPath is where the page is; the device is named by its ID.
const whyPath = "/devices/check"

// word is a piece of a sentence as the page writes it.
type word struct {
	Text string
	Code bool
	At   time.Time // a time instead of Text, said as As says
	As   why.As
	// Ticks marks what may change while the device's state does not: the
	// page does not load anew for it.
	Ticks bool
}

// wordsOf are t's pieces for the template. How long ago something was is
// said here, since it changes with the clock alone.
func wordsOf(t why.Text, now time.Time) []word {
	out := make([]word, 0, len(t))
	for _, p := range t {
		if p.As == why.Ago {
			out = append(out, word{Text: ago(p.At, now), Ticks: true})
			continue
		}
		out = append(out, word{Text: p.Text, Code: p.Code, At: p.At, As: p.As})
	}
	return out
}

// whyStop is one stop on the device's way.
type whyStop struct {
	Name, Icon string
	Lit, Ends  bool // it got through; it stops here
	Say        []word
}

// stopIcons are the stops' icons.
var stopIcons = [why.Stops]string{why.LetIn: "i-people", why.Heard: "i-send", why.Tunnel: "i-chain", why.Names: "i-book", why.Unlocked: "i-unlock"}

type whyTry struct{ Do, Hint []word }

// whyPlace is one place, and what the gate knows of it.
type whyPlace struct {
	Name, Icon string
	Say        []word
	State, Lit string // the state's word and its mark: on or warn; "" for none
	Ask        string // the web place whose app the button asks, by its ID; "" for no button
	Again      bool   // the app was asked a moment ago
	Go, GoSay  string // where the admin looks further, or ""
}

type whyView struct {
	shell
	Asks   string // the page's question
	Person string // whose device it is, or ""
	face
	Addr   string
	Stops  []whyStop
	Head   string
	Body   []word
	Tries  []whyTry
	Places []whyPlace
	Watch  string
}

// appSaid is how an app answered when an admin last had Borte ask it.
type appSaid uint8

const (
	appAnswers  appSaid = iota // as the place says it is
	appSilent                  // nothing answers there
	appNotHTTPS                // an https:// app that speaks no HTTPS
	appHTTPS                   // an http:// app that speaks HTTPS
	appAnother                 // it shows another certificate
)

// appSaidFor is how long the page says how an app answered.
const appSaidFor = 10 * time.Minute

type appAnswer struct {
	at      time.Time
	said    appSaid
	trusted string // the ID of the certificate the place trusted then
}

// appAnswerBook holds how each app answered, by its place's ID, in memory
// alone. The zero value is empty and ready.
type appAnswerBook struct {
	mu sync.Mutex
	of map[string]appAnswer
}

// put keeps how the app of p, a web place, answered at now, and forgets the
// answers that are too old to say.
func (b *appAnswerBook) put(p places.Place, said appSaid, now time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.of == nil {
		b.of = map[string]appAnswer{}
	}
	for id, x := range b.of {
		if now.Sub(x.at) >= appSaidFor {
			delete(b.of, id)
		}
	}
	b.of[p.ID] = appAnswer{at: now, said: said, trusted: p.Web.Cert.ID()}
}

// get is how the app of p, a web place, answered, while that may still be
// said: not for long, and not once an admin trusts another certificate.
func (b *appAnswerBook) get(p places.Place, now time.Time) (appAnswer, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	x, ok := b.of[p.ID]
	return x, ok && now.Sub(x.at) < appSaidFor && x.trusted == p.Web.Cert.ID()
}

// commonNames are the words a device is called by that are no name of its
// own, so a sentence writes them small: "Phone" is Aysel's phone, and
// "ThinkPad" stays as it is.
var commonNames = []string{"phone", "mobile", "tablet", "laptop", "notebook", "computer", "desktop", "device", "work", "home", "office",
	"personal", "private", "old", "new", "spare", "second"}

// calledIn is what a sentence calls d: by its person and its name, once
// each, or by its admin while it has no person.
func calledIn(d people.Device, person, admin string) string {
	switch {
	case !d.Assigned() && admin != "":
		return admin + "'s admin device"
	case !d.Assigned():
		return "this device"
	}
	who, name := firstName(person), d.Name
	words := strings.FieldsFunc(name, func(r rune) bool { return r == ' ' || r == '\'' || r == '’' || r == '-' })
	if slices.ContainsFunc(words, func(w string) bool { return strings.EqualFold(w, who) }) {
		return name // "Aysel's iPhone"
	}
	for _, c := range commonNames {
		if n := len(c); len(name) >= n && strings.EqualFold(name[:n], c) && (len(name) == n || name[n] == ' ') {
			return who + "'s " + c + name[n:]
		}
	}
	return who + "'s " + name
}

// whyBook is what every device's answer is read from, in one transaction.
type whyBook struct {
	AdminConfig
	tx              *bolt.Tx
	now             time.Time
	places          []places.Place
	scopes, reached map[string]people.Scope
	admins          map[string]string // each admin's name, by their device's ID
	live            map[[32]byte]netwire.PeerInfo
}

func (c AdminConfig) whyBook(tx *bolt.Tx, held []people.Device, now time.Time) (whyBook, error) {
	b := whyBook{AdminConfig: c, tx: tx, now: now, admins: map[string]string{}, live: c.seenNow()}
	var err error
	if b.places, err = places.List(tx); err != nil {
		return b, err
	}
	if b.scopes, err = people.Scopes(tx, now); err != nil {
		return b, err
	}
	if b.reached, err = people.Reached(tx, c.Ceiling, now); err != nil {
		return b, err
	}
	known, err := admins.List(tx)
	if err != nil {
		return b, err
	}
	for _, d := range held {
		for _, ad := range known {
			if ad.Device == d.Addr && ad.DeviceKey == d.Key {
				b.admins[d.ID] = ad.Name
			}
		}
	}
	return b, nil
}

// facts are what the gate knows of d, and whose it is: the zero person's
// while nobody holds it.
func (b whyBook) facts(d people.Device) (why.Facts, people.Person, error) {
	f := why.Facts{Now: b.now, Noun: nounOf(d), Name: b.Name, Peer: b.Enrol.Endpoint, Signs: b.Signs(d.Addr, d.Key),
		Opens: len(b.scopes[d.ID].Places), Inside: len(b.reached[d.ID].Places)}
	_, f.Admin = b.admins[d.ID]
	end := d.Until
	var owner people.Person
	if d.Assigned() {
		var err error
		if owner, err = people.ByID(b.tx, d.Person); err != nil {
			return f, owner, err
		}
		code, err := unlock.Of(b.tx, d.Person)
		if err != nil {
			return f, owner, err
		}
		end, f.Person = people.Earliest(owner.Until, d.Until), firstName(owner.Name)
		f.Code, f.Closed, f.SetupEnd = code.Set != 0, moment(code.Wait), moment(code.SetupUntil)
		f.KeyEnd, f.KeyHere = moment(code.ShownUntil), code.ShownOn == d.ID
	}
	f.End, f.OwnEnd = moment(end), end != 0 && end == d.Until
	p, live := b.live[d.Key]
	f.Handshake = moment(lastSeen(d, p, live))
	if live {
		f.Called, f.Until, f.Admin = p.Received > 0, moment(p.Unlocked), f.Admin || p.Admin
	}
	for _, pl := range b.places {
		switch s := b.reached[d.ID]; {
		case slices.Contains(s.Open, pl.ID):
			f.Open = append(f.Open, pl.Name)
		case slices.Contains(s.Places, pl.ID):
			f.Coded = append(f.Coded, pl.Name)
		}
	}
	f.Coded, f.Open = byName(f.Coded), byName(f.Open)
	// The admin pages, the unlock page and the web places, which always
	// need a code, are found by name; a place reached directly by its
	// address.
	f.NeedsNames = f.Admin || len(f.Coded) > 0
	return f, owner, nil
}

// whyPage draws the page for the device the request names. For one Borte
// does not keep, or does not any more, it leads back to the devices.
func (a *adminPages) whyPage(w http.ResponseWriter, r *http.Request, in signedIn) {
	id := r.URL.Query().Get("device")
	a.Fresh(r.Context())
	now := a.Now()
	var v whyView
	err := a.Store.View(func(tx *bolt.Tx) error {
		d, err := people.DeviceByID(tx, id)
		if err != nil {
			return err
		}
		b, err := a.whyBook(tx, []people.Device{d}, now)
		if err != nil {
			return err
		}
		f, owner, err := b.facts(d)
		if err != nil {
			return err
		}
		v.Addr = d.Addr.String()
		if d.Assigned() {
			v.Person, v.face = owner.Name, face{initials(owner.Name), tint(owner.ID)}
		}
		v.Asks = "Why can't " + calledIn(d, owner.Name, b.admins[d.ID]) + " connect?"
		v.answer(why.Of(f), now)
		if v.Stops[why.Unlocked].Lit && f.Opens > 0 {
			// What cannot be read is as if nothing were known: the page then
			// says no more than that the gate lets a place through.
			known, _ := ceilings.Read(tx)
			v.Places = a.whyPlaces(b.places, b.scopes[d.ID], b.reached[d.ID], d, f, webWaitIn(tx, a.PlacesCertificate, now), known)
		}
		v.shell = a.shellFor(r, tx, in, "devices", v.Asks)
		return nil
	})
	switch {
	case errors.Is(err, people.ErrNoDevice):
		http.Redirect(w, r, "/devices", http.StatusSeeOther)
	case err != nil:
		a.Log.Error("reading a device", "why", err.Error())
		plain(w, http.StatusInternalServerError, "Borte could not read that device.")
	default:
		a.render(w, http.StatusOK, "why", v)
	}
}

// moment is s Unix seconds as a time, and the zero time for 0.
func moment(s int64) time.Time {
	if s == 0 {
		return time.Time{}
	}
	return time.Unix(s, 0)
}

// answer puts what package why answered on the page.
func (v *whyView) answer(x why.Answer, now time.Time) {
	for i, m := range x.Marks {
		s := whyStop{Name: m.Stop.String(), Icon: stopIcons[i], Lit: m.Lit, Ends: m.Stop == x.At, Say: wordsOf(m.Say, now)}
		if m.Stop == why.Names && m.Lit {
			// A device at work asks for names all day. That it asked is
			// what counts, so a later time does not load the page anew.
			for i := range s.Say {
				s.Say[i].Ticks = !s.Say[i].At.IsZero()
			}
		}
		v.Stops = append(v.Stops, s)
	}
	v.Head, v.Body, v.Watch = x.Head, wordsOf(x.Body, now), x.Watch
	for _, y := range x.Tries {
		v.Tries = append(v.Tries, whyTry{Do: wordsOf(y.Do, now), Hint: wordsOf(y.Hint, now)})
	}
}

// sentence is one of plain words.
func sentence(s string) []word { return []word{{Text: s}} }

// whyPlaces says of each place the device's person's groups open what the
// gate knows of it, by name, and names the others in one row. wait is why
// no browser opens a web place yet, as webWait says it, and known since when
// the devices added here send to each network.
func (a *adminPages) whyPlaces(all []places.Place, opened, reached people.Scope, d people.Device, f why.Facts, wait string, known ceilings.State) []whyPlace {
	all = slices.Clone(all)
	slices.SortStableFunc(all, func(x, y places.Place) int { return strings.Compare(strings.ToLower(x.Name), strings.ToLower(y.Name)) })
	var out []whyPlace
	var closed []places.Place
	for _, p := range all {
		row := whyPlace{Name: p.Name, Icon: p.Icon}
		switch {
		case !slices.Contains(opened.Places, p.ID):
			closed = append(closed, p)
			continue
		case p.Outside(a.Ceiling) != "":
			row.Say, row.Go, row.GoSay = sentence("Outside the ceiling root set on the server, so the gate does not open it"), "/places", "Look at it"
		case !slices.Contains(reached.Places, p.ID):
			row.Say, row.State, row.Lit = sentence("It has an "+family(p.Where.Network.Addr().Is4())+" address and this "+f.Noun+" an "+family(d.Addr.Is4())+
				" one, so the gate cannot let it through"), "Not let through", "warn"
		case p.Web == nil:
			row.Say, row.State, row.Lit = sentence("Direct: the gate lets it through, and cannot see whether it answers"), "Let through", "on"
			if network, sends := known.Sends(d.Found, p.Where.Network); !sends {
				say := "The gate lets it through, but this " + f.Noun + " may not send there. In its WireGuard app, add " + p.Where.Host() + ` to "Allowed IPs"`
				if network.IsValid() {
					say = "The gate lets it through, but this " + f.Noun + " was added before " + places.Where{Network: network}.Host() +
						` was, so it may not send there. In its WireGuard app, add that to "Allowed IPs", or remove the ` + f.Noun + " and add it again"
				}
				row.Say, row.State, row.Lit = sentence(say), "May not send there", "warn"
			}
		case p.Web.Stopped != 0:
			row.Say, row.Go, row.GoSay = sentence("Stopped: its app shows another certificate"), "/places", "Look at it"
		case wait == waitComing:
			row.Say = sentence("Not open yet: Borte is getting its certificate, which takes about 6 minutes")
		case wait != "":
			row.Say, row.Go, row.GoSay = sentence("Not open yet: it has no certificate"), "/gate#certificates", "See why"
			if wait == waitFailed {
				row.Say = sentence("Not open yet: Borte could not get its certificate")
			}
		default:
			a.asked(&row, p, f.Now)
		}
		out = append(out, row)
	}
	if len(closed) > 0 {
		row := whyPlace{Name: closed[0].Name, Icon: closed[0].Icon, Say: sentence("None of " + f.Person + "'s groups opens it"), Go: "/people", GoSay: "Change groups"}
		if len(closed) > 1 {
			var named []string
			for _, p := range closed {
				named = append(named, p.Name)
			}
			row.Name, row.Icon, row.Say = list(named, 200), "i-places", sentence("None of "+f.Person+"'s groups opens them")
		}
		out = append(out, row)
	}
	return out
}

func family(is4 bool) string {
	if is4 {
		return "IPv4"
	}
	return "IPv6"
}

// asked says on row how the app of p, a web place Borte opens, answered
// when it was last asked, and offers to ask it.
func (a *adminPages) asked(row *whyPlace, p places.Place, now time.Time) {
	host, app := p.Web.Label+"."+a.Name, p.Web.App.String()
	row.Say = sentence(host)
	if a.Look == nil {
		return
	}
	row.Ask = p.ID
	x, ok := a.answers.get(p, now)
	if !ok {
		return
	}
	row.Again, row.Lit = true, "warn"
	at := word{At: x.at, As: why.Soon}
	switch x.said {
	case appAnswers:
		row.State, row.Lit = "It answers", "on"
		row.Say = []word{{Text: host + ", asked at "}, at}
	case appSilent:
		row.State = "No answer"
		row.Say = []word{{Text: "Nothing answered at " + app + " at "}, at, {Text: ". Is the app running?"}}
	case appNotHTTPS:
		row.State = "No HTTPS"
		row.Say = []word{{Text: "What answered at " + app + " at "}, at, {Text: " does not speak HTTPS as browsers do today."}}
	case appHTTPS:
		row.State = "It speaks HTTPS"
		row.Say = sentence("What answers at " + app + " speaks HTTPS. Remove the place, and add it again with https://.")
	case appAnother:
		row.State = "Another certificate"
		row.Say = sentence("Its app shows another certificate than the one you trust, so Borte may stop opening it.")
	}
}

// askPlace asks the app of a web place Borte opens whether it answers, by
// borte-proxy's look, and keeps what it said for the page. It changes
// nothing else. The request names a place by its ID, never an address, and
// one outside the ceiling is refused before Borte connects to it.
func (a *adminPages) askPlace(w http.ResponseWriter, r *http.Request, _ signedIn) {
	body, ok := object(r, "id")
	if !ok || a.Look == nil {
		answer(w, http.StatusBadRequest, reply{Say: sayRead})
		return
	}
	p, ok := a.webPlace(w, body["id"], false)
	if !ok {
		return
	}
	c, err := a.look(r.Context(), *p.Web)
	said := appAnswers
	switch {
	case err == nil && !p.Web.App.TLS:
		said = appHTTPS
	case err == nil && c.ID() != p.Web.Cert.ID():
		said = appAnother
	case err == nil:
	case errors.Is(err, appcert.ErrNoAnswer):
		said = appSilent
	case errors.Is(err, appcert.ErrNotHTTPS) && !p.Web.App.TLS:
		// Something answers there and speaks no HTTPS, as a plain app does.
	case errors.Is(err, appcert.ErrNotHTTPS):
		said = appNotHTTPS
	case errors.Is(err, errLooking):
		answer(w, http.StatusTooManyRequests, reply{Say: "Borte is asking another app. Try again in a moment."})
		return
	default:
		a.Log.Error("asking an app", "why", err.Error())
		answer(w, http.StatusInternalServerError, reply{Say: sayFailed})
		return
	}
	a.answers.put(p, said, a.Now())
	answer(w, http.StatusOK, reply{})
}
