package pages

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/audit"
	"github.com/denyfirst/borte/internal/ceiling"
	"github.com/denyfirst/borte/internal/netwire"
	"github.com/denyfirst/borte/internal/passkey"
	"github.com/denyfirst/borte/internal/people"
	"github.com/denyfirst/borte/internal/places"
	"github.com/denyfirst/borte/internal/seal"
	"github.com/denyfirst/borte/internal/store"
	"github.com/denyfirst/borte/internal/unlock"
	"github.com/denyfirst/borte/internal/window"
)

// DeviceConfig is what the pages' listener needs: the unlock page that
// every device that is no admin's sees at the pages' name, and its API
// ([ADR 0010]).
//
// [ADR 0010]: https://github.com/denyfirst/borte/blob/main/docs/adr/0010-unlocking.md
type DeviceConfig struct {
	Name  string // the pages' name
	Store *store.Store
	Keys  *seal.Keys
	// Ceiling is systemd's copy of the ceiling: a device's page names only
	// the places borte-netd lets it through to.
	Ceiling *ceiling.Ceiling
	Windows *window.Windows
	// Peers is borte-netd's devices as last read whole, with what the
	// admin pages enrolled and revoked, and the windows borte-netd took,
	// since. A device is its person's only while borte-netd held it at its
	// address under the key Borte keeps.
	Peers func() []netwire.PeerInfo
	Now   func() time.Time
	Log   *slog.Logger
	// Origin is what a request's Origin must be. It is https:// and the
	// name unless set, which only tests do.
	Origin string
	// Passkeys are the passkey challenges waiting, in borted's memory,
	// shared with the admin pages so their bound holds for both.
	Passkeys *passkey.Challenges
	// PlacesCertificate is what borted says of the web places' wildcard, as
	// the admin pages' is. An unlocked device's page says from it only that
	// a web place is not ready yet. Nil says nothing.
	PlacesCertificate func(tx *bolt.Tx) (Cert, bool)
}

type devicePages struct {
	DeviceConfig
	party passkey.Party // where passkeys are made and used: the name, at Origin
}

// DeviceRoutes returns the pages' listener's routes: the static files, the
// unlock page at the root, and its API. Nothing here reads a session: a
// device is its tunnel address, which WireGuard ties to its key. Every
// other path is not found. They do not start without what the page needs.
func DeviceRoutes(c DeviceConfig) *http.ServeMux {
	if c.Name == "" || c.Store == nil || c.Keys == nil || c.Ceiling == nil || c.Windows == nil || c.Peers == nil || c.Now == nil || c.Log == nil ||
		c.Passkeys == nil {
		panic("the unlock page needs its name, the store, the keys, the ceiling, the windows, borte-netd's devices, a clock, a log and the passkey challenges")
	}
	p := &devicePages{DeviceConfig: c}
	p.Origin = cmp.Or(p.Origin, "https://"+p.Name)
	p.party = passkey.Party{Name: p.Name, Origin: p.Origin}
	mux := http.NewServeMux()
	for _, rt := range p.routes() {
		mux.HandleFunc(rt.pattern, rt.h)
	}
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		plain(w, http.StatusNotFound, "There is no page here.")
	})
	return mux
}

// routes are every route of the pages' listener but "no page here".
func (p *devicePages) routes() []route {
	rs := []route{
		opened("GET /{$}", keepingUp(p.unlockPage)),
		p.asked("POST /api/unlock", p.unlock),
		p.asked("POST /api/setup", p.useSetup),
		p.asked("POST /api/setup/finish", p.finishSetup),
		p.asked("POST /api/passkey/unlock/begin", p.beginUnlock),
		p.asked("POST /api/passkey/unlock", p.unlockByPasskey),
		p.asked("POST /api/passkey/add/begin", p.beginAdd),
		p.asked("POST /api/passkey/add", p.addPasskey),
		p.asked("POST /api/passkey/remove", p.removePasskey),
	}
	for path, as := range assets {
		rs = append(rs, opened("GET "+path, as.ServeHTTP))
	}
	return rs
}

// asked is a route of the unlock page's API: these pages' origin and JSON.
func (p *devicePages) asked(pattern string, next http.HandlerFunc) route {
	return route{pattern: pattern, access: asked, h: func(w http.ResponseWriter, r *http.Request) {
		if sameOrigin(w, r, p.Origin) {
			next(w, r)
		}
	}}
}

// held is the device a request came from, as its person's: the device as
// Borte keeps it, its person, and what borte-netd last said of it.
type held struct {
	device people.Device
	person people.Person
	peer   netwire.PeerInfo
}

// holder finds the person's device at from: one Borte keeps there and
// borte-netd held there under the same key at its last read. Any other is
// no one's here, and ok is false.
func (p *devicePages) holder(tx *bolt.Tx, from netip.Addr) (h held, ok bool, err error) {
	peers := p.Peers()
	i, found := slices.BinarySearchFunc(peers, from, func(q netwire.PeerInfo, a netip.Addr) int { return q.Addr.Compare(a) })
	if !found {
		return held{}, false, nil
	}
	devices, err := people.Devices(tx)
	if err != nil {
		return held{}, false, err
	}
	for _, d := range devices {
		if d.Addr != from || d.Key != peers[i].Key || !d.Assigned() {
			continue
		}
		person, err := people.ByID(tx, d.Person)
		if err != nil {
			return held{}, false, err
		}
		return held{device: d, person: person, peer: peers[i]}, true, nil
	}
	return held{}, false, nil
}

// heldAt reads the person's device at from in a transaction of its own. A
// failure is logged and answered, and ok is false; so is a device that is
// no one's here.
func (p *devicePages) heldAt(w http.ResponseWriter, from netip.Addr) (h held, ok bool) {
	if err := p.Store.View(func(tx *bolt.Tx) error {
		var err error
		h, ok, err = p.holder(tx, from)
		return err
	}); err != nil {
		p.Log.Error("reading a device", "why", err.Error())
		answer(w, http.StatusInternalServerError, reply{Say: sayFailed})
		return held{}, false
	}
	if !ok {
		answer(w, http.StatusForbidden, reply{Say: sayNoOnes})
	}
	return h, ok
}

// still holds when d, read again in a later transaction, is the device the
// person held when it was found: the same address and key, and still the
// same person's. Any other is no one's here, so no code is tried for it.
func (h held) still(d people.Device) bool {
	return d.ID == h.device.ID && d.Addr == h.device.Addr && d.Key == h.device.Key && d.Person == h.person.ID
}

// wrongSaid is the audit log's sentence for a wrong code of a kind, typed
// for a person on a device, and says so when it closed their unlocking.
func wrongSaid(kind, person, device string, at unlock.Attempt) string {
	if at.Closed {
		return fmt.Sprintf("A wrong %s for %s on %s, the %s in a row, so their unlocking is closed until %s.",
			kind, person, device, ordinal(at.Wrong), clock(at.Wait))
	}
	return stop("A wrong " + kind + " for " + person + " on " + device)
}

// triedAs is the action a wrong try is recorded as: what the person was
// doing, or that it closed their unlocking.
func triedAs(action string, at unlock.Attempt) string {
	if at.Closed {
		return unlockClosed
	}
	return action
}

// The unlock page's states.
const (
	stateLocked  = "locked"  // the code boxes
	stateOpen    = "open"    // unlocked until a time
	stateWaiting = "waiting" // closed after wrong codes
	stateNoCode  = "nocode"  // the person has no code yet
	stateNothing = "nothing" // every place is always open
	stateSetup   = "setup"   // setting up the person's code from afar
)

// What waits while a person sets up their code from afar.
const (
	setupCode = "code" // a setup code their admin gave them
	setupKey  = "key"  // a key a setup code showed on this device, for its first code
)

type unlockView struct {
	frame
	State string
	Name  string // the device's name
	Icon  string
	Addr  string
	Noun  string // "phone", "tablet" or "device": "even with this phone off"
	// Setup is what waits for a person with no code: setupCode, setupKey,
	// or "" for nothing.
	Setup string
	Coded []placeChip // the places that need the code, by name
	Open  []placeChip // the places always open, by name
	// Unready are an open device's web places that no browser opens yet, by
	// name, and Wait is why, as webWait says it. They are not in Coded.
	Unready []placeChip
	Wait    string
	// Window is how long an unlock lasts, "10 hours"; Cut, when not zero,
	// is the person's or the device's end, which comes first.
	Window string
	Cut    time.Time
	Until  time.Time // open until, or closed until
	// Again offers "Unlock again" on an open device.
	Again bool
	// Left, Bar and Length are an open window's time left: in words, out of
	// 1000, and the window in seconds, for the page's clock.
	Left   string
	Bar    int
	Length int64
	// Passkeys are the person's, oldest first. AddUntil, when not zero, is
	// until when they may add or remove one here, and Suggest the name a
	// new one takes; Full says they have as many as Borte keeps.
	Passkeys []passkeyRow
	AddUntil time.Time
	Suggest  string
	Full     bool
	// ByPasskey says the last unlock here was with a passkey, and Saved
	// that a passkey was added since it: either way one is on this device
	// already, so the page lists them without offering another.
	ByPasskey bool
	Saved     bool
}

// passkeyRow is one of a person's passkeys as the unlock page lists it.
type passkeyRow struct {
	ID, Name    string
	Synced      bool
	Added, Used time.Time // Used is zero until it is first used
}

// rowOf is a passkey as the lists say it: nothing of its key.
func rowOf(k passkey.Passkey) passkeyRow {
	row := passkeyRow{ID: b64.EncodeToString(k.ID), Name: k.Name, Synced: k.Synced, Added: time.Unix(k.Added, 0)}
	if k.Used != 0 {
		row.Used = time.Unix(k.Used, 0)
	}
	return row
}

// suggestName is the name a new passkey takes, with nothing to type: the
// device's own name, as the person sees it on the page, "Nigar's phone";
// the person's name and the device's word when that is too long; and the
// word alone, "Phone", when both are. It is always a valid name.
func suggestName(person string, d people.Device) string {
	if passkey.ValidName(d.Name) {
		return d.Name
	}
	if n := person + "'s " + nounOf(d); passkey.ValidName(n) {
		return n
	}
	noun := nounOf(d)
	return strings.ToUpper(noun[:1]) + noun[1:]
}

// unlockPage is what a device that is no admin's sees at the pages' name.
// A device that is a person's and reaches a place sees its unlock page;
// any other sees that it is inside the tunnel, at its address. Each says
// only what the device itself may know.
func (p *devicePages) unlockPage(w http.ResponseWriter, r *http.Request) {
	from, ok := peer(r)
	if !ok {
		plain(w, http.StatusBadRequest, "Borte could not tell where this came from.")
		return
	}
	now := p.Now()
	v := unlockView{frame: frame{Title: "Unlock", Theme: theme(r)}, Addr: from.String()}
	err := p.Store.View(func(tx *bolt.Tx) error {
		h, ok, err := p.holder(tx, from)
		if err != nil || !ok {
			return err
		}
		scopes, err := people.Reached(tx, p.Ceiling, now)
		if err != nil {
			return err
		}
		s, reaches := scopes[h.device.ID]
		if !reaches {
			return nil
		}
		code, err := unlock.Of(tx, h.person.ID)
		if err != nil {
			return err
		}
		all, err := places.List(tx)
		if err != nil {
			return err
		}
		open := h.peer.Unlocked > now.Unix()
		if open {
			v.Wait = webWaitIn(tx, p.PlacesCertificate, now)
		}
		named := make(map[string]placeChip, len(all))
		unready := map[string]bool{}
		for _, pl := range all {
			chip := placeChip{Name: pl.Name, Icon: pl.Icon}
			// Only an unlocked device is told a web place's name in the
			// browser. A stopped one is linked too: borte-proxy says why
			// it does not open.
			// While their certificate never came, none is linked: the
			// browser would show an error, not a page of Borte's.
			if open && pl.Web != nil {
				if v.Wait == "" {
					chip.Go = pl.Web.Label + "." + p.Name
				} else {
					unready[pl.ID] = true
				}
			}
			named[pl.ID] = chip
		}
		for _, id := range s.Places {
			switch {
			case unready[id]:
				v.Unready = append(v.Unready, named[id])
			case slices.Contains(s.Open, id):
				v.Open = append(v.Open, named[id])
			default:
				v.Coded = append(v.Coded, named[id])
			}
		}
		byChipName(v.Unready)
		byChipName(v.Coded)
		byChipName(v.Open)
		v.Name, v.Icon, v.Noun = h.device.Name, kindIcon(h.device), nounOf(h.device)
		keys, err := passkey.List(tx, passkey.Person(h.person.ID))
		if err != nil {
			return err
		}
		for _, k := range keys {
			v.Passkeys = append(v.Passkeys, rowOf(k))
		}
		v.Full = len(keys) >= passkey.Max
		if open {
			v.AddUntil = unlock.MayAddUntil(code, h.device.ID, now)
		}
		// A passkey that unlocks notes its use at the same second the code
		// notes the unlock, in the same transaction (unlock.ProvePasskey).
		// One added since was added here: adding needs the last unlock to
		// be on the device that adds (unlock.MayAddUntil).
		for _, k := range keys {
			if !v.AddUntil.IsZero() && k.Used == code.Unlocked {
				v.ByPasskey = true
			}
			if !v.AddUntil.IsZero() && k.Added >= code.Unlocked {
				v.Saved = true
			}
		}
		v.Suggest = suggestName(h.person.Name, h.device)
		v.Window = hours(s.Window)
		if s.Until != 0 && s.Until < now.Add(s.Window).Unix() {
			v.Cut = time.Unix(s.Until, 0)
		}
		waiting := code.Wait > now.Unix()
		switch {
		case s.Window == 0:
			v.State = stateNothing
		case open:
			v.State, v.Until, v.Again = stateOpen, time.Unix(h.peer.Unlocked, 0), code.Set != 0 && !waiting
			left := h.peer.Unlocked - now.Unix()
			v.Length = int64(s.Window / time.Second)
			v.Left, v.Bar = timeLeft(left), int(min(1000, 1000*left/v.Length))
		case code.Set == 0:
			if code.ShownOn == h.device.ID && code.ShownUntil > now.Unix() {
				v.Setup = setupKey
			} else if code.SetupUntil > now.Unix() {
				v.Setup = setupCode
			}
			switch {
			case v.Setup == "":
				v.State = stateNoCode
			case waiting:
				v.State, v.Until = stateWaiting, time.Unix(code.Wait, 0)
			default:
				v.State = stateSetup
			}
		case waiting:
			v.State, v.Until = stateWaiting, time.Unix(code.Wait, 0)
		default:
			v.State = stateLocked
		}
		return nil
	})
	if err != nil {
		p.Log.Error("reading a device's unlock page", "why", err.Error())
		plain(w, http.StatusInternalServerError, "Borte could not read this device.")
		return
	}
	name, data := "unlock", any(v)
	if v.Setup != "" {
		name = "unlock-setup"
	}
	if v.State == "" {
		name, data = "device", deviceView{frame: frame{Title: "This device", Theme: theme(r)}, Device: from.String()}
	}
	var b bytes.Buffer
	if err := views.ExecuteTemplate(&b, name, data); err != nil {
		p.Log.Error("rendering a page", "page", name, "why", err.Error())
		plain(w, http.StatusInternalServerError, "Borte could not draw this page.")
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(b.Bytes())
	}
}

// byChipName orders places by name, case aside.
func byChipName(chips []placeChip) {
	slices.SortStableFunc(chips, func(a, b placeChip) int { return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)) })
}

// hours says a window of whole hours: "1 hour", "10 hours".
func hours(d time.Duration) string {
	if n := int(d / time.Hour); n != 1 {
		return strconv.Itoa(n) + " hours"
	}
	return "1 hour"
}

// timeLeft says how long a window has left, rounded up to the minute:
// "9 h 32 min left", "40 min left", "2 h left".
func timeLeft(secs int64) string {
	mins := (secs + 59) / 60
	switch h, m := mins/60, mins%60; {
	case h == 0:
		return fmt.Sprintf("%d min left", m)
	case m == 0:
		return fmt.Sprintf("%d h left", h)
	default:
		return fmt.Sprintf("%d h %d min left", h, m)
	}
}

// Sentences the unlock page's API answers with.
const (
	sayNoOnes   = "Borte keeps this device as no one's, so it has nothing to unlock."
	sayNoCode   = "You have no code yet. Your admin sets it up with you."
	sayNothing  = "Nothing here needs a code now."
	sayUnlockUp = "Too many wrong tries in a row, so unlocking is closed until "
)

// unlock takes the code typed on a person's device and opens that device's
// window, and no other's: borte-netd is told the device's key as well as
// its address. A code is six digits, typed once; anything else is refused
// unread and uncounted. A wrong one counts for the person across all their
// devices, by the admins' rule, and the audit log records it.
func (p *devicePages) unlock(w http.ResponseWriter, r *http.Request) {
	body, ok := object(r, "code")
	code, typed := body["code"]
	from, known := peer(r)
	if !ok || !typed || !known {
		answer(w, http.StatusBadRequest, reply{Say: sayRead})
		return
	}
	if !sixDigits(code) {
		answer(w, http.StatusBadRequest, reply{Say: sayCode})
		return
	}
	h, ok := p.heldAt(w, from)
	if !ok {
		return
	}
	now := p.Now()
	var at unlock.Attempt
	_, err := p.Windows.Open(r.Context(), h.device.ID, window.Who{Name: h.person.Name, From: from}, "typing their code",
		func(tx *bolt.Tx, d people.Device) (bool, error) {
			if !h.still(d) {
				return false, window.ErrNoDevice
			}
			var err error
			if at, err = unlock.Prove(tx, p.Keys, d.Person, d.ID, code, now); err != nil || at.OK {
				return at.OK, err
			}
			_, err = audit.Append(tx, audit.Record{Time: now.Unix(), Actor: h.person.Name, Device: from, Action: triedAs("unlock", at),
				Outcome: audit.Refused, Say: wrongSaid("code", h.person.Name, window.Named(tx, d), at)})
			return false, err
		})
	switch {
	case err == nil:
		answer(w, http.StatusOK, reply{Next: "/"})
	case errors.Is(err, unlock.ErrWait) || errors.Is(err, window.ErrRefused):
		p.wrongAnswer(w, err, at, sayWrongCode)
	case errors.Is(err, unlock.ErrNoCode):
		answer(w, http.StatusConflict, reply{Say: sayNoCode, Next: "/"})
	case errors.Is(err, window.ErrNothing):
		answer(w, http.StatusConflict, reply{Say: sayNothing, Next: "/"})
	default:
		p.refused(w, from, "unlocking a device", err)
	}
}

// sixDigits is the only form a code takes.
func sixDigits(code string) bool {
	if len(code) != 6 {
		return false
	}
	for i := range len(code) {
		if code[i] < '0' || code[i] > '9' {
			return false
		}
	}
	return true
}
