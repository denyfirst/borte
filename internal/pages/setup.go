package pages

import (
	"errors"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/audit"
	"github.com/denyfirst/borte/internal/factor"
	"github.com/denyfirst/borte/internal/people"
	"github.com/denyfirst/borte/internal/unlock"
	"github.com/denyfirst/borte/internal/window"
)

// Setting up a person's code from afar (ADR 0010): their admin gives them a
// setup code by a channel they trust. Typed on the unlock page from one of
// the person's own devices, it shows the key their authenticator app takes,
// once, on that device; the app's first code, typed there, makes the key
// theirs and unlocks the device.

// shownKey is the unlock page's one answer that carries a secret: the key a
// setup code showed, once, as a link an authenticator app opens, as text in
// fours, and as a QR code's rows, dark modules as 1. Nothing keeps it but
// the store, sealed, until its first code; the page drops it after Left
// seconds, when that code is no longer taken.
type shownKey struct {
	Key  string   `json:"key"`
	Link string   `json:"link"`
	QR   []string `json:"qr"`
	Left int      `json:"left"`
}

// Sentences the setup answers with.
const (
	saySetupShape = "A setup code is ten letters and digits, as your admin gave it."
	sayWrongSetup = "That is not the setup code your admin gave you. Check each letter and digit."
	sayNoSetup    = "No setup code waits for you now. Ask your admin for a new one."
	sayShownGone  = "The key shown waits no longer. Ask your admin for a new setup code."
	sayHasCode    = "You have a code already."
)

// useSetup takes a setup code typed on a person's device. A right one is
// used up and shows the key once, on this device alone; a wrong one counts
// as a wrong code, by the admins' rule, and the audit log records it. While
// unlocking is closed none is tried, and anything that cannot be a setup
// code is refused unread and uncounted.
func (p *devicePages) useSetup(w http.ResponseWriter, r *http.Request) {
	body, ok := object(r, "setup")
	typed, given := body["setup"]
	from, known := peer(r)
	if !ok || !given || !known {
		answer(w, http.StatusBadRequest, reply{Say: sayRead})
		return
	}
	if _, ok := factor.ParseSetup(typed); !ok {
		answer(w, http.StatusBadRequest, reply{Say: saySetupShape})
		return
	}
	h, ok := p.heldAt(w, from)
	if !ok {
		return
	}
	now := p.Now()
	var seed factor.Seed
	defer clear(seed[:])
	var at unlock.Attempt
	err := p.Store.Update(func(tx *bolt.Tx) error {
		d, err := p.stillHeld(tx, h)
		if err != nil {
			return err
		}
		if seed, at, err = unlock.UseSetup(tx, p.Keys, d.Person, d.ID, typed, now); err != nil {
			return err
		}
		rec := audit.Record{Time: now.Unix(), Actor: h.person.Name, Device: from, Action: "code-setup", Outcome: audit.Done,
			Say: h.person.Name + " typed their setup code on " + window.Named(tx, d) + ", and Borte showed the key for their app there, once."}
		if !at.OK {
			rec.Action, rec.Outcome, rec.Say = triedAs(rec.Action, at), audit.Refused, wrongSaid("setup code", h.person.Name, window.Named(tx, d), at)
		}
		_, err = audit.Append(tx, rec)
		return err
	})
	switch {
	case err == nil && at.OK:
		link := factor.URI(seed, h.person.Name+"@"+p.Name)
		rows, err := draw(link)
		if err != nil {
			// The key waits for its first code, but only this answer could
			// have shown it: the person needs a new setup code.
			p.Log.Error("drawing a code key's QR code", "why", err.Error())
			answer(w, http.StatusInternalServerError, reply{Say: sayFailed})
			return
		}
		secretAnswer(w, shownKey{Key: inFours(seed.Text()), Link: link, QR: rowsText(rows), Left: int(unlock.Afar / time.Second)})
	case err == nil || errors.Is(err, unlock.ErrWait):
		p.wrongAnswer(w, err, at, sayWrongSetup)
	case errors.Is(err, unlock.ErrNoSetup):
		answer(w, http.StatusConflict, reply{Say: sayNoSetup, Next: "/"})
	case errors.Is(err, unlock.ErrCodeSet):
		answer(w, http.StatusConflict, reply{Say: sayHasCode, Next: "/"})
	default:
		p.refused(w, from, "using a setup code", err)
	}
}

// finishSetup takes the first code from the key a setup code showed, typed
// on the device it was shown on, makes the key the person's code, and then
// unlocks the device. A wrong one counts as a wrong code. The code is set
// up whether or not the device then unlocks: the next code unlocks it.
func (p *devicePages) finishSetup(w http.ResponseWriter, r *http.Request) {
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
	err := p.Store.Update(func(tx *bolt.Tx) error {
		d, err := p.stillHeld(tx, h)
		if err != nil {
			return err
		}
		if at, err = unlock.FinishAfar(tx, p.Keys, d.Person, d.ID, code, now); err != nil {
			return err
		}
		rec := audit.Record{Time: now.Unix(), Actor: h.person.Name, Device: from, Action: "code-setup", Outcome: audit.Done,
			Say: h.person.Name + " set up their code from afar, on " + window.Named(tx, d) + "."}
		if !at.OK {
			rec.Action, rec.Outcome, rec.Say = triedAs(rec.Action, at), audit.Refused, wrongSaid("first code", h.person.Name, window.Named(tx, d), at)
		}
		_, err = audit.Append(tx, rec)
		return err
	})
	switch {
	case err == nil && at.OK:
		_, err := p.Windows.Open(r.Context(), h.device.ID, window.Who{Name: h.person.Name, From: from}, "finishing their code's setup", nil)
		if err != nil && !errors.Is(err, window.ErrNothing) {
			p.Log.Warn("a code set up from afar did not unlock its device", "device", from.String(), "why", err.Error())
		}
		answer(w, http.StatusOK, reply{Next: "/"})
	case err == nil || errors.Is(err, unlock.ErrWait):
		p.wrongAnswer(w, err, at, sayWrongCode)
	case errors.Is(err, unlock.ErrNoSetup):
		answer(w, http.StatusConflict, reply{Say: sayShownGone, Next: "/"})
	case errors.Is(err, unlock.ErrCodeSet):
		answer(w, http.StatusConflict, reply{Say: sayHasCode, Next: "/"})
	default:
		p.refused(w, from, "finishing a code's setup", err)
	}
}

// stillHeld reads h's device again in tx, and refuses it as no one's here
// when it is no longer the device the person held when it was found.
func (p *devicePages) stillHeld(tx *bolt.Tx, h held) (people.Device, error) {
	d, err := people.DeviceByID(tx, h.device.ID)
	if errors.Is(err, people.ErrNoDevice) || err == nil && !h.still(d) {
		return people.Device{}, window.ErrNoDevice
	}
	return d, err
}

// wrongAnswer answers a wrong code, or one not tried while unlocking is
// closed: closed, with when it opens again, or wrong, in say's words.
func (p *devicePages) wrongAnswer(w http.ResponseWriter, err error, at unlock.Attempt, say string) {
	if errors.Is(err, unlock.ErrWait) || at.Closed {
		wait := max(at.Wait.Unix()-p.Now().Unix(), 1)
		w.Header().Set("Retry-After", strconv.FormatInt(wait, 10))
		answer(w, http.StatusTooManyRequests, reply{Say: sayUnlockUp + clock(at.Wait) + ".", Until: at.Wait.Unix()})
		return
	}
	answer(w, http.StatusUnauthorized, reply{Say: say})
}

// refused answers what no code was tried for: a device that is no one's
// here, or a failure, which is logged.
func (p *devicePages) refused(w http.ResponseWriter, from netip.Addr, doing string, err error) {
	if errors.Is(err, window.ErrNoDevice) || errors.Is(err, unlock.ErrDevice) || errors.Is(err, unlock.ErrNoPerson) {
		answer(w, http.StatusForbidden, reply{Say: sayNoOnes})
		return
	}
	p.Log.Error(doing, "device", from.String(), "why", err.Error())
	answer(w, http.StatusInternalServerError, reply{Say: sayFailed})
}

// inFours writes a key's text in groups of four, as people copy it.
func inFours(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i += 4 {
		if i > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(s[i:min(i+4, len(s))])
	}
	return b.String()
}
