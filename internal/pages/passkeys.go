package pages

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/admins"
	"github.com/denyfirst/borte/internal/audit"
	"github.com/denyfirst/borte/internal/passkey"
	"github.com/denyfirst/borte/internal/people"
	"github.com/denyfirst/borte/internal/unlock"
	"github.com/denyfirst/borte/internal/window"
)

// A person's passkeys on the unlock page ([ADR 0011]). The page asks for a
// challenge, which Borte gives to the device's tunnel address alone, hands
// it to the browser, and sends back what the browser returns. Using a
// passkey unlocks the device as the code does, and a refused one counts as
// a wrong code. A person adds or removes one only on a device they
// unlocked within the last ten minutes, while it is open.
//
// [ADR 0011]: https://github.com/denyfirst/borte/blob/main/docs/adr/0011-passkeys.md

// maxPasskeyJSON bounds a request that carries what a browser returned for
// a passkey: each part at its bound, in base64.
const maxPasskeyJSON = 16 << 10

// b64 is the form every passkey value takes on the wire: base64url
// without padding, as WebAuthn's own JSON writes it, and nothing else.
var b64 = base64.RawURLEncoding.Strict()

// passkeyAsk is what the page needs to ask the browser for a passkey. None
// of it is a secret: the challenge works once, for this device, and a
// passkey carries the handle anyway.
type passkeyAsk struct {
	Challenge string   `json:"challenge"`
	IDs       []string `json:"ids"`              // the person's passkeys: to use, or to leave out when adding
	Handle    string   `json:"handle,omitempty"` // adding: the person's handle
	User      string   `json:"user,omitempty"`   // adding: the person's name, for the password manager
}

// Sentences the passkey answers say.
const (
	sayNoPasskey     = "You have no passkey for this gate. Type your code."
	sayPasskeysBusy  = "Too many passkey requests wait. Try again in a minute."
	sayAddLater      = "To add or remove a passkey, unlock again on this %s first."
	sayPasskeysFull  = "You have ten passkeys, as many as Borte keeps. Remove one first."
	sayPasskeyName   = "A passkey's name is 1 to 40 letters, digits and spaces, on one line."
	sayPasskeyTaken  = "That passkey is kept already."
	sayPasskeyNew    = "Borte could not take that passkey. Try again."
	sayPasskeyGone   = "That passkey is not one of yours."
	sayWrongPasskey  = "That passkey does not unlock this %s. Choose another, or type your code."
	sayTriesLeft     = " %d more wrong tries close unlocking for 15 minutes."
	sayLastTryLeft   = " One more wrong try closes unlocking for 15 minutes."
	whyChallenge     = "its challenge was not one Borte gave this device, or it had ended"
	whyAddChallenge  = "its challenge was not one Borte gave this device to add one, or it had ended"
	whyNotTheirs     = "it is not one of theirs"
	whyDidNotCheck   = "it did not check"
	whyCounterBack   = "its counter went back, which suggests a copy of it"
	errAddNotNow     = passkeyError("not within ten minutes of an unlock on this device")
	errAddChallenge  = passkeyError("a challenge Borte did not give, or that ended")
	errAddRefused    = passkeyError("a new passkey that did not check")
	errNoPasskeyHere = passkeyError("the person has no passkey")
)

type passkeyError string

func (e passkeyError) Error() string { return string(e) }

// holderOf is who a device's challenges are given to: the device itself,
// found at its address with its key.
func holderOf(d people.Device) string { return "device " + d.ID }

// encodeIDs writes passkeys' IDs for the page.
func encodeIDs(list []passkey.Passkey) []string {
	out := make([]string, 0, len(list))
	for _, k := range list {
		out = append(out, b64.EncodeToString(k.ID))
	}
	return out
}

// decodeField reads one passkey value from a request: base64url, between
// least and most bytes once read.
func decodeField(f map[string]string, key string, least, most int) ([]byte, bool) {
	s, ok := f[key]
	if !ok || len(s) == 0 || len(s) > b64.EncodedLen(most) {
		return nil, false
	}
	b, err := b64.DecodeString(s)
	if err != nil || len(b) < least || len(b) > most {
		return nil, false
	}
	return b, true
}

// readAssertion reads what the browser returned for a passkey used: every
// part present, once, within its bound. Anything else is refused unread.
// The user handle alone may be empty, when the browser gave none
// (passkey.CheckAssertion says when).
func readAssertion(r *http.Request) (passkey.Assertion, bool) {
	f, ok := read(r, maxPasskeyJSON, []string{"id", "client", "auth", "signature", "handle"}, nil)
	if !ok {
		return passkey.Assertion{}, false
	}
	var a passkey.Assertion
	var oks [5]bool
	a.ID, oks[0] = decodeField(f.text, "id", 1, passkey.IDMax)
	a.ClientData, oks[1] = decodeField(f.text, "client", 1, passkey.ClientMax)
	a.AuthData, oks[2] = decodeField(f.text, "auth", 37, passkey.AuthMax)
	a.Signature, oks[3] = decodeField(f.text, "signature", 1, passkey.SignatureMax)
	if h, ok := f.text["handle"]; ok && h == "" {
		oks[4] = true
	} else {
		a.UserHandle, oks[4] = decodeField(f.text, "handle", passkey.HandleSize, passkey.HandleSize)
	}
	return a, oks == [5]bool{true, true, true, true, true}
}

// readCreation reads what the browser returned for a new passkey, with
// the name the person gave it.
func readCreation(r *http.Request) (passkey.Creation, string, bool) {
	f, ok := read(r, maxPasskeyJSON, []string{"name", "id", "client", "auth", "key", "alg"}, nil)
	if !ok {
		return passkey.Creation{}, "", false
	}
	var c passkey.Creation
	var oks [4]bool
	c.ID, oks[0] = decodeField(f.text, "id", 1, passkey.IDMax)
	c.ClientData, oks[1] = decodeField(f.text, "client", 1, passkey.ClientMax)
	c.AuthData, oks[2] = decodeField(f.text, "auth", 37, passkey.AuthMax)
	c.PublicKey, oks[3] = decodeField(f.text, "key", 1, passkey.KeyMax)
	alg, err := strconv.Atoi(f.text["alg"])
	if err != nil || !passkey.ValidAlg(alg) || strconv.Itoa(alg) != f.text["alg"] || oks != [4]bool{true, true, true, true} {
		return passkey.Creation{}, "", false
	}
	c.Algorithm = alg
	return c, f.text["name"], true
}

// wrongPasskeySaid is what the page says of a refused passkey: in the
// device's word, with how many wrong tries are left before unlocking
// closes.
func wrongPasskeySaid(noun string, at unlock.Attempt) string {
	say := fmt.Sprintf(sayWrongPasskey, noun)
	switch left := admins.FreeWrong - at.Wrong; {
	case left == 1:
		say += sayLastTryLeft
	case left > 1:
		say += fmt.Sprintf(sayTriesLeft, left)
	}
	return say
}

// refusedPasskeySaid is the audit log's sentence for a refused passkey,
// with why in words, and says so when it closed the person's unlocking.
func refusedPasskeySaid(person, device, why string, at unlock.Attempt) string {
	say := fmt.Sprintf("Borte refused a passkey for %s on %s: %s", person, device, why)
	if at.Closed {
		return fmt.Sprintf("%s. It was the %s wrong try in a row, so their unlocking is closed until %s.", say, ordinal(at.Wrong), clock(at.Wait))
	}
	return say + "."
}

// beginUnlock gives the device a challenge for unlocking with a passkey,
// with the IDs of its person's passkeys, so the browser offers only theirs.
// While unlocking is closed none is given.
func (p *devicePages) beginUnlock(w http.ResponseWriter, r *http.Request) {
	from, known := peer(r)
	if _, ok := object(r); !ok || !known {
		answer(w, http.StatusBadRequest, reply{Say: sayRead})
		return
	}
	h, ok := p.heldAt(w, from)
	if !ok {
		return
	}
	now := p.Now()
	var code unlock.Code
	var list []passkey.Passkey
	if err := p.Store.View(func(tx *bolt.Tx) (err error) {
		if code, err = unlock.Of(tx, h.person.ID); err != nil {
			return err
		}
		list, err = passkey.List(tx, passkey.Person(h.person.ID))
		return err
	}); err != nil {
		p.refused(w, from, "reading a person's passkeys", err)
		return
	}
	switch {
	case code.Wait > now.Unix():
		p.wrongAnswer(w, unlock.ErrWait, unlock.Attempt{Wait: time.Unix(code.Wait, 0)}, "")
		return
	case code.Set == 0:
		answer(w, http.StatusConflict, reply{Say: sayNoCode, Next: "/"})
		return
	case len(list) == 0:
		answer(w, http.StatusConflict, reply{Say: sayNoPasskey, Next: "/"})
		return
	}
	p.ask(w, h, passkey.Using, passkeyAsk{IDs: encodeIDs(list)})
}

// ask makes a challenge of kind for the device h holds and answers with it.
func (p *devicePages) ask(w http.ResponseWriter, h held, kind passkey.Kind, a passkeyAsk) {
	askPasskey(w, p.Passkeys, p.Log, holderOf(h.device), kind, a)
}

// askPasskey makes a challenge of kind for holder and answers with it, and
// with what a says besides.
func askPasskey(w http.ResponseWriter, challenges *passkey.Challenges, log *slog.Logger, holder string, kind passkey.Kind, a passkeyAsk) {
	ch, err := challenges.Make(holder, kind)
	if errors.Is(err, passkey.ErrBusy) {
		w.Header().Set("Retry-After", "60")
		answer(w, http.StatusTooManyRequests, reply{Say: sayPasskeysBusy})
		return
	} else if err != nil {
		log.Error("making a passkey challenge", "why", err.Error())
		answer(w, http.StatusInternalServerError, reply{Say: sayFailed})
		return
	}
	a.Challenge = b64.EncodeToString(ch)
	if a.IDs == nil {
		a.IDs = []string{}
	}
	jsonAnswer(w, a)
}

// unlockByPasskey takes a passkey used on a person's device and opens that
// device's window, as the right code does. The passkey must be one of the
// person's, used for a challenge given to this device, and check; a
// refused one counts as a wrong code, and the audit log says why. While
// unlocking is closed none is checked, and anything malformed is refused
// unread and uncounted.
func (p *devicePages) unlockByPasskey(w http.ResponseWriter, r *http.Request) {
	a, ok := readAssertion(r)
	from, known := peer(r)
	ch, sent := passkey.ClientChallenge(a.ClientData)
	if !ok || !known || !sent {
		answer(w, http.StatusBadRequest, reply{Say: sayRead})
		return
	}
	h, ok := p.heldAt(w, from)
	if !ok {
		return
	}
	now := p.Now()
	owner := passkey.Person(h.person.ID)
	how := "using a passkey"
	if err := p.Store.View(func(tx *bolt.Tx) error {
		if k, err := passkey.Get(tx, owner, a.ID); err == nil {
			how = "using their passkey " + k.Name
		}
		return nil
	}); err != nil {
		p.refused(w, from, "reading a passkey", err)
		return
	}
	var at unlock.Attempt
	_, err := p.Windows.Open(r.Context(), h.device.ID, window.Who{Name: h.person.Name, From: from}, how,
		func(tx *bolt.Tx, d people.Device) (bool, error) {
			if !h.still(d) {
				return false, window.ErrNoDevice
			}
			why := ""
			var err error
			at, err = unlock.ProvePasskey(tx, p.Keys, d.Person, d.ID, now, func() (err error) {
				why, err = p.checkUse(tx, d, owner, ch, a, now)
				return err
			})
			if err != nil || at.OK {
				return at.OK, err
			}
			_, err = audit.Append(tx, audit.Record{Time: now.Unix(), Actor: h.person.Name, Device: from, Action: triedAs("unlock", at),
				Outcome: audit.Refused, Say: refusedPasskeySaid(h.person.Name, window.Named(tx, d), why, at)})
			return false, err
		})
	switch {
	case err == nil:
		answer(w, http.StatusOK, reply{Next: "/"})
	case errors.Is(err, unlock.ErrWait) || errors.Is(err, window.ErrRefused):
		if errors.Is(err, unlock.ErrWait) || at.Closed {
			p.wrongAnswer(w, err, at, "")
			return
		}
		answer(w, http.StatusUnauthorized, reply{Say: wrongPasskeySaid(nounOf(h.device), at)})
	case errors.Is(err, unlock.ErrNoCode):
		answer(w, http.StatusConflict, reply{Say: sayNoCode, Next: "/"})
	case errors.Is(err, window.ErrNothing):
		answer(w, http.StatusConflict, reply{Say: sayNothing, Next: "/"})
	default:
		p.refused(w, from, "unlocking a device with a passkey", err)
	}
}

// checkUse checks a passkey used on device d, for owner: the challenge is
// one Borte gave d to use a passkey, and is taken now whatever follows;
// the passkey is the owner's; and it checks. A use that checks is noted
// with its counter. A refusal says why, in words for the audit log.
func (p *devicePages) checkUse(tx *bolt.Tx, d people.Device, owner passkey.Owner, ch []byte, a passkey.Assertion, now time.Time) (string, error) {
	_, why, err := checkPasskeyUse(tx, p.Passkeys, p.party, holderOf(d), whyChallenge, owner, ch, a, now)
	return why, err
}

// checkPasskeyUse checks a passkey used for holder, as owner's: the
// challenge is one Borte gave holder to use a passkey, and is taken now
// whatever follows; the passkey is the owner's, under its ID and with the
// owner's handle; and it checks. A use that checks is noted with its
// counter, and the passkey is returned. A refusal says why, in words for
// the audit log: notGiven when the challenge was not holder's.
func checkPasskeyUse(tx *bolt.Tx, challenges *passkey.Challenges, party passkey.Party, holder, notGiven string, owner passkey.Owner,
	ch []byte, a passkey.Assertion, now time.Time) (passkey.Passkey, string, error) {
	if !challenges.Take(holder, passkey.Using, ch) {
		return passkey.Passkey{}, notGiven, passkey.ErrRefused
	}
	k, err := passkey.Get(tx, owner, a.ID)
	if errors.Is(err, passkey.ErrNotFound) {
		return passkey.Passkey{}, whyNotTheirs, passkey.ErrRefused
	} else if err != nil {
		return passkey.Passkey{}, "", err
	}
	handle, err := passkey.HandleOf(tx, owner)
	if err != nil {
		return passkey.Passkey{}, "", err
	}
	count, err := passkey.CheckAssertion(party, ch, handle, k, a)
	switch {
	case errors.Is(err, passkey.ErrCounter):
		return passkey.Passkey{}, whyCounterBack, err
	case err != nil:
		return passkey.Passkey{}, whyDidNotCheck, passkey.ErrRefused
	}
	return k, "", passkey.Used(tx, owner, a.ID, count, now)
}

// mayChange holds while the person may add or remove a passkey on the
// device d, read again in tx: within ten minutes of unlocking it, and
// while it is open.
func (p *devicePages) mayChange(tx *bolt.Tx, h held, now time.Time) (people.Device, error) {
	d, err := p.stillHeld(tx, h)
	if err != nil {
		return people.Device{}, err
	}
	code, err := unlock.Of(tx, d.Person)
	if err != nil {
		return people.Device{}, err
	}
	if unlock.MayAddUntil(code, d.ID, now).IsZero() || h.peer.Unlocked <= now.Unix() {
		return people.Device{}, errAddNotNow
	}
	return d, nil
}

// beginAdd gives the device a challenge for adding a passkey, with the
// person's handle and name, and the IDs of the passkeys they have, which
// the browser will not make again. The person's handle is made the first
// time.
func (p *devicePages) beginAdd(w http.ResponseWriter, r *http.Request) {
	from, known := peer(r)
	if _, ok := object(r); !ok || !known {
		answer(w, http.StatusBadRequest, reply{Say: sayRead})
		return
	}
	h, ok := p.heldAt(w, from)
	if !ok {
		return
	}
	now := p.Now()
	var list []passkey.Passkey
	var handle []byte
	err := p.Store.Update(func(tx *bolt.Tx) error {
		d, err := p.mayChange(tx, h, now)
		if err != nil {
			return err
		}
		owner := passkey.Person(d.Person)
		if list, err = passkey.List(tx, owner); err != nil {
			return err
		}
		if len(list) >= passkey.Max {
			return passkey.ErrFull
		}
		handle, err = passkey.Handle(tx, owner)
		return err
	})
	if !p.changeRefused(w, from, h, err, "beginning to add a passkey") {
		p.ask(w, h, passkey.Adding, passkeyAsk{IDs: encodeIDs(list), Handle: b64.EncodeToString(handle), User: h.person.Name})
	}
}

// changeRefused answers a refused addition or removal and reports whether
// it did; nil is no refusal.
func (p *devicePages) changeRefused(w http.ResponseWriter, from netip.Addr, h held, err error, doing string) bool {
	switch {
	case err == nil:
		return false
	case errors.Is(err, errAddNotNow):
		answer(w, http.StatusConflict, reply{Say: fmt.Sprintf(sayAddLater, nounOf(h.device)), Next: "/"})
	case errors.Is(err, passkey.ErrFull):
		answer(w, http.StatusConflict, reply{Say: sayPasskeysFull})
	case errors.Is(err, passkey.ErrTaken):
		answer(w, http.StatusConflict, reply{Say: sayPasskeyTaken})
	case errors.Is(err, passkey.ErrNotFound):
		answer(w, http.StatusNotFound, reply{Say: sayPasskeyGone, Next: "/"})
	case errors.Is(err, errAddChallenge) || errors.Is(err, errAddRefused):
		answer(w, http.StatusBadRequest, reply{Say: sayPasskeyNew})
	case errors.Is(err, window.ErrNoDevice):
		answer(w, http.StatusForbidden, reply{Say: sayNoOnes})
	default:
		p.Log.Error(doing, "device", from.String(), "why", err.Error())
		answer(w, http.StatusInternalServerError, reply{Say: sayFailed})
	}
	return true
}

// addPasskey keeps a new passkey the browser made on a person's device,
// for a challenge given to this device to add one, within the ten minutes.
// The audit log records it, and a new passkey that does not check, with
// why.
func (p *devicePages) addPasskey(w http.ResponseWriter, r *http.Request) {
	c, name, ok := readCreation(r)
	from, known := peer(r)
	ch, sent := passkey.ClientChallenge(c.ClientData)
	if !ok || !known || !sent {
		answer(w, http.StatusBadRequest, reply{Say: sayRead})
		return
	}
	if !passkey.ValidName(name) {
		answer(w, http.StatusBadRequest, reply{Say: sayPasskeyName, Field: "name"})
		return
	}
	h, ok := p.heldAt(w, from)
	if !ok {
		return
	}
	now := p.Now()
	var refusal error
	err := p.Store.Update(func(tx *bolt.Tx) error {
		d, err := p.mayChange(tx, h, now)
		if err != nil {
			return err
		}
		owner := passkey.Person(d.Person)
		var k passkey.Passkey
		why := ""
		if !p.Passkeys.Take(holderOf(d), passkey.Adding, ch) {
			why, refusal = whyAddChallenge, errAddChallenge
		} else if k, err = passkey.CheckCreation(p.party, ch, c); err != nil {
			why, refusal = whyDidNotCheck, errAddRefused
		}
		if refusal != nil {
			_, err := audit.Append(tx, audit.Record{Time: now.Unix(), Actor: h.person.Name, Device: from, Action: "passkey-add",
				Outcome: audit.Refused, Say: fmt.Sprintf("Borte refused a new passkey for %s on %s: %s.", h.person.Name, window.Named(tx, d), why)})
			return err
		}
		k.Name = name
		if k, err = passkey.Add(tx, owner, k, now); err != nil {
			return err
		}
		_, err = audit.Append(tx, audit.Record{Time: now.Unix(), Actor: h.person.Name, Device: from, Action: "passkey-add", Outcome: audit.Done,
			Say: fmt.Sprintf("%s added a passkey, %s, on %s: %s.", h.person.Name, k.Name, window.Named(tx, d), keptBy(k))})
		return err
	})
	if err == nil {
		err = refusal
	}
	if !p.changeRefused(w, from, h, err, "adding a passkey") {
		answer(w, http.StatusOK, reply{Next: "/"})
	}
}

// removePasskey removes one of the person's passkeys, on a device they
// unlocked within the ten minutes. A window open stays open.
func (p *devicePages) removePasskey(w http.ResponseWriter, r *http.Request) {
	f, ok := read(r, maxJSON, []string{"id"}, nil)
	from, known := peer(r)
	id, sent := decodeField(f.text, "id", 1, passkey.IDMax)
	if !ok || !known || !sent {
		answer(w, http.StatusBadRequest, reply{Say: sayRead})
		return
	}
	h, ok := p.heldAt(w, from)
	if !ok {
		return
	}
	now := p.Now()
	err := p.Store.Update(func(tx *bolt.Tx) error {
		d, err := p.mayChange(tx, h, now)
		if err != nil {
			return err
		}
		k, err := passkey.Remove(tx, passkey.Person(d.Person), id)
		if err != nil {
			return err
		}
		_, err = audit.Append(tx, audit.Record{Time: now.Unix(), Actor: h.person.Name, Device: from, Action: "passkey-remove", Outcome: audit.Done,
			Say: fmt.Sprintf("%s removed their passkey %s, on %s.", h.person.Name, k.Name, window.Named(tx, d))})
		return err
	})
	if !p.changeRefused(w, from, h, err, "removing a passkey") {
		answer(w, http.StatusOK, reply{Next: "/"})
	}
}

// keptBy says where a passkey lives, as the lists say it.
func keptBy(k passkey.Passkey) string {
	if k.Synced {
		return "synced by a password manager"
	}
	return "on one device only"
}

// jsonAnswer sends an answer that is not a reply, such as a challenge.
func jsonAnswer(w http.ResponseWriter, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		answer(w, http.StatusInternalServerError, reply{Say: sayFailed})
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(append(b, '\n'))
}

// nounOf is the word the unlock page uses for a device: "phone", "tablet"
// or "device".
func nounOf(d people.Device) string {
	if kindIcon(d) != "i-phone" {
		return "device"
	}
	if n := strings.ToLower(d.Name); strings.Contains(n, "tablet") || strings.Contains(n, "ipad") {
		return "tablet"
	}
	return "phone"
}
