package pages

// A person's code on the People page (ADR 0010): what the Code column and
// the person's code dialog say, ending a wait after wrong codes, resetting a
// code, and locking every device a person holds.

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/audit"
	"github.com/denyfirst/borte/internal/factor"
	"github.com/denyfirst/borte/internal/netwire"
	"github.com/denyfirst/borte/internal/passkey"
	"github.com/denyfirst/borte/internal/people"
	"github.com/denyfirst/borte/internal/unlock"
	"github.com/denyfirst/borte/internal/window"
)

const (
	sayNoWait           = "They can try codes now already."
	sayNothingToReset   = "They have no code, and no setup code waits for them."
	sayHoldsNone        = "They hold no device, so there is nothing to lock."
	sayLockUnreached    = "borte-netd did not answer, so their devices may still be open. Try again in a moment."
	sayLockRefused      = "borte-netd refused to lock their devices, so they may still be open. Root can see why: journalctl -u borte-netd"
	sayResetUnreached   = "Their code is reset, but borte-netd did not answer, so their devices may still be open. Lock them on the Devices page."
	sayResetRefused     = "Their code is reset, but borte-netd refused to lock their devices, so they may still be open. Lock them on the Devices page."
	sayTheirPasskeyGone = "That passkey is gone already."
)

// What a person's code is, as the Code column says it.
const (
	codeSet     = "set"     // they have a code
	codeNone    = "none"    // they need one and have none
	codeWaiting = "waiting" // a setup code, or the key it showed, waits
	codeClosed  = "closed"  // wrong codes closed their unlocking for a while
)

// codeRow is a person's code as the People page says it, and as their code
// dialog does: nothing secret.
type codeRow struct {
	State        string       // codeSet, codeNone, codeWaiting or codeClosed; "" when no place of theirs needs a code and they have none
	Closed       time.Time    // unlocking is closed until then; zero for open
	Wrong        string       // what closed it, as a sentence
	Set          time.Time    // when the code was set up; zero for none
	How          string       // "in person" or "from afar"
	Unlocked     time.Time    // their last unlock; zero for none since
	UnlockedOn   string       // on which device, by name; "" when it is gone
	UnlockedWith string       // with which passkey, by name; "" for the code, or a passkey gone since
	Passkeys     []passkeyRow // their passkeys, as they keep them
	Setup        time.Time    // a setup code may be used until then; zero for none
	Shown        time.Time    // a key a setup code showed waits for its first code until then
	ShownOn      string       // on which device, by name
	Reset        string       // the reset button's words; "" when there is nothing to reset
	Lock         string       // the lock button's words; "" when none of their devices is open
}

// codeOf says a person's code and passkeys. needs is whether some place
// their groups open needs it; held are the devices they hold, seen what
// borte-netd says of each, and keys their passkeys. A passkey used in the
// second of their last unlock made it, since a passkey's use and the unlock
// it makes are kept together.
func codeOf(c unlock.Code, needs bool, held []people.Device, seen map[[32]byte]netwire.PeerInfo, keys []passkey.Passkey, now time.Time) codeRow {
	named := func(id string) string {
		for _, d := range held {
			if d.ID == id {
				return d.Name
			}
		}
		return ""
	}
	var v codeRow
	if c.Wait > now.Unix() {
		v.Closed, v.Wrong = time.Unix(c.Wait, 0), wrongInRow(c.Failures, named(c.WrongOn))
	}
	if c.Set != 0 {
		v.Set, v.How, v.Reset = time.Unix(c.Set, 0), "in person", "Reset code"
		if c.Afar {
			v.How = "from afar"
		}
		if c.Unlocked != 0 {
			v.Unlocked, v.UnlockedOn = time.Unix(c.Unlocked, 0), named(c.UnlockedOn)
			for _, k := range keys {
				if k.Used == c.Unlocked {
					v.UnlockedWith = k.Name
				}
			}
		}
		for _, k := range keys {
			v.Passkeys = append(v.Passkeys, rowOf(k))
		}
	} else {
		if c.SetupUntil > now.Unix() {
			v.Setup, v.Reset = time.Unix(c.SetupUntil, 0), "End setup code"
		}
		if c.ShownOn != "" && c.ShownUntil > now.Unix() {
			v.Shown, v.ShownOn, v.Reset = time.Unix(c.ShownUntil, 0), named(c.ShownOn), "End setup code"
		}
	}
	switch {
	case !v.Closed.IsZero():
		v.State = codeClosed
	case c.Set != 0:
		v.State = codeSet
	case v.Reset != "":
		v.State = codeWaiting
	case needs:
		v.State = codeNone
	}
	open := 0
	for _, d := range held {
		if p, ok := seen[d.Key]; ok && p.Unlocked > now.Unix() {
			open++
		}
	}
	switch {
	case open == 0:
	case len(held) == 1:
		v.Lock = "Lock their device"
	case len(held) == 2:
		v.Lock = "Lock both devices"
	default:
		v.Lock = "Lock all " + strconv.Itoa(len(held)) + " devices"
	}
	return v
}

// wrongInRow says what closed a person's unlocking: "Five wrong codes in a
// row, the last from Phone."
func wrongInRow(n int, device string) string {
	words := []string{"One wrong code", "Two wrong codes", "Three wrong codes", "Four wrong codes", "Five wrong codes",
		"Six wrong codes", "Seven wrong codes", "Eight wrong codes", "Nine wrong codes", "Ten wrong codes"}
	say := strconv.Itoa(n) + " wrong codes"
	if n >= 1 && n <= len(words) {
		say = words[n-1]
	}
	say += " in a row"
	if device != "" {
		say += ", the last from " + device
	}
	return say + "."
}

// errNoWait is a wait to end that has ended already.
var errNoWait = errors.New("no wait to end")

// endWait lets a person try codes again at once, and starts their count of
// wrong codes anew (ADR 0010). A wait is what stands between someone with
// the person's device and guessing their code, so ending one asks for a
// fresh code.
func (a *adminPages) endWait(w http.ResponseWriter, r *http.Request, in signedIn) {
	body, ok := object(r, "id")
	if !ok {
		answer(w, http.StatusBadRequest, reply{Say: sayRead})
		return
	}
	now := a.Now()
	if !in.IsFresh(now) {
		answer(w, http.StatusForbidden, reply{Say: "Letting someone try codes again needs a code from your authenticator app. " + lastCode(in.Session, now), Fresh: true})
		return
	}
	err := a.Store.Update(func(tx *bolt.Tx) error {
		p, err := people.ByID(tx, body["id"])
		if err != nil {
			return err
		}
		before, err := unlock.EndWait(tx, p.ID)
		if err != nil {
			return err
		}
		if before.Wait <= now.Unix() {
			return errNoWait
		}
		_, err = audit.Append(tx, audit.Record{Time: now.Unix(), Actor: in.admin.Name, Device: in.Device, Action: "code-wait", Outcome: audit.Done,
			Say: fmt.Sprintf("%s let %s try codes again, ending a wait until %s.", in.admin.Name, p.Name, clock(time.Unix(before.Wait, 0)))})
		return err
	})
	switch {
	case err == nil:
		answer(w, http.StatusOK, reply{})
	case errors.Is(err, people.ErrNotFound):
		answer(w, http.StatusNotFound, reply{Say: sayPersonGone})
	case errors.Is(err, errNoWait):
		answer(w, http.StatusConflict, reply{Say: sayNoWait})
	default:
		a.Log.Error("ending a wait", "why", err.Error())
		answer(w, http.StatusInternalServerError, reply{Say: sayFailed})
	}
}

// resetCode removes a person's code, or a setup code or the key it showed
// that waits for one, then locks every device they hold, since a window
// open would stay open otherwise (ADR 0010). It only narrows what they
// reach, so it asks for no fresh code; the page asks first.
func (a *adminPages) resetCode(w http.ResponseWriter, r *http.Request, in signedIn) {
	body, ok := object(r, "id")
	if !ok {
		answer(w, http.StatusBadRequest, reply{Say: sayRead})
		return
	}
	now := a.Now()
	err := a.Store.Update(func(tx *bolt.Tx) error {
		p, err := people.ByID(tx, body["id"])
		if err != nil {
			return err
		}
		keys, err := passkey.List(tx, passkey.Person(p.ID))
		if err != nil {
			return err
		}
		before, err := unlock.Reset(tx, p.ID)
		if err != nil {
			return err
		}
		say := in.admin.Name + " reset " + p.Name + "'s code."
		switch {
		case before.Set == 0:
			say = in.admin.Name + " ended " + p.Name + "'s setup code."
		case len(keys) == 1:
			say = in.admin.Name + " reset " + p.Name + "'s code, which removed their passkey " + keys[0].Name + "."
		case len(keys) > 1:
			say = fmt.Sprintf("%s reset %s's code, which removed their %d passkeys.", in.admin.Name, p.Name, len(keys))
		}
		_, err = audit.Append(tx, audit.Record{Time: now.Unix(), Actor: in.admin.Name, Device: in.Device, Action: "code-reset", Outcome: audit.Done, Say: say})
		return err
	})
	switch {
	case errors.Is(err, people.ErrNotFound):
		answer(w, http.StatusNotFound, reply{Say: sayPersonGone})
		return
	case errors.Is(err, unlock.ErrNoCode):
		answer(w, http.StatusConflict, reply{Say: sayNothingToReset})
		return
	case err != nil:
		a.Log.Error("resetting a code", "why", err.Error())
		answer(w, http.StatusInternalServerError, reply{Say: sayFailed})
		return
	}
	switch err := a.Windows.LockPerson(r.Context(), body["id"], window.Who{Name: in.admin.Name, From: in.Device}); {
	case err == nil:
		answer(w, http.StatusOK, reply{})
	case errors.Is(err, window.ErrUnreached):
		answer(w, http.StatusServiceUnavailable, reply{Say: sayResetUnreached})
	default:
		a.Log.Error("locking the devices of a person whose code was reset", "why", err.Error())
		answer(w, http.StatusBadGateway, reply{Say: sayResetRefused})
	}
}

// removePasskey removes one of a person's passkeys: the way to shut out a
// lost phone's (ADR 0011). It only narrows what they reach, so it asks for
// no fresh code; the page asks first, in the passkey's row. A window open
// stays open until it ends or an admin locks it.
func (a *adminPages) removePasskey(w http.ResponseWriter, r *http.Request, in signedIn) {
	body, ok := object(r, "id", "passkey")
	id, named := decodeField(body, "passkey", 1, passkey.IDMax)
	if !ok || !named {
		answer(w, http.StatusBadRequest, reply{Say: sayRead})
		return
	}
	now := a.Now()
	err := a.Store.Update(func(tx *bolt.Tx) error {
		p, err := people.ByID(tx, body["id"])
		if err != nil {
			return err
		}
		k, err := passkey.Remove(tx, passkey.Person(p.ID), id)
		if err != nil {
			return err
		}
		_, err = audit.Append(tx, audit.Record{Time: now.Unix(), Actor: in.admin.Name, Device: in.Device, Action: "passkey-remove", Outcome: audit.Done,
			Say: fmt.Sprintf("%s removed %s's passkey %s.", in.admin.Name, p.Name, k.Name)})
		return err
	})
	switch {
	case err == nil:
		answer(w, http.StatusOK, reply{})
	case errors.Is(err, people.ErrNotFound):
		answer(w, http.StatusNotFound, reply{Say: sayPersonGone})
	case errors.Is(err, passkey.ErrNotFound):
		answer(w, http.StatusNotFound, reply{Say: sayTheirPasskeyGone})
	default:
		a.Log.Error("removing a person's passkey", "why", err.Error())
		answer(w, http.StatusInternalServerError, reply{Say: sayFailed})
	}
}

// lockPerson ends the window of every device a person holds, at once (ADR
// 0010). Locking only narrows what they reach, so it asks for no fresh
// code.
func (a *adminPages) lockPerson(w http.ResponseWriter, r *http.Request, in signedIn) {
	body, ok := object(r, "id")
	if !ok {
		answer(w, http.StatusBadRequest, reply{Say: sayRead})
		return
	}
	var held []people.Device
	err := a.Store.View(func(tx *bolt.Tx) error {
		if _, err := people.ByID(tx, body["id"]); err != nil {
			return err
		}
		var err error
		held, err = people.Held(tx, body["id"])
		return err
	})
	switch {
	case errors.Is(err, people.ErrNotFound):
		answer(w, http.StatusNotFound, reply{Say: sayPersonGone})
		return
	case err != nil:
		a.Log.Error("reading whose devices to lock", "why", err.Error())
		answer(w, http.StatusInternalServerError, reply{Say: sayFailed})
		return
	case len(held) == 0:
		answer(w, http.StatusConflict, reply{Say: sayHoldsNone})
		return
	}
	switch err := a.Windows.LockPerson(r.Context(), body["id"], window.Who{Name: in.admin.Name, From: in.Device}); {
	case err == nil:
		answer(w, http.StatusOK, reply{})
	case errors.Is(err, window.ErrUnreached):
		answer(w, http.StatusServiceUnavailable, reply{Say: sayLockUnreached})
	case errors.Is(err, window.ErrNetd):
		answer(w, http.StatusBadGateway, reply{Say: sayLockRefused})
	default:
		a.Log.Error("locking a person's devices", "why", err.Error())
		answer(w, http.StatusInternalServerError, reply{Say: sayFailed})
	}
}

const (
	sayCodeSet   = "They have a code already. If they lost it, reset it first."
	sayKeyGone   = "The key shown waits no longer. Show a new one."
	sayFirstCode = "That is not the code their app shows now. Check that it scanned this key, and that the phone's clock is right."
)

// keyShown is a key shown in an admin's dialog: its QR code alone, and how
// many seconds it waits for its first code.
type keyShown struct {
	QR   []string `json:"qr"`
	Left int      `json:"left"`
}

// setupMade is a setup code, shown once, and when it stops working.
type setupMade struct {
	Setup string `json:"setup"`
	Until int64  `json:"until"`
}

// codeFresh holds back handing out what sets up a person's code without a
// fresh code: what names the change.
func codeFresh(w http.ResponseWriter, in signedIn, what string, now time.Time) bool {
	if in.IsFresh(now) {
		return true
	}
	answer(w, http.StatusForbidden, reply{Say: what + " needs a code from your authenticator app. " + lastCode(in.Session, now), Fresh: true})
	return false
}

// refusedSetup answers what refused setting up a person's code.
func (a *adminPages) refusedSetup(w http.ResponseWriter, what string, err error) {
	switch {
	case errors.Is(err, people.ErrNotFound):
		answer(w, http.StatusNotFound, reply{Say: sayPersonGone})
	case errors.Is(err, unlock.ErrCodeSet):
		answer(w, http.StatusConflict, reply{Say: sayCodeSet})
	case errors.Is(err, unlock.ErrNoSetup):
		answer(w, http.StatusConflict, reply{Say: sayKeyGone})
	case errors.Is(err, unlock.ErrCode):
		answer(w, http.StatusUnprocessableEntity, reply{Say: sayFirstCode})
	default:
		a.Log.Error(what, "why", err.Error())
		answer(w, http.StatusInternalServerError, reply{Say: sayFailed})
	}
}

// showKey shows a new key for a person with no code, for this admin's
// dialog alone and for two minutes (ADR 0010). It is the one answer of the
// admin pages that carries a person's key, and only as a QR code, so it
// asks for a fresh code. A key shown before ends.
func (a *adminPages) showKey(w http.ResponseWriter, r *http.Request, in signedIn) {
	body, ok := object(r, "id")
	if !ok {
		answer(w, http.StatusBadRequest, reply{Say: sayRead})
		return
	}
	now := a.Now()
	if !codeFresh(w, in, "Showing a key for someone's code", now) {
		return
	}
	var seed factor.Seed
	defer clear(seed[:])
	var name string
	err := a.Store.Update(func(tx *bolt.Tx) error {
		p, err := people.ByID(tx, body["id"])
		if err != nil {
			return err
		}
		name = p.Name
		if seed, err = unlock.ShowInPerson(tx, a.Keys, p.ID, in.admin.ID, now); err != nil {
			return err
		}
		_, err = audit.Append(tx, audit.Record{Time: now.Unix(), Actor: in.admin.Name, Device: in.Device, Action: "code-setup", Outcome: audit.Done,
			Say: in.admin.Name + " showed a key for " + p.Name + "'s code on the admin pages, for two minutes."})
		return err
	})
	if err != nil {
		a.refusedSetup(w, "showing a key", err)
		return
	}
	rows, err := draw(factor.URI(seed, name+"@"+a.Name))
	if err != nil {
		// The key waits, but only this answer could have shown it.
		a.Log.Error("drawing a code key's QR code", "why", err.Error())
		answer(w, http.StatusInternalServerError, reply{Say: sayFailed})
		return
	}
	secretAnswer(w, keyShown{QR: rowsText(rows), Left: int(unlock.InPerson / time.Second)})
}

// finishKey takes the first code from the key shown in this admin's dialog
// and makes the key the person's code. A wrong one changes nothing: the
// person is there, and may try again until the key's two minutes are up.
func (a *adminPages) finishKey(w http.ResponseWriter, r *http.Request, in signedIn) {
	body, ok := object(r, "id", "code")
	if !ok {
		answer(w, http.StatusBadRequest, reply{Say: sayRead})
		return
	}
	if !sixDigits(body["code"]) {
		answer(w, http.StatusBadRequest, reply{Say: sayCode})
		return
	}
	now := a.Now()
	err := a.Store.Update(func(tx *bolt.Tx) error {
		p, err := people.ByID(tx, body["id"])
		if err != nil {
			return err
		}
		if err := unlock.FinishInPerson(tx, a.Keys, p.ID, in.admin.ID, body["code"], now); err != nil {
			return err
		}
		_, err = audit.Append(tx, audit.Record{Time: now.Unix(), Actor: in.admin.Name, Device: in.Device, Action: "code-setup", Outcome: audit.Done,
			Say: in.admin.Name + " set up " + p.Name + "'s code in person."})
		return err
	})
	if err != nil {
		a.refusedSetup(w, "finishing a key shown", err)
		return
	}
	answer(w, http.StatusOK, reply{})
}

// makeSetup makes a setup code for a person with no code, shown once in
// this answer: good once, for a day, and typed on the unlock page from one
// of their own devices (ADR 0010). It asks for a fresh code. A setup code
// or a key shown before ends.
func (a *adminPages) makeSetup(w http.ResponseWriter, r *http.Request, in signedIn) {
	body, ok := object(r, "id")
	if !ok {
		answer(w, http.StatusBadRequest, reply{Say: sayRead})
		return
	}
	now := a.Now()
	if !codeFresh(w, in, "Making a setup code", now) {
		return
	}
	var made factor.Setup
	var until time.Time
	err := a.Store.Update(func(tx *bolt.Tx) error {
		p, err := people.ByID(tx, body["id"])
		if err != nil {
			return err
		}
		if made, until, err = unlock.MakeSetup(tx, a.Keys, p.ID, now); err != nil {
			return err
		}
		_, err = audit.Append(tx, audit.Record{Time: now.Unix(), Actor: in.admin.Name, Device: in.Device, Action: "code-setup", Outcome: audit.Done,
			Say: in.admin.Name + " made a setup code for " + p.Name + ", good once until " + clock(until) + "."})
		return err
	})
	if err != nil {
		a.refusedSetup(w, "making a setup code", err)
		return
	}
	secretAnswer(w, setupMade{Setup: string(made), Until: until.Unix()})
}
