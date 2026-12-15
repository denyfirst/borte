package pages

// An admin's own passkeys on the gate page ([ADR 0011]): added and removed
// by that admin alone, from their own session, behind a fresh code. Other
// admins see how many they have, and nothing else.
//
// [ADR 0011]: https://github.com/denyfirst/borte/blob/main/docs/adr/0011-passkeys.md

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/audit"
	"github.com/denyfirst/borte/internal/passkey"
)

const (
	sayOwnPasskeysFull = "You have ten passkeys, as many as Borte keeps. Remove one first."
	sayOwnPasskeyGone  = "That passkey is gone already."
	whyOwnChallenge    = "its challenge was not one Borte gave this session to add one, or it had ended"
)

// ownPasskeys are the signed-in admin's own passkeys, as their dialog on
// the gate page shows them.
type ownPasskeys struct {
	Keys    []passkeyRow
	Full    bool   // they have as many as Borte keeps
	Suggest string // a name for a new one
}

// ownOf reads the signed-in admin's own passkeys.
func ownOf(tx *bolt.Tx, in signedIn) (ownPasskeys, error) {
	keys, err := passkey.List(tx, passkey.Admin(in.admin.ID))
	if err != nil {
		return ownPasskeys{}, err
	}
	v := ownPasskeys{Full: len(keys) >= passkey.Max}
	for _, k := range keys {
		v.Keys = append(v.Keys, rowOf(k))
	}
	if n := in.admin.Name + "'s passkey"; passkey.ValidName(n) {
		v.Suggest = n
	}
	return v, nil
}

// ownHolder is who holds an admin's challenges: their session, as its
// admin, the device it is bound to and when it began, so a challenge ends
// with the session that asked for it.
func ownHolder(in signedIn) string {
	return "admin " + in.admin.ID + " at " + in.Device.String() + " since " + strconv.FormatInt(in.Started.UnixNano(), 10)
}

// ownRefused answers a refused addition or removal of an admin's own
// passkey and reports whether it did; nil is no refusal.
func (a *adminPages) ownRefused(w http.ResponseWriter, err error, doing string) bool {
	switch {
	case err == nil:
		return false
	case errors.Is(err, passkey.ErrFull):
		answer(w, http.StatusConflict, reply{Say: sayOwnPasskeysFull})
	case errors.Is(err, passkey.ErrTaken):
		answer(w, http.StatusConflict, reply{Say: sayPasskeyTaken})
	case errors.Is(err, passkey.ErrNotFound):
		answer(w, http.StatusNotFound, reply{Say: sayOwnPasskeyGone})
	case errors.Is(err, errAddChallenge) || errors.Is(err, errAddRefused):
		answer(w, http.StatusBadRequest, reply{Say: sayPasskeyNew})
	default:
		a.Log.Error(doing, "why", err.Error())
		answer(w, http.StatusInternalServerError, reply{Say: sayFailed})
	}
	return true
}

// beginOwnAdd gives an admin a challenge for adding a passkey of their
// own, with their handle and name and the IDs of the passkeys they have,
// which the browser will not make again. It asks for a fresh code.
func (a *adminPages) beginOwnAdd(w http.ResponseWriter, r *http.Request, in signedIn) {
	if _, ok := object(r); !ok {
		answer(w, http.StatusBadRequest, reply{Say: sayRead})
		return
	}
	if !codeFresh(w, in, "Adding a passkey", a.Now()) {
		return
	}
	var list []passkey.Passkey
	var handle []byte
	err := a.Store.Update(func(tx *bolt.Tx) error {
		owner := passkey.Admin(in.admin.ID)
		var err error
		if list, err = passkey.List(tx, owner); err != nil {
			return err
		}
		if len(list) >= passkey.Max {
			return passkey.ErrFull
		}
		handle, err = passkey.Handle(tx, owner)
		return err
	})
	if !a.ownRefused(w, err, "beginning to add an admin's passkey") {
		askPasskey(w, a.Passkeys, a.Log, ownHolder(in), passkey.Adding,
			passkeyAsk{IDs: encodeIDs(list), Handle: b64.EncodeToString(handle), User: in.admin.Name})
	}
}

// addOwn keeps a new passkey an admin's browser made, for a challenge given
// to their session to add one, behind a fresh code. The audit log records
// it, and a new passkey that does not check, with why.
func (a *adminPages) addOwn(w http.ResponseWriter, r *http.Request, in signedIn) {
	c, name, ok := readCreation(r)
	ch, sent := passkey.ClientChallenge(c.ClientData)
	if !ok || !sent {
		answer(w, http.StatusBadRequest, reply{Say: sayRead})
		return
	}
	if !passkey.ValidName(name) {
		answer(w, http.StatusBadRequest, reply{Say: sayPasskeyName, Field: "name"})
		return
	}
	now := a.Now()
	if !codeFresh(w, in, "Adding a passkey", now) {
		return
	}
	var refusal error
	err := a.Store.Update(func(tx *bolt.Tx) error {
		var k passkey.Passkey
		var err error
		why := ""
		if !a.Passkeys.Take(ownHolder(in), passkey.Adding, ch) {
			why, refusal = whyOwnChallenge, errAddChallenge
		} else if k, err = passkey.CheckCreation(a.party, ch, c); err != nil {
			why, refusal = whyDidNotCheck, errAddRefused
		}
		if refusal != nil {
			_, err := audit.Append(tx, audit.Record{Time: now.Unix(), Actor: in.admin.Name, Device: in.Device, Action: "passkey-add",
				Outcome: audit.Refused, Say: fmt.Sprintf("Borte refused a new passkey for %s: %s.", in.admin.Name, why)})
			return err
		}
		k.Name = name
		if k, err = passkey.Add(tx, passkey.Admin(in.admin.ID), k, now); err != nil {
			return err
		}
		_, err = audit.Append(tx, audit.Record{Time: now.Unix(), Actor: in.admin.Name, Device: in.Device, Action: "passkey-add", Outcome: audit.Done,
			Say: fmt.Sprintf("%s added a passkey of their own, %s: %s.", in.admin.Name, k.Name, keptBy(k))})
		return err
	})
	if err == nil {
		err = refusal
	}
	if !a.ownRefused(w, err, "adding an admin's passkey") {
		answer(w, http.StatusOK, reply{})
	}
}

// removeOwn removes one of an admin's own passkeys, behind a fresh code,
// since only they may change what signs them in.
func (a *adminPages) removeOwn(w http.ResponseWriter, r *http.Request, in signedIn) {
	body, ok := object(r, "passkey")
	id, named := decodeField(body, "passkey", 1, passkey.IDMax)
	if !ok || !named {
		answer(w, http.StatusBadRequest, reply{Say: sayRead})
		return
	}
	now := a.Now()
	if !codeFresh(w, in, "Removing a passkey", now) {
		return
	}
	err := a.Store.Update(func(tx *bolt.Tx) error {
		k, err := passkey.Remove(tx, passkey.Admin(in.admin.ID), id)
		if err != nil {
			return err
		}
		_, err = audit.Append(tx, audit.Record{Time: now.Unix(), Actor: in.admin.Name, Device: in.Device, Action: "passkey-remove", Outcome: audit.Done,
			Say: fmt.Sprintf("%s removed their passkey %s.", in.admin.Name, k.Name)})
		return err
	})
	if !a.ownRefused(w, err, "removing an admin's passkey") {
		answer(w, http.StatusOK, reply{})
	}
}
