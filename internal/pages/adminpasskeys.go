package pages

// An admin's passkey in use ([ADR 0011]): the Passkey tile on the sign-in
// page, and wherever a code proves it is them: the fresh-code dialog,
// "Unlock again" and "Everyone out". Each takes a
// challenge given to that admin device, or to that session, and one of the
// admin's own passkeys; a refused passkey counts as a wrong code.
//
// [ADR 0011]: https://github.com/denyfirst/borte/blob/main/docs/adr/0011-passkeys.md

import (
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/admins"
	"github.com/denyfirst/borte/internal/audit"
	"github.com/denyfirst/borte/internal/passkey"
	"github.com/denyfirst/borte/internal/session"
)

const (
	sayNoAdminPasskey     = "You have no passkey for these pages. Type your code."
	sayWrongAdminPasskey  = "Borte did not take that passkey. Choose another, or type your code."
	saySignInTriesLeft    = " %d more wrong tries close sign-in for 15 minutes."
	saySignInLastTryLeft  = " One more wrong try closes sign-in for 15 minutes."
	whySignInChallenge    = "its challenge was not one Borte gave this admin device to sign in, or it had ended"
	whySessionChallenge   = "its challenge was not one Borte gave this session, or it had ended"
	sayConfirmedByPasskey = "%s confirmed with their passkey %s."
)

// signInHolder is who holds the challenge for signing in with a passkey:
// the admin, at their admin device's address, before there is a session.
func signInHolder(ad admins.Admin, from netip.Addr) string {
	return "admin " + ad.ID + " signing in at " + from.String()
}

// askUse gives holder a challenge to use one of the admin's passkeys,
// with their IDs, so the browser offers only theirs. While their sign-in
// is closed none is given, and an admin with no passkey is told to type
// their code.
func (a *adminPages) askUse(w http.ResponseWriter, ad admins.Admin, list []passkey.Passkey, holder string) {
	if ad.Wait > a.Now().Unix() {
		a.refuse(w, admins.Attempt{Wait: time.Unix(ad.Wait, 0)}, admins.ErrWait, false)
		return
	}
	if len(list) == 0 {
		answer(w, http.StatusConflict, reply{Say: sayNoAdminPasskey})
		return
	}
	askPasskey(w, a.Passkeys, a.Log, holder, passkey.Using, passkeyAsk{IDs: encodeIDs(list)})
}

// beginSignIn gives the admin device a request is from a challenge to
// sign in with one of its admin's passkeys.
func (a *adminPages) beginSignIn(w http.ResponseWriter, r *http.Request) {
	if !a.sameOrigin(w, r) {
		return
	}
	from, known := peer(r)
	if _, ok := object(r); !ok || !known {
		answer(w, http.StatusBadRequest, reply{Say: sayRead})
		return
	}
	var ad admins.Admin
	var list []passkey.Passkey
	err := a.Store.View(func(tx *bolt.Tx) error {
		var err error
		if ad, err = a.deviceAdmin(tx, from); err != nil {
			return err
		}
		list, err = passkey.List(tx, passkey.Admin(ad.ID))
		return err
	})
	if err != nil {
		a.refuse(w, admins.Attempt{}, err, false)
		return
	}
	a.askUse(w, ad, list, signInHolder(ad, from))
}

// signInByPasskey takes a passkey used on an admin device and opens a
// session with a fresh factor, as the code does, and unlocks the device as
// the code does.
func (a *adminPages) signInByPasskey(w http.ResponseWriter, r *http.Request) {
	if !a.sameOrigin(w, r) {
		return
	}
	as, ok := readAssertion(r)
	from, known := peer(r)
	ch, sent := passkey.ClientChallenge(as.ClientData)
	if !ok || !known || !sent {
		answer(w, http.StatusBadRequest, reply{Say: sayRead})
		return
	}
	ad, k, at, err := a.provePasskey(from, admins.SignIn, func(ad admins.Admin) string { return signInHolder(ad, from) }, whySignInChallenge, as, ch,
		"sign-in", func(ad admins.Admin, k passkey.Passkey) string {
			return fmt.Sprintf("%s signed in with their passkey %s.", ad.Name, k.Name)
		})
	if err != nil || !at.OK {
		a.refusePasskey(w, at, err)
		return
	}
	a.startSession(w, r, ad, from, true, "signing in with their passkey "+k.Name)
}

// beginUse gives the session a challenge to use one of its admin's
// passkeys, where a code would prove it is them.
func (a *adminPages) beginUse(w http.ResponseWriter, r *http.Request, in signedIn) {
	if _, ok := object(r); !ok {
		answer(w, http.StatusBadRequest, reply{Say: sayRead})
		return
	}
	var list []passkey.Passkey
	if err := a.Store.View(func(tx *bolt.Tx) (err error) {
		list, err = passkey.List(tx, passkey.Admin(in.admin.ID))
		return err
	}); err != nil {
		a.Log.Error("reading an admin's passkeys", "why", err.Error())
		answer(w, http.StatusInternalServerError, reply{Say: sayFailed})
		return
	}
	a.askUse(w, in.admin, list, ownHolder(in))
}

// readUse reads a passkey used in a session, and refuses one malformed,
// unread and uncounted.
func readUse(w http.ResponseWriter, r *http.Request) (passkey.Assertion, []byte, bool) {
	as, ok := readAssertion(r)
	ch, sent := passkey.ClientChallenge(as.ClientData)
	if !ok || !sent {
		answer(w, http.StatusBadRequest, reply{Say: sayRead})
		return passkey.Assertion{}, nil, false
	}
	return as, ch, true
}

// proveUse checks a passkey used in a session for a challenge given to it,
// and answers a refusal. done is the audit log's sentence when it is right.
func (a *adminPages) proveUse(w http.ResponseWriter, in signedIn, as passkey.Assertion, ch []byte, done func(admins.Admin, passkey.Passkey) string) (passkey.Passkey, bool) {
	_, k, at, err := a.provePasskey(in.Device, admins.Confirm, func(admins.Admin) string { return ownHolder(in) }, whySessionChallenge, as, ch, "fresh-code", done)
	if err != nil || !at.OK {
		a.refusePasskey(w, at, err)
		return passkey.Passkey{}, false
	}
	return k, true
}

// confirmedWith is the audit log's sentence for a passkey used as a fresh
// code.
func confirmedWith(ad admins.Admin, k passkey.Passkey) string {
	return fmt.Sprintf(sayConfirmedByPasskey, ad.Name, k.Name)
}

// freshByPasskey makes the session fresh for ten minutes with a passkey,
// as a code does.
func (a *adminPages) freshByPasskey(w http.ResponseWriter, r *http.Request, in signedIn) {
	as, ch, ok := readUse(w, r)
	if !ok {
		return
	}
	if _, ok := a.proveUse(w, in, as, ch, confirmedWith); !ok {
		return
	}
	now := a.Now()
	a.Sessions.Refresh(in.token, now)
	answer(w, http.StatusOK, reply{FreshUntil: now.Add(session.FreshFor).Unix()})
}

// unlockAgainByPasskey opens the admin's own device again with a passkey,
// as a code does. A device with nothing to unlock is refused before the
// passkey is checked.
func (a *adminPages) unlockAgainByPasskey(w http.ResponseWriter, r *http.Request, in signedIn) {
	as, ch, ok := readUse(w, r)
	if !ok {
		return
	}
	own, ok := a.ownToUnlock(w, in)
	if !ok {
		return
	}
	k, ok := a.proveUse(w, in, as, ch, confirmedWith)
	if !ok {
		return
	}
	a.openOwn(w, r, in, own, "using their passkey "+k.Name+" on the admin pages")
}

// everyoneOutByPasskey sends everyone out with a passkey used in its own
// dialog, as a code typed there does: never a fresh factor from before.
func (a *adminPages) everyoneOutByPasskey(w http.ResponseWriter, r *http.Request, in signedIn) {
	as, ch, ok := readUse(w, r)
	if !ok {
		return
	}
	if _, ok := a.proveUse(w, in, as, ch, func(ad admins.Admin, k passkey.Passkey) string {
		return fmt.Sprintf("%s used their passkey %s to send everyone out.", ad.Name, k.Name)
	}); !ok {
		return
	}
	a.everyoneOutNow(w, in)
}

// provePasskey checks a passkey the admin of the admin device at from used,
// for a challenge given to holder, in one transaction with its audit
// record: done's sentence when it is right, why when it is refused. While
// their sign-in is closed none is checked and nothing is written.
func (a *adminPages) provePasskey(from netip.Addr, use admins.Use, holder func(admins.Admin) string, notGiven string, as passkey.Assertion, ch []byte,
	action string, done func(admins.Admin, passkey.Passkey) string) (admins.Admin, passkey.Passkey, admins.Attempt, error) {
	now := a.Now()
	var ad admins.Admin
	var k passkey.Passkey
	var at admins.Attempt
	var refused error
	err := a.Store.Update(func(tx *bolt.Tx) error {
		var err error
		if ad, err = a.deviceAdmin(tx, from); err != nil {
			return err
		}
		why := ""
		at, err = admins.ProvePasskey(tx, ad.ID, use, now, func() (err error) {
			k, why, err = checkPasskeyUse(tx, a.Passkeys, a.party, holder(ad), notGiven, passkey.Admin(ad.ID), ch, as, now)
			return err
		})
		if errors.Is(err, admins.ErrWait) {
			refused = err
			return nil
		}
		if err != nil {
			return err
		}
		rec := audit.Record{Time: now.Unix(), Actor: ad.Name, Device: from, Action: action, Outcome: audit.Done}
		if at.OK {
			rec.Say = done(ad, k)
		} else {
			rec.Outcome, rec.Say = audit.Refused, refusedAdminPasskeySaid(ad.Name, why, at)
			if at.Closed {
				rec.Action = signInClosed
			}
		}
		_, err = audit.Append(tx, rec)
		return err
	})
	if err == nil {
		err = refused
	}
	return ad, k, at, err
}

// refusedAdminPasskeySaid is the audit log's sentence for an admin's
// refused passkey, with why in words, and says so when it closed sign-in.
func refusedAdminPasskeySaid(name, why string, at admins.Attempt) string {
	say := fmt.Sprintf("Borte refused a passkey for %s: %s", name, why)
	if at.Closed {
		return fmt.Sprintf("%s. It was the %s wrong try in a row, so their sign-in is closed until %s.", say, ordinal(at.Wrong), clock(at.Wait))
	}
	return say + "."
}

// refusePasskey answers a passkey that was not taken: refused, with how
// many wrong tries are left before sign-in closes, or as a code would be.
func (a *adminPages) refusePasskey(w http.ResponseWriter, at admins.Attempt, err error) {
	if err != nil || at.Closed {
		a.refuse(w, at, err, false)
		return
	}
	say := sayWrongAdminPasskey
	switch left := admins.FreeWrong - at.Wrong; {
	case left == 1:
		say += saySignInLastTryLeft
	case left > 1:
		say += fmt.Sprintf(saySignInTriesLeft, left)
	}
	answer(w, http.StatusUnauthorized, reply{Say: say})
}
