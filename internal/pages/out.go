package pages

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/admins"
	"github.com/denyfirst/borte/internal/audit"
	"github.com/denyfirst/borte/internal/netwire"
	"github.com/denyfirst/borte/internal/people"
	"github.com/denyfirst/borte/internal/session"
)

// outView is what the "Everyone out" dialog says before it asks: how many
// devices leave, the admin's own among them.
type outView struct {
	Title, Leave string
}

// outSays words the dialog for the n devices Borte keeps.
func outSays(n int) outView {
	if n < 2 {
		return outView{Title: "Send every device out?", Leave: "Every device leaves at once,"}
	}
	return outView{Title: "Send all " + strconv.Itoa(n) + " devices out?", Leave: "All " + strconv.Itoa(n) + " devices leave at once,"}
}

// everyoneOut is the switch for the day the server's key may have leaked
// (ADR 0007): every device leaves at once, the admin's own too, every admin
// is removed, and the server gets a new key, so every configuration made
// so far stops working. People, groups and places stay. It takes a code
// typed in its own dialog each time, never a fresh factor from before; a
// wrong one counts against the sign-in limit. Every session ends after.
func (a *adminPages) everyoneOut(w http.ResponseWriter, r *http.Request, in signedIn) {
	body, ok := object(r, "code")
	if !ok {
		answer(w, http.StatusBadRequest, reply{Say: sayRead})
		return
	}
	_, at, err := a.prove(in.Device, admins.Confirm, admins.Proof{Code: body["code"]}, "fresh-code", func(ad admins.Admin, _ admins.Attempt) string {
		return ad.Name + " typed a code to send everyone out."
	})
	if err != nil || !at.OK {
		a.refuse(w, at, err, false)
		return
	}
	a.everyoneOutNow(w, in)
}

// everyoneOutNow sends everyone out, once the admin proved it is them in
// the dialog, and ends every session.
func (a *adminPages) everyoneOutNow(w http.ResponseWriter, in signedIn) {
	if err := a.Grants.Devices(func() error { return a.sendOut(in) }); err != nil {
		a.refusedChange(w, err, "sending everyone out")
		return
	}
	// No session outlives the admins it was for. This device is out of
	// the tunnel too, so the answer most likely never reaches it.
	a.Sessions.Keep(func(session.Session) bool { return false })
	http.SetCookie(w, &http.Cookie{Name: SessionCookie, Value: "", Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: -1})
	answer(w, http.StatusOK, reply{Next: "/sign-in"})
}

// sendOut forgets every device and every admin and asks borte-netd for a
// new server key, in one transaction with its audit record: borte-netd
// revokes every device in its four steps first. If borte-netd does not do
// it, nothing in the store changes, and a record says so.
func (a *adminPages) sendOut(in signedIn) error {
	now := a.Now()
	var devices, removed int
	err := a.Store.Update(func(tx *bolt.Tx) error {
		all, err := people.Devices(tx)
		if err != nil {
			return err
		}
		for _, d := range all {
			if _, err := people.Forget(tx, d.ID); err != nil {
				return err
			}
		}
		ads, err := admins.List(tx)
		if err != nil {
			return err
		}
		for _, ad := range ads {
			if err := admins.Remove(tx, ad.ID); err != nil {
				return err
			}
		}
		devices, removed = len(all), len(ads)
		ctx, cancel := context.WithTimeout(context.Background(), netdWithin)
		defer cancel()
		reply, err := a.Grants.Netd.Ask(ctx, netwire.Request{Verb: netwire.RotateServerKey})
		switch {
		case err != nil:
			return errNetd
		case reply.Status != netwire.OK:
			return errNetdRefused
		}
		_, err = audit.Append(tx, audit.Record{Time: now.Unix(), Actor: in.admin.Name, Device: in.Device, Action: "everyone-out", Outcome: audit.Done,
			Say: fmt.Sprintf("%s sent everyone out: every device left, and the server has a new key. Borte forgot %s and %s.",
				in.admin.Name, many(devices, "device", "devices", "no device"), many(removed, "admin", "admins", "no admin"))})
		return err
	})
	if errors.Is(err, errNetd) || errors.Is(err, errNetdRefused) {
		why := "borte-netd did not answer"
		if errors.Is(err, errNetdRefused) {
			why = "borte-netd could not do it"
		}
		a.failedOut(in, now, why)
	}
	return err
}

// failedOut records an "Everyone out" that borte-netd did not do. Borte's
// own records stayed as they were; borte-netd's next read shows what it
// did.
func (a *adminPages) failedOut(in signedIn, now time.Time, why string) {
	err := a.Store.Update(func(tx *bolt.Tx) error {
		_, err := audit.Append(tx, audit.Record{Time: now.Unix(), Actor: in.admin.Name, Device: in.Device, Action: "everyone-out", Outcome: audit.Failed,
			Say: in.admin.Name + " asked to send everyone out, but " + why + ", so Borte kept its records as they were."})
		return err
	})
	if err != nil {
		a.Log.Error("recording an Everyone out that failed", "why", err.Error())
	}
}
