package pages

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/admins"
	"github.com/denyfirst/borte/internal/netwire"
	"github.com/denyfirst/borte/internal/people"
)

// onWithin is how recent a device's latest handshake is while it is
// connected: WireGuard shakes hands every two minutes while traffic flows,
// and drops a session after three.
const onWithin = 3 * time.Minute

// deviceRow is a device no one holds yet, in the dialog that assigns it.
type deviceRow struct {
	ID, Addr string
	Sub      string // what Borte knows of it: whose admin device it is, and when it was last seen
}

// seenNow is borte-netd's devices as last read, by key.
func (a *adminPages) seenNow() map[[32]byte]netwire.PeerInfo {
	peers := a.Peers()
	out := make(map[[32]byte]netwire.PeerInfo, len(peers))
	for _, p := range peers {
		out[p.Key] = p
	}
	return out
}

// on reports whether a device shook hands within onWithin of now.
func on(p netwire.PeerInfo, now time.Time) bool {
	return p.Handshake > 0 && now.Sub(time.Unix(p.Handshake, 0)) < onWithin
}

// ago says how long ago t was, in the largest whole unit.
func ago(t, now time.Time) string {
	d := now.Sub(t)
	unit := func(n int, one string) string {
		if n == 1 {
			return "1 " + one + " ago"
		}
		return strconv.Itoa(n) + " " + one + "s ago"
	}
	switch {
	case d < time.Minute:
		return "just now"
	case d < time.Hour:
		return unit(int(d/time.Minute), "minute")
	case d < 24*time.Hour:
		return unit(int(d/time.Hour), "hour")
	}
	return unit(int(d/(24*time.Hour)), "day")
}

// heldSays is a person's devices as their row says them: how many, and how
// many are connected now.
func heldSays(held []people.Device, seen map[[32]byte]netwire.PeerInfo, now time.Time) (say string, lit bool) {
	n := 0
	for _, d := range held {
		if on(seen[d.Key], now) {
			n++
		}
	}
	switch {
	case len(held) == 0:
		return "No device yet", false
	case len(held) == 1 && n == 1:
		return "1 device, on", true
	case len(held) == 1:
		return "1 device, off", false
	case n == 0:
		return strconv.Itoa(len(held)) + " devices, none on", false
	}
	return strconv.Itoa(len(held)) + " devices, " + strconv.Itoa(n) + " on", true
}

// unassignedRow says what Borte knows of a device no one holds: whose admin
// device it is, if it is one, and when it was last seen.
func unassignedRow(d people.Device, all []admins.Admin, seen map[[32]byte]netwire.PeerInfo, now time.Time) deviceRow {
	who := "Enrolled in the terminal"
	for _, ad := range all {
		if ad.Device == d.Addr && ad.DeviceKey == d.Key {
			who = ad.Name + "'s admin device"
		}
	}
	p, known := seen[d.Key]
	when := "never connected"
	switch {
	case known && on(p, now):
		when = "connected now"
	case known && p.Handshake > 0:
		when = "last seen " + ago(time.Unix(p.Handshake, 0), now)
	}
	return deviceRow{ID: d.ID, Addr: d.Addr.String(), Sub: who + " · " + when}
}

// assignDevice gives a device a person and a name. It widens what the
// device reaches when the person reaches anything, so keep asks for a
// fresh code then.
func (a *adminPages) assignDevice(w http.ResponseWriter, r *http.Request, in signedIn) {
	body, ok := object(r, "id", "person", "name")
	if !ok || !validTyped(body["name"]) {
		answer(w, http.StatusBadRequest, reply{Say: sayRead})
		return
	}
	name := strings.TrimSpace(body["name"])
	err := a.keep(in, "device-assign", func(tx *bolt.Tx, _ time.Time) (string, error) {
		before, after, err := people.Assign(tx, body["id"], body["person"], name)
		if err != nil {
			return in.admin.Name + " could not give the device " + before.Addr.String() + " to someone: " + because(err), err
		}
		p, err := people.ByID(tx, after.Person)
		if err != nil {
			return "", err
		}
		return stop(in.admin.Name + " gave the device " + after.Addr.String() + " to " + p.Name + ", as " + after.Name), nil
	})
	if err != nil {
		a.refusedDevice(w, err)
		return
	}
	answer(w, http.StatusOK, reply{Next: "/people"})
}

// refusedDevice answers a device the store did not assign.
func (a *adminPages) refusedDevice(w http.ResponseWriter, err error) {
	switch {
	case refusedReach(w, err):
	case errors.Is(err, people.ErrName):
		answer(w, http.StatusBadRequest, reply{Say: sayDeviceName, Field: "name"})
	case errors.Is(err, people.ErrDeviceTaken):
		answer(w, http.StatusConflict, reply{Say: sayDeviceTaken, Field: "name"})
	case errors.Is(err, people.ErrDeviceHeld):
		answer(w, http.StatusConflict, reply{Say: sayDeviceHeld})
	case errors.Is(err, people.ErrNoPerson):
		answer(w, http.StatusConflict, reply{Say: sayWhoseGone, Field: "person"})
	case errors.Is(err, people.ErrNoDevice):
		answer(w, http.StatusNotFound, reply{Say: sayDeviceGone})
	default:
		a.Log.Error("assigning a device", "why", err.Error())
		answer(w, http.StatusInternalServerError, reply{Say: sayFailed})
	}
}
