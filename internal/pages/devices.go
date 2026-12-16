package pages

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/admins"
	"github.com/denyfirst/borte/internal/netwire"
	"github.com/denyfirst/borte/internal/people"
	"github.com/denyfirst/borte/internal/session"
	"github.com/denyfirst/borte/internal/window"
)

// onWithin is how recent a device's latest handshake is while it is
// connected: WireGuard shakes hands every two minutes while traffic flows,
// and drops a session after three.
const onWithin = 3 * time.Minute

// deviceRow is a device no one holds yet, in the dialog that assigns it.
type deviceRow struct {
	ID, Addr string
	Sub      string // whose admin device it is, or that the terminal enrolled it
	When     string // connected now, never connected, or last seen
	Ago      string // how long ago it was last seen, which changes with the clock alone
	Admin    bool   // an admin's own device: it opens the admin pages with no person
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

// lastSeen is a device's latest handshake, Unix seconds, or 0 for none:
// what borte-netd reports now, or what Borte kept of an earlier one,
// whichever is later. The kernel's count starts again when borte-netd or
// the host restarts; Borte's own outlives it. Whether the device is
// connected is the kernel's word alone (on).
func lastSeen(d people.Device, p netwire.PeerInfo, live bool) int64 {
	if live {
		return max(d.Seen, p.Handshake)
	}
	return d.Seen
}

// on reports whether a device shook hands within onWithin of now.
func on(p netwire.PeerInfo, now time.Time) bool {
	return p.Handshake > 0 && now.Sub(time.Unix(p.Handshake, 0)) < onWithin
}

// ago says how long ago t was, in the largest whole unit.
func ago(t, now time.Time) string {
	if now.Sub(t) < time.Minute {
		return "just now"
	}
	return span(now.Sub(t)) + " ago"
}

// lately says how long ago t was as a device row shows it, short enough to
// sit beside the state's word: "now", "4 min ago", "3 h ago", "2 days ago".
func lately(t, now time.Time) string {
	d := now.Sub(t)
	switch {
	case d < time.Minute:
		return "now"
	case d < time.Hour:
		return strconv.Itoa(int(d/time.Minute)) + " min ago"
	case d < 24*time.Hour:
		return strconv.Itoa(int(d/time.Hour)) + " h ago"
	}
	return span(d) + " ago"
}

// span says a time of at least a minute in its largest whole unit.
func span(d time.Duration) string {
	unit := func(n int, one string) string {
		if n == 1 {
			return "1 " + one
		}
		return strconv.Itoa(n) + " " + one + "s"
	}
	switch {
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
	// The mark says on or off by its shape too: filled or hollow.
	switch {
	case len(held) == 0:
		return "No device", false
	case len(held) == 1 && n == 1:
		return "1 device, on", true
	case len(held) == 1:
		return "1 device", false
	case n == 0:
		return strconv.Itoa(len(held)) + " devices", false
	}
	return strconv.Itoa(len(held)) + " devices, " + strconv.Itoa(n) + " on", true
}

// unassignedRow says what Borte knows of a device no one holds: whose admin
// device it is, if it is one, and when it was last seen.
func unassignedRow(d people.Device, all []admins.Admin, seen map[[32]byte]netwire.PeerInfo, now time.Time) deviceRow {
	who, admin := "Enrolled in the terminal", false
	for _, ad := range all {
		if ad.Device == d.Addr && ad.DeviceKey == d.Key {
			who, admin = ad.Name+"'s admin device", true
		}
	}
	p, known := seen[d.Key]
	row := deviceRow{ID: d.ID, Addr: d.Addr.String(), Sub: who, When: "never connected", Admin: admin}
	switch last := lastSeen(d, p, known); {
	case known && on(p, now):
		row.When = "connected now"
	case last > 0:
		row.When, row.Ago = "last seen", ago(time.Unix(last, 0), now)
	}
	return row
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

// Sentences of the devices' page and API.
const (
	sayOwnDevice       = "You are signed in from this device, so it cannot revoke itself here. Use another admin device, or root's terminal."
	sayDeviceUntil     = "A device's end must be after now, and within five years."
	sayNothingToUnlock = "This device reaches no place that needs a code, so there is nothing to unlock."
)

// errOwnDevice is a revocation of the device the session is on.
var errOwnDevice = errors.New("the device the session is on")

// adminDevice reports whether d is an admin device: by the admins Borte
// keeps, when whose names its admin, or by borte-netd's admin-device set as
// last read.
func (a *adminPages) adminDevice(tx *bolt.Tx, d people.Device) (whose string, admin bool, err error) {
	all, err := admins.List(tx)
	if err != nil {
		return "", false, err
	}
	for _, ad := range all {
		if ad.Device == d.Addr && ad.DeviceKey == d.Key {
			return ad.Name, true, nil
		}
	}
	for _, p := range a.Peers() {
		if p.Key == d.Key && p.Admin {
			return "", true, nil
		}
	}
	return "", false, nil
}

// label is a device as a sentence names it: its name, or its address while
// no one holds it.
func label(d people.Device) string {
	if d.Assigned() {
		return d.Name
	}
	return d.Addr.String()
}

// called names a device for the audit log: its name, address and whose it
// is, or its address alone while no one holds it; and whose admin device
// it is, if whose names an admin.
func called(tx *bolt.Tx, d people.Device, whose string) string {
	what := "no one's"
	if whose != "" {
		what = whose + "'s admin device"
	}
	if p, err := people.ByID(tx, d.Person); err == nil && d.Assigned() {
		if whose != "" {
			return d.Name + " (" + d.Addr.String() + ", " + p.Name + "'s, " + what + ")"
		}
		return d.Name + " (" + d.Addr.String() + ", " + p.Name + "'s)"
	}
	return d.Addr.String() + " (" + what + ")"
}

// adminFresh holds back a change to an admin device without a fresh code
// (ADR 0007): what names the change.
func adminFresh(in signedIn, what string, now time.Time) error {
	if in.IsFresh(now) {
		return nil
	}
	return &notFresh{say: what + " needs a fresh check. " + lastCode(in.Session, now)}
}

// revokeDevice revokes a device in borte-netd's four steps: out of the
// tunnel, its open connections cut, out of every place, and its address
// held for a day. The page asks before it sends this. An admin device asks for a
// fresh code first, and the device the session is on cannot revoke itself.
func (a *adminPages) revokeDevice(w http.ResponseWriter, r *http.Request, in signedIn) {
	body, ok := object(r, "id")
	if !ok {
		answer(w, http.StatusBadRequest, reply{Say: sayRead})
		return
	}
	var d people.Device
	change := func(tx *bolt.Tx, now time.Time) (string, error) {
		var err error
		if d, err = people.Forget(tx, body["id"]); err != nil {
			return "", err
		}
		if d.Addr == in.Device && d.Key == in.Key {
			return "", errOwnDevice
		}
		whose, admin, err := a.adminDevice(tx, d)
		if err != nil {
			return "", err
		}
		if admin {
			if err := adminFresh(in, "Revoking "+label(d)+", an admin device,", now); err != nil {
				return "", err
			}
		}
		switch {
		case d.Assigned():
			return stop(in.admin.Name + " revoked the device " + called(tx, d, whose)), nil
		case whose != "":
			return in.admin.Name + " removed the device " + called(tx, d, whose) + ".", nil
		}
		return in.admin.Name + " removed the device " + d.Addr.String() + ", which no one held.", nil
	}
	tell := func(ctx context.Context, _ *bolt.Tx) (string, func(), error) {
		reply, err := a.Grants.Netd.Ask(ctx, netwire.Request{Verb: netwire.RemovePeer, Key: d.Key})
		switch {
		case err != nil:
			return "", nil, errNetd
		// Not found: root revoked it, or its end came, meanwhile.
		case reply.Status != netwire.OK && reply.Status != netwire.NotFound:
			return "", nil, errNetdRefused
		}
		return "", nil, nil
	}
	if err := a.keepDevice(in, "device-revoke", change, tell); err != nil {
		a.refusedChange(w, err, "revoking a device")
		return
	}
	// Its sessions end now, and it leaves the admin-device set now, not at
	// the next read of borte-netd's devices.
	a.Sessions.Keep(func(s session.Session) bool { return s.Device != d.Addr || s.Key != d.Key })
	a.Revoked(d.Addr, d.Key)
	answer(w, http.StatusOK, reply{})
}

// lockDevice ends a device's window now: its connections to the places
// that need a code end at once, until its person unlocks it again with a
// code. Locking only narrows what a device reaches, so it never waits for a
// fresh code (ADR 0010). borte-netd locks it before the audit log records
// it, in one transaction.
func (a *adminPages) lockDevice(w http.ResponseWriter, r *http.Request, in signedIn) {
	body, ok := object(r, "id")
	if !ok {
		answer(w, http.StatusBadRequest, reply{Say: sayRead})
		return
	}
	switch err := a.Windows.Lock(r.Context(), body["id"], window.Who{Name: in.admin.Name, From: in.Device}); {
	case err == nil:
		answer(w, http.StatusOK, reply{})
	case errors.Is(err, window.ErrNoDevice):
		answer(w, http.StatusNotFound, reply{Say: sayDeviceGone})
	case errors.Is(err, window.ErrUnreached):
		answer(w, http.StatusServiceUnavailable, reply{Say: sayNetd})
	case errors.Is(err, window.ErrNetd):
		answer(w, http.StatusBadGateway, reply{Say: sayNetdRefused})
	default:
		a.Log.Error("locking a device", "why", err.Error())
		answer(w, http.StatusInternalServerError, reply{Say: sayFailed})
	}
}

// endDevice gives a device its own end, or takes it away. borte-netd
// revokes the device then, whatever its person's end, even while borted is
// down. A later end widens what the device reaches, so keep asks for a
// fresh code then; an admin device always asks.
func (a *adminPages) endDevice(w http.ResponseWriter, r *http.Request, in signedIn) {
	body, ok := object(r, "id", "until")
	if !ok || !validTyped(body["until"]) {
		answer(w, http.StatusBadRequest, reply{Say: sayRead})
		return
	}
	var until int64
	if u := body["until"]; u != "" {
		n, err := strconv.ParseInt(u, 10, 64)
		if err != nil || n <= 0 || strconv.FormatInt(n, 10) != u {
			answer(w, http.StatusBadRequest, reply{Say: sayDeviceUntil, Field: "until"})
			return
		}
		until = n
	}
	var d people.Device
	change := func(tx *bolt.Tx, now time.Time) (string, error) {
		_, after, err := people.SetUntil(tx, body["id"], until, now)
		if err != nil {
			return "", err
		}
		d = after
		whose, admin, err := a.adminDevice(tx, d)
		if err != nil {
			return "", err
		}
		if admin {
			if err := adminFresh(in, "Changing when "+label(d)+", an admin device, ends", now); err != nil {
				return "", err
			}
		}
		if until == 0 {
			return in.admin.Name + " took away the end of the device " + called(tx, d, whose) + ".", nil
		}
		return in.admin.Name + " set the device " + called(tx, d, whose) + " to end at " + clock(time.Unix(until, 0)) + ".", nil
	}
	tell := func(ctx context.Context, _ *bolt.Tx) (string, func(), error) {
		reply, err := a.Grants.Netd.Ask(ctx, netwire.Request{Verb: netwire.SetExpiry, Key: d.Key, Until: until})
		switch {
		case err != nil:
			return "", nil, errNetd
		case reply.Status == netwire.NotFound:
			return "", nil, people.ErrNoDevice
		case reply.Status == netwire.Invalid:
			return "", nil, people.ErrUntil
		case reply.Status != netwire.OK:
			return "", nil, errNetdRefused
		}
		return "", nil, nil
	}
	if err := a.keepDevice(in, "device-end", change, tell); err != nil {
		a.refusedChange(w, err, "changing a device's end")
		return
	}
	answer(w, http.StatusOK, reply{Next: "/devices"})
}
