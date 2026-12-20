// Package grants keeps borte-netd's grants as borted's store says they
// should be. borted is their only writer (ADR 0007): after each change an
// admin makes, and each time borte-netd's devices are read again whole, it
// adopts the devices borte-netd holds and sends each device the grants its
// person's groups make, each with its whole port list and the person's
// end, taking back what no longer applies. It tells borte-netd of a web
// place's app while some device may open the place, and no longer, so
// borte-proxy can connect to no other app. It keeps what borte-netd took, so
// a step that fails is tried again and nothing is sent twice.
package grants

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/admins"
	"github.com/denyfirst/borte/internal/audit"
	"github.com/denyfirst/borte/internal/ceiling"
	"github.com/denyfirst/borte/internal/netwire"
	"github.com/denyfirst/borte/internal/people"
	"github.com/denyfirst/borte/internal/places"
	"github.com/denyfirst/borte/internal/store"
)

// Asker is borte-netd's client.
type Asker interface {
	Ask(ctx context.Context, req netwire.Request) (netwire.Reply, error)
}

// Syncer adopts borte-netd's devices and sends it their grants. One sync
// runs at a time.
type Syncer struct {
	Store   *store.Store
	Ceiling *ceiling.Ceiling // systemd's copy, as the Places page reads it
	Netd    Asker
	Now     func() time.Time
	Log     *slog.Logger

	mu sync.Mutex
	// devices is held while the pages change borte-netd's devices, and
	// while a read is adopted. changed counts the pages' changes, so a
	// read that began before one ended is not adopted: it could undo it.
	devices sync.Mutex
	changed atomic.Uint64
}

// Mark is taken before a read of borte-netd's devices begins, for Adopt.
func (s *Syncer) Mark() uint64 { return s.changed.Load() }

// Devices runs one change the pages make to borte-netd's devices and to
// the store's record of them, one at a time and never while a read is
// adopted. A read marked before it ends is not adopted.
func (s *Syncer) Devices(change func() error) error {
	s.devices.Lock()
	defer s.devices.Unlock()
	defer s.changed.Add(1)
	return change()
}

// Adopt keeps the devices borte-netd holds, given whole by a read that
// began at mark, and records each one found, gone or with another end in
// the audit log, in the same transaction, with each device's latest
// handshake when it is due (people.Saw). A read that began before the
// pages last changed a device is left for the next one.
func (s *Syncer) Adopt(peers []netwire.PeerInfo, mark uint64) error {
	s.devices.Lock()
	defer s.devices.Unlock()
	if s.changed.Load() != mark {
		return nil
	}
	seen := make([]people.Seen, 0, len(peers))
	shook := make([]people.Shook, 0, len(peers))
	holds := make(map[people.Seen]bool, len(peers))
	for _, p := range peers {
		seen = append(seen, people.Seen{Key: p.Key, Addr: p.Addr, Until: p.Until})
		shook = append(shook, people.Shook{Key: p.Key, Addr: p.Addr, Handshake: p.Handshake})
		holds[seen[len(seen)-1]] = true
	}
	now := s.Now()
	// Most reads find nothing new, and write nothing.
	same := false
	if err := s.Store.View(func(tx *bolt.Tx) error {
		kept, err := people.Devices(tx)
		same = err == nil && len(kept) == len(seen) && !slices.ContainsFunc(kept, func(d people.Device) bool {
			return !holds[people.Seen{Key: d.Key, Addr: d.Addr, Until: d.Until}]
		}) && !people.SawDue(kept, shook, now)
		return err
	}); err != nil || same {
		return err
	}
	var full bool
	err := s.Store.Update(func(tx *bolt.Tx) error {
		found, gone, moved, err := people.Adopt(tx, seen, now)
		if errors.Is(err, people.ErrDevicesFull) {
			full, err = true, nil
		}
		if err != nil {
			return err
		}
		for _, d := range moved {
			if _, err := audit.Append(tx, audit.Record{Time: now.Unix(), Actor: "Borte", Action: "device-end", Outcome: audit.Done,
				Say: endSay(tx, d)}); err != nil {
				return err
			}
		}
		for _, d := range found {
			if _, err := audit.Append(tx, audit.Record{Time: now.Unix(), Actor: "Borte", Action: "device-found", Outcome: audit.Done,
				Say: foundSay(tx, d)}); err != nil {
				return err
			}
		}
		for _, d := range gone {
			if _, err := audit.Append(tx, audit.Record{Time: now.Unix(), Actor: "Borte", Action: "device-gone", Outcome: audit.Done,
				Say: "The device " + called(tx, d) + " is no longer in borte-netd: root revoked it, or its enrolment ended."}); err != nil {
				return err
			}
		}
		// Each device's latest handshake is kept, so its last contact
		// outlives a restart of borte-netd or of the host.
		_, err = people.Saw(tx, shook, now)
		return err
	})
	if err == nil && full {
		s.Log.Warn("borte-netd holds more devices than Borte keeps; the rest wait", "kept", people.MaxDevices)
	}
	return err
}

// endSay says the end borte-netd holds for a device, which Borte now keeps.
func endSay(tx *bolt.Tx, d people.Device) string {
	if d.Until == 0 {
		return "The device " + called(tx, d) + " has no end of its own in borte-netd, so Borte keeps none."
	}
	return "The device " + called(tx, d) + " ends at " + time.Unix(d.Until, 0).UTC().Format("2 Jan 2006 15:04 UTC") + " in borte-netd, so Borte keeps that end."
}

// foundSay says a device Borte found in borte-netd. An admin's device is
// said to be theirs: it reaches the admin pages from the start.
func foundSay(tx *bolt.Tx, d people.Device) string {
	if name := adminOf(tx, d); name != "" {
		return "Borte found the device " + d.Addr.String() + " (" + name + "'s admin device) in borte-netd. " +
			"It reaches the admin pages, and no place until an admin gives it a person."
	}
	return "Borte found the device " + d.Addr.String() + " in borte-netd. It reaches nothing until an admin gives it a person."
}

// adminOf returns the name of the admin whose admin device d is, by its
// address and key alike, or "" when it is no admin's.
func adminOf(tx *bolt.Tx, d people.Device) string {
	if ad, err := admins.ByDevice(tx, d.Addr); err == nil && ad.DeviceKey == d.Key {
		return ad.Name
	}
	return ""
}

// called names a device for a sentence: its name and whose it is, with its
// address, or its address alone while no one holds it; and whose admin
// device it is, if it is one.
func called(tx *bolt.Tx, d people.Device) string {
	admin := ""
	if name := adminOf(tx, d); name != "" {
		admin = name + "'s admin device"
	}
	if p, err := people.ByID(tx, d.Person); err == nil && d.Assigned() {
		if admin != "" {
			return fmt.Sprintf("%s (%s, %s's, %s)", d.Name, d.Addr, p.Name, admin)
		}
		return fmt.Sprintf("%s (%s, %s's)", d.Name, d.Addr, p.Name)
	}
	if admin != "" {
		return d.Addr.String() + " (" + admin + ")"
	}
	return d.Addr.String() + ", not yet assigned,"
}

// Sync takes back the web places no device may open any more, then sends
// borte-netd what each device's grants lack and takes back what they no
// longer hold, and returns how many devices still wait for borte-netd. It
// records what borte-netd took after each device, whatever happens next. It
// stops at the first request borte-netd does not answer.
func (s *Syncer) Sync(ctx context.Context) (waiting int, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var devices []people.Device
	var want, sent map[string]people.Holding
	web := webPlaces{known: make(map[string]places.Place), asked: make(map[string]netwire.Status)}
	if err := s.Store.View(func(tx *bolt.Tx) error {
		var err error
		if devices, err = people.Devices(tx); err != nil {
			return err
		}
		if want, err = people.Reach(tx, s.Ceiling, s.Now()); err != nil {
			return err
		}
		if sent, err = people.Sent(tx); err != nil {
			return err
		}
		if web.held, err = places.Backends(tx); err != nil {
			return err
		}
		all, err := places.List(tx)
		for _, p := range all {
			if p.Web != nil {
				web.known[p.ID] = p
			}
		}
		return err
	}); err != nil {
		return 0, err
	}
	if err := s.closeWeb(ctx, web, sent, want); err != nil {
		return waitingFor(devices, sent, want), err
	}
	for i, d := range devices {
		revoke, grant := people.Diff(sent[d.ID], want[d.ID])
		if revoke.Empty() && grant.Empty() {
			continue
		}
		held, done, err := s.apply(ctx, d, sent[d.ID], revoke, grant, web)
		if werr := s.Store.Update(func(tx *bolt.Tx) error { return people.SetSent(tx, d.ID, held) }); werr != nil {
			return 0, werr
		}
		if err != nil {
			return len(devices) - i, err
		}
		if !done {
			waiting++
		}
	}
	return waiting, nil
}

// webPlaces are the web places as one sync meets them, by ID.
type webPlaces struct {
	known map[string]places.Place   // those Borte keeps
	held  map[string]netip.AddrPort // the apps borte-netd may hold, when the sync began
	asked map[string]netwire.Status // what borte-netd answered when told of one
}

// closeWeb takes back every web place no device may open any more, with one
// request for each: borte-proxy can no longer connect to its app, and
// borte-netd drops what any device held of it. So it goes from each
// device's record in the same transaction, and from sent: a device given
// the place again later is sent it again.
func (s *Syncer) closeWeb(ctx context.Context, web webPlaces, sent, want map[string]people.Holding) error {
	wanted := make(map[string]bool)
	for _, h := range want {
		for _, g := range h.Web {
			wanted[g.Place] = true
		}
	}
	for _, id := range slices.Sorted(maps.Keys(web.held)) {
		if wanted[id] {
			continue
		}
		reply, err := s.Netd.Ask(ctx, netwire.Request{Verb: netwire.RemoveWebPlace, Place: places.Number(id)})
		if err != nil {
			return err
		}
		// One borte-netd does not hold, as its answer was lost or its ceiling
		// got narrower, is taken back.
		if reply.Status != netwire.OK && reply.Status != netwire.NotFound {
			s.Log.Warn("borte-netd did not take a web place back", "place", id, "status", int(reply.Status))
			continue
		}
		of := func(g people.WebGrant) bool { return g.Place == id }
		if err := s.Store.Update(func(tx *bolt.Tx) error {
			for device, h := range sent {
				if !slices.ContainsFunc(h.Web, of) {
					continue
				}
				h.Web = slices.DeleteFunc(slices.Clone(h.Web), of)
				if err := people.SetSent(tx, device, h); err != nil {
					return err
				}
				sent[device] = h
			}
			return places.ForgetBackend(tx, id)
		}); err != nil {
			return err
		}
	}
	return nil
}

// openWeb tells borte-netd of a web place's app, once a sync, before any
// device is given the place, and returns what it answered. The app is kept
// first: borte-netd may hold it from the moment it is asked.
func (s *Syncer) openWeb(ctx context.Context, web webPlaces, id string) (netwire.Status, error) {
	if status, ok := web.asked[id]; ok {
		return status, nil
	}
	p, ok := web.known[id]
	if !ok {
		return netwire.NotFound, nil // Reach names only places in the same store
	}
	if web.held[id] != p.Web.App.At {
		if err := s.Store.Update(func(tx *bolt.Tx) error { return places.SetBackend(tx, p) }); err != nil {
			return 0, err
		}
	}
	reply, err := s.Netd.Ask(ctx, netwire.Request{Verb: netwire.AddWebPlace, Place: places.Number(id), Backend: p.Web.App.At})
	if err != nil {
		return 0, err
	}
	web.asked[id] = reply.Status
	return reply.Status, nil
}

// apply asks borte-netd for one device's changes, taking back first, and
// returns what it holds after: sent with each step it took. done is false
// when it refused a step, which is tried again at the next sync.
func (s *Syncer) apply(ctx context.Context, d people.Device, sent, revoke, grant people.Holding, web webPlaces) (held people.Holding, done bool, err error) {
	held, done = people.Holding{Grants: slices.Clone(sent.Grants), Web: slices.Clone(sent.Web)}, true
	for _, g := range revoke.Web {
		reply, err := s.Netd.Ask(ctx, netwire.Request{Verb: netwire.RevokeWebPlace, Addr: d.Addr, Place: places.Number(g.Place)})
		if err != nil {
			return held, false, err
		}
		if reply.Status == netwire.OK || reply.Status == netwire.NotFound {
			held.Web = slices.DeleteFunc(held.Web, g.Shares)
			continue
		}
		s.Log.Warn("borte-netd did not take a web place back from a device", "device", d.Addr.String(), "place", g.Place, "status", int(reply.Status))
		done = false
	}
	for _, g := range revoke.Grants {
		reply, err := s.Netd.Ask(ctx, netwire.Request{Verb: netwire.RevokeGrant, Addr: d.Addr, Proto: g.Where.Proto, Network: g.Where.Network,
			NeedsUnlock: g.NeedsUnlock})
		if err != nil {
			return held, false, err
		}
		// A grant borte-netd no longer holds, ended or swept, is taken back.
		if reply.Status == netwire.OK || reply.Status == netwire.NotFound {
			held.Grants = slices.DeleteFunc(held.Grants, g.Shares)
			continue
		}
		s.Log.Warn("borte-netd did not take a grant back", "device", d.Addr.String(), "network", g.Where.Network.String(), "status", int(reply.Status))
		done = false
	}
	for _, g := range grant.Grants {
		reply, err := s.Netd.Ask(ctx, netwire.Request{Verb: netwire.Grant, Addr: d.Addr, Proto: g.Where.Proto, Network: g.Where.Network,
			Ports: g.Where.Ports, Until: g.Until, NeedsUnlock: g.NeedsUnlock})
		if err != nil {
			return held, false, err
		}
		if reply.Status == netwire.OK {
			held.Grants = append(slices.DeleteFunc(held.Grants, g.Shares), g)
			continue
		}
		// NotFound: the device left borte-netd, and the next read drops it.
		// Refused: root narrowed the ceiling without restarting borted.
		s.Log.Warn("borte-netd did not take a grant", "device", d.Addr.String(), "network", g.Where.Network.String(), "status", int(reply.Status))
		done = false
	}
	for _, g := range grant.Web {
		status, err := s.openWeb(ctx, web, g.Place)
		if err != nil {
			return held, false, err
		}
		if status == netwire.OK {
			reply, err := s.Netd.Ask(ctx, netwire.Request{Verb: netwire.GrantWebPlace, Addr: d.Addr, Place: places.Number(g.Place), Until: g.Until})
			if err != nil {
				return held, false, err
			}
			status = reply.Status
		}
		if status == netwire.OK {
			held.Web = append(slices.DeleteFunc(held.Web, g.Shares), g)
			continue
		}
		s.Log.Warn("borte-netd did not give a device a web place", "device", d.Addr.String(), "place", g.Place, "status", int(status))
		done = false
	}
	return held, done, nil
}

// waitingFor counts the devices borte-netd does not hold as want says.
func waitingFor(devices []people.Device, sent, want map[string]people.Holding) int {
	n := 0
	for _, d := range devices {
		if revoke, grant := people.Diff(sent[d.ID], want[d.ID]); !revoke.Empty() || !grant.Empty() {
			n++
		}
	}
	return n
}

// Waiting counts the devices whose grants borte-netd has not taken yet.
func Waiting(tx *bolt.Tx, c *ceiling.Ceiling, now time.Time) (int, error) {
	devices, err := people.Devices(tx)
	if err != nil {
		return 0, err
	}
	want, err := people.Reach(tx, c, now)
	if err != nil {
		return 0, err
	}
	sent, err := people.Sent(tx)
	if err != nil {
		return 0, err
	}
	return waitingFor(devices, sent, want), nil
}
