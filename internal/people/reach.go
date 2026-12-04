package people

import (
	"cmp"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/ceiling"
	"github.com/denyfirst/borte/internal/places"
	"github.com/denyfirst/borte/internal/store"
)

// maxSent bounds one device's record of what borte-netd took: a grant for
// each of 256 places, each with 64 port ranges, is under 220 KiB.
const maxSent = 256 << 10

// ErrPorts is a change after which one device would reach more port ranges
// on one network than borte-netd takes in one grant.
var ErrPorts = errors.New("together, the places one device would reach open more than 64 ports or ranges on one network")

// ErrSentRecord is a damaged record of what borte-netd took.
var ErrSentRecord = errors.New("a record of what borte-netd took is damaged")

// Grant is what one device may reach on one network for one protocol: the
// whole port list, as borte-netd takes it, and when it ends.
type Grant struct {
	Where places.Where
	Until int64 // Unix seconds; 0 for no end
}

// Same reports whether two grants are one: borte-netd holds nothing to
// change between them.
func (g Grant) Same(o Grant) bool { return g.Where.Same(o.Where) && g.Until == o.Until }

// compareGrants orders a device's grants as borte-netd keys them: by
// protocol, then network.
func compareGrants(a, b Grant) int {
	return cmp.Or(cmp.Compare(a.Where.Proto, b.Where.Proto), a.Where.Network.Addr().Compare(b.Where.Network.Addr()),
		cmp.Compare(a.Where.Network.Bits(), b.Where.Network.Bits()))
}

// everything is what Reach and Scopes read, each by ID.
type everything struct {
	devices []Device
	people  map[string]Person
	groups  map[string]Group
	places  map[string]places.Where
}

func read(tx *bolt.Tx) (everything, error) {
	var e everything
	var err error
	if e.devices, err = Devices(tx); err != nil {
		return e, err
	}
	all, err := List(tx)
	if err != nil {
		return e, err
	}
	gs, err := ListGroups(tx)
	if err != nil {
		return e, err
	}
	ps, err := places.List(tx)
	if err != nil {
		return e, err
	}
	e.people, e.groups, e.places = make(map[string]Person, len(all)), make(map[string]Group, len(gs)), make(map[string]places.Where, len(ps))
	for _, p := range all {
		e.people[p.ID] = p
	}
	for _, g := range gs {
		e.groups[g.ID] = g
	}
	for _, p := range ps {
		e.places[p.ID] = p.Where
	}
	return e, nil
}

// holder is the person whose reach a device has, and when it ends, if the
// device still reaches anything: no one for a device not yet assigned, or
// whose own end or person's end has passed.
func (e everything) holder(d Device, now time.Time) (p Person, until int64, ok bool) {
	p, ok = e.people[d.Person]
	until = Earliest(p.Until, d.Until)
	if !ok || until != 0 && until <= now.Unix() {
		return Person{}, 0, false
	}
	return p, until, true
}

// Earliest is the earlier of two ends, where 0 is none.
func Earliest(a, b int64) int64 {
	switch {
	case a == 0:
		return b
	case b == 0:
		return a
	}
	return min(a, b)
}

// opened returns the places a person's groups open, by ID, sorted, each once.
func (e everything) opened(p Person) []string {
	var out []string
	for _, g := range p.Groups {
		out = append(out, e.groups[g].Places...)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// Reach returns what each device may reach, by device ID, with every
// device present: the places its person's groups open, joined by protocol
// and network into one whole port list each, until the person's access or
// the device's own end, whichever comes first. A place outside the ceiling,
// or of the other address family, is left out, as borte-netd would refuse
// it. A device not yet assigned, or past either end, reaches nothing. It
// returns ErrPorts rather than a grant borte-netd cannot take.
func Reach(tx *bolt.Tx, c *ceiling.Ceiling, now time.Time) (map[string][]Grant, error) {
	e, err := read(tx)
	if err != nil {
		return nil, err
	}
	out := make(map[string][]Grant, len(e.devices))
	for _, d := range e.devices {
		out[d.ID] = []Grant{}
		p, until, ok := e.holder(d, now)
		if !ok {
			continue
		}
		type on struct {
			proto   ceiling.Proto
			network netip.Prefix
		}
		joined := make(map[on][]ceiling.PortRange)
		for _, id := range e.opened(p) {
			w := e.places[id]
			if !takes(c, d, w) {
				continue
			}
			k := on{w.Proto, w.Network}
			joined[k] = append(joined[k], w.Ports...)
		}
		for k, ports := range joined {
			ports = ceiling.MergePorts(ports)
			if len(ports) > places.MaxPorts {
				return nil, ErrPorts
			}
			out[d.ID] = append(out[d.ID], Grant{Where: places.Where{Proto: k.proto, Network: k.network, Ports: ports}, Until: until})
		}
		slices.SortFunc(out[d.ID], compareGrants)
	}
	return out, nil
}

// takes reports whether borte-netd takes a grant to w for device d: the
// ceiling covers it, and it is of the device's address family.
func takes(c *ceiling.Ceiling, d Device, w places.Where) bool {
	return w.Network.Addr().Is4() == d.Addr.Is4() && c.Covers(w.Proto, w.Network, w.Ports)
}

// Scope is what one device reaches, by place: the places its person's
// groups open, by ID and sorted, and when that ends (0 for never).
type Scope struct {
	Places []string
	Until  int64
}

// Reached returns each device's scope as borte-netd lets it through, by
// device ID: only the places Reach grants, those the ceiling covers and of
// the device's address family. A device that reaches nothing has none. It
// is what the pages say a device reaches; Scopes, which counts every place,
// decides which changes need a fresh code.
func Reached(tx *bolt.Tx, c *ceiling.Ceiling, now time.Time) (map[string]Scope, error) {
	e, err := read(tx)
	if err != nil {
		return nil, err
	}
	out := make(map[string]Scope)
	for _, d := range e.devices {
		p, until, ok := e.holder(d, now)
		if !ok {
			continue
		}
		var in []string
		for _, id := range e.opened(p) {
			if takes(c, d, e.places[id]) {
				in = append(in, id)
			}
		}
		if len(in) > 0 {
			out[d.ID] = Scope{Places: in, Until: until}
		}
	}
	return out, nil
}

// Scopes returns each device's scope, by device ID. A device that reaches
// nothing has none. Unlike Reach it counts every place, inside the ceiling
// or not, so it never misses a widening.
func Scopes(tx *bolt.Tx, now time.Time) (map[string]Scope, error) {
	e, err := read(tx)
	if err != nil {
		return nil, err
	}
	out := make(map[string]Scope)
	for _, d := range e.devices {
		if p, until, ok := e.holder(d, now); ok {
			if opened := e.opened(p); len(opened) > 0 {
				out[d.ID] = Scope{Places: opened, Until: until}
			}
		}
	}
	return out, nil
}

// Widened returns, sorted, the devices that reach more after than before: a
// place they did not reach, or the same places for longer. These are the
// changes ADR 0007 asks a fresh factor for. Scopes leaves out a device that
// reaches nothing, so one that reached nothing before gains every place.
func Widened(before, after map[string]Scope) []string {
	var out []string
	for id, a := range after {
		b := before[id]
		later := a.Until == 0 && b.Until != 0 || a.Until != 0 && b.Until != 0 && a.Until > b.Until
		if later || slices.ContainsFunc(a.Places, func(p string) bool {
			_, had := slices.BinarySearch(b.Places, p)
			return !had
		}) {
			out = append(out, id)
		}
	}
	slices.Sort(out)
	return out
}

type sentRecord struct {
	Grants []sentGrant `json:"grants"`
}

type sentGrant struct {
	Where string `json:"where"` // as typed: "10.20.0.0/16:22,443"
	Until int64  `json:"until"`
}

// Sent returns the grants borte-netd last took for each device, by device
// ID. A device with no record has none.
func Sent(tx *bolt.Tx) (map[string][]Grant, error) {
	out := make(map[string][]Grant)
	err := tx.Bucket(store.Grants).ForEach(func(k, v []byte) error {
		gs, err := decodeSent(k, v)
		if err != nil {
			return err
		}
		if tx.Bucket(store.Devices).Get(k) == nil {
			return ErrSentRecord
		}
		out[string(k)] = gs
		return nil
	})
	return out, err
}

// SetSent records the grants borte-netd now holds for a device. A device
// Borte no longer keeps is left alone: borte-netd dropped its grants with
// it.
func SetSent(tx *bolt.Tx, device string, grants []Grant) error {
	if _, err := DeviceByID(tx, device); errors.Is(err, ErrNoDevice) {
		return nil
	} else if err != nil {
		return err
	}
	r := sentRecord{Grants: make([]sentGrant, 0, len(grants))}
	sorted := slices.Clone(grants)
	slices.SortFunc(sorted, compareGrants)
	for i, g := range sorted {
		if i > 0 && compareGrants(sorted[i-1], g) == 0 || g.Until < 0 {
			return ErrInput
		}
		r.Grants = append(r.Grants, sentGrant{Where: g.Where.Typed(), Until: g.Until})
	}
	v, err := json.Marshal(r)
	if err != nil {
		return err
	}
	return tx.Bucket(store.Grants).Put([]byte(device), v)
}

// decodeSent takes a record only as SetSent wrote it: each grant where a
// place could be, in its one typed form, once per protocol and network, in
// order.
func decodeSent(id, v []byte) ([]Grant, error) {
	var r sentRecord
	if err := strict(id, v, maxSent, &r); err != nil || r.Grants == nil {
		return nil, ErrSentRecord
	}
	out := make([]Grant, 0, len(r.Grants))
	for i, s := range r.Grants {
		w, err := places.ParseWhere(s.Where)
		if err != nil || w.Typed() != s.Where || s.Until < 0 {
			return nil, ErrSentRecord
		}
		g := Grant{Where: w, Until: s.Until}
		if i > 0 && compareGrants(out[i-1], g) >= 0 {
			return nil, ErrSentRecord
		}
		out = append(out, g)
	}
	return out, nil
}

// Shares reports whether two grants are held under one protocol and
// network, where borte-netd keeps one grant for a device.
func (g Grant) Shares(o Grant) bool { return compareGrants(g, o) == 0 }

// Diff says what borte-netd must do so that a device holding sent holds
// want: the grants to take back, whose protocol and network want no longer
// names, and the grants to send, new or changed. A grant sent replaces the
// one it shares a protocol and network with, whole.
func Diff(sent, want []Grant) (revoke, grant []Grant) {
	for _, s := range sent {
		if !slices.ContainsFunc(want, s.Shares) {
			revoke = append(revoke, s)
		}
	}
	for _, w := range want {
		if !slices.ContainsFunc(sent, w.Same) {
			grant = append(grant, w)
		}
	}
	return revoke, grant
}
