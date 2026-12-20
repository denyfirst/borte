package people

import (
	"bytes"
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
// each of 256 places, each with 64 port ranges, is under 220 KiB, and a web
// place takes far less.
const maxSent = 256 << 10

// ErrPorts is a change after which one device would reach more port ranges
// on one network than borte-netd takes in one grant: more than 64 always
// open, or more than 64 that need a code.
var ErrPorts = errors.New("together, the places one device would reach open more than 64 ports or ranges on one network")

// ErrSentRecord is a damaged record of what borte-netd took.
var ErrSentRecord = errors.New("a record of what borte-netd took is damaged")

// Grant is what one device may reach on one network for one protocol,
// always or only while unlocked: the whole port list, as borte-netd takes
// it, and when it ends. A device may hold one of each kind on a network.
type Grant struct {
	Where       places.Where
	Until       int64 // Unix seconds; 0 for no end
	NeedsUnlock bool  // reachable only while the device is unlocked
}

// Same reports whether two grants are one: borte-netd holds nothing to
// change between them.
func (g Grant) Same(o Grant) bool {
	return g.Where.Same(o.Where) && g.Until == o.Until && g.NeedsUnlock == o.NeedsUnlock
}

// WebGrant is one web place borte-proxy may open for a device, while the
// device is unlocked, and when that ends. The device never reaches the
// place's app itself.
type WebGrant struct {
	Place string // its ID
	Until int64  // Unix seconds; 0 for no end
}

// Holding is what borte-netd holds, or should hold, for one device: what it
// may reach itself, and the web places borte-proxy may open for it, by ID.
type Holding struct {
	Grants []Grant
	Web    []WebGrant
}

// Empty reports whether h holds nothing.
func (h Holding) Empty() bool { return len(h.Grants)+len(h.Web) == 0 }

// compareWeb orders a device's web places by their IDs.
func compareWeb(a, b WebGrant) int { return cmp.Compare(a.Place, b.Place) }

// compareGrants orders a device's grants as borte-netd keys them: by
// protocol, then network, the open one before the one that needs a code.
func compareGrants(a, b Grant) int {
	return cmp.Or(cmp.Compare(a.Where.Proto, b.Where.Proto), a.Where.Network.Addr().Compare(b.Where.Network.Addr()),
		cmp.Compare(a.Where.Network.Bits(), b.Where.Network.Bits()), cmp.Compare(b2i(a.NeedsUnlock), b2i(b.NeedsUnlock)))
}

// b2i orders false before true.
func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

// everything is what Reach and Scopes read, each by ID.
type everything struct {
	devices []Device
	people  map[string]Person
	groups  map[string]Group
	places  map[string]places.Place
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
	e.people, e.groups, e.places = make(map[string]Person, len(all)), make(map[string]Group, len(gs)), make(map[string]places.Place, len(ps))
	for _, p := range all {
		e.people[p.ID] = p
	}
	for _, p := range ps {
		e.places[p.ID] = p
	}
	for _, g := range gs {
		// borte-netd opens a web place only inside an unlock window, so a
		// group that keeps one always open is none this package writes.
		if slices.ContainsFunc(g.AlwaysOpen, func(id string) bool { return e.places[id].Web != nil }) {
			return e, ErrRecord
		}
		e.groups[g.ID] = g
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

// opened returns the places a person's groups open, by ID, sorted, each
// once, and those of them some group of theirs keeps always open: groups add
// up, so a place one group keeps open is open for the person (ADR 0010).
func (e everything) opened(p Person) (places, open []string) {
	for _, g := range p.Groups {
		places = append(places, e.groups[g].Places...)
		open = append(open, e.groups[g].AlwaysOpen...)
	}
	slices.Sort(places)
	slices.Sort(open)
	return slices.Compact(places), slices.Compact(open)
}

// window is a person's window for the places in reach that need a code: the
// shortest among their groups that give them one of those places, or 0 when
// none does (ADR 0010).
func (e everything) window(p Person, reach, open []string) time.Duration {
	var w time.Duration
	for _, id := range p.Groups {
		g := e.groups[id]
		if slices.ContainsFunc(g.Places, func(place string) bool {
			return contains(reach, place) && !contains(open, place)
		}) && (w == 0 || g.Window < w) {
			w = g.Window
		}
	}
	return w
}

// contains reports whether a sorted list holds id.
func contains(sorted []string, id string) bool {
	_, ok := slices.BinarySearch(sorted, id)
	return ok
}

// Reach returns what each device may reach, by device ID, with every
// device present: the places its person's groups open, until the person's
// access or the device's own end, whichever comes first. The places the
// device connects to itself are joined by protocol, network and whether
// they need a code into one whole port list each. A place some group of the
// person keeps always open is open; the rest need a code. A port both open
// and behind a code stays in both grants, and the kernel lets it through as
// open. A web place is named by its ID alone: no grant gives a device its
// app's address. A place outside the ceiling is left out, as borte-netd
// would refuse it, and so is one devices connect to of the other address
// family. A device not yet assigned, or past either end, reaches nothing.
// It returns ErrPorts rather than a grant borte-netd cannot take.
func Reach(tx *bolt.Tx, c *ceiling.Ceiling, now time.Time) (map[string]Holding, error) {
	e, err := read(tx)
	if err != nil {
		return nil, err
	}
	out := make(map[string]Holding, len(e.devices))
	for _, d := range e.devices {
		out[d.ID] = Holding{}
		p, until, ok := e.holder(d, now)
		if !ok {
			continue
		}
		var h Holding
		type on struct {
			proto       ceiling.Proto
			network     netip.Prefix
			needsUnlock bool
		}
		joined := make(map[on][]ceiling.PortRange)
		in, open := e.opened(p)
		for _, id := range in {
			pl, ok := e.places[id]
			if !ok || !takes(c, d, pl) {
				continue
			}
			if pl.Web != nil {
				h.Web = append(h.Web, WebGrant{Place: id, Until: until})
				continue
			}
			k := on{pl.Where.Proto, pl.Where.Network, !contains(open, id)}
			joined[k] = append(joined[k], pl.Where.Ports...)
		}
		for k, ports := range joined {
			ports = ceiling.MergePorts(ports)
			if len(ports) > places.MaxPorts {
				return nil, ErrPorts
			}
			h.Grants = append(h.Grants, Grant{Where: places.Where{Proto: k.proto, Network: k.network, Ports: ports}, Until: until, NeedsUnlock: k.needsUnlock})
		}
		slices.SortFunc(h.Grants, compareGrants)
		out[d.ID] = h
	}
	return out, nil
}

// takes reports whether borte-netd lets device d have p: the ceiling covers
// it and, where the device connects itself, it is of the device's address
// family. borte-proxy connects to a web place's app, whatever the device's.
func takes(c *ceiling.Ceiling, d Device, p places.Place) bool {
	if p.Web != nil {
		return c.Allows(ceiling.TCP, p.Web.App.At)
	}
	w := p.Where
	return w.Network.Addr().Is4() == d.Addr.Is4() && c.Covers(w.Proto, w.Network, w.Ports)
}

// Scope is what one device reaches, by place: the places its person's
// groups open, by ID and sorted; those of them always open, the rest needing
// a code; the window an unlock opens for those, 0 when there are none; and
// when it all ends (0 for never).
type Scope struct {
	Places []string
	Open   []string
	Window time.Duration
	Until  int64
}

// scope is the scope of a device whose person p reaches the places in,
// until until.
func (e everything) scope(p Person, in []string, until int64) Scope {
	_, open := e.opened(p)
	open = slices.DeleteFunc(open, func(id string) bool { return !contains(in, id) })
	return Scope{Places: in, Open: open, Window: e.window(p, in, open), Until: until}
}

// Reached returns each device's scope as borte-netd lets it through, by
// device ID: only the places Reach names, those borte-netd takes for the
// device. A device that reaches nothing has none. It
// is what the pages say a device reaches, and what an unlock opens; Scopes,
// which counts every place, decides which changes need a fresh code.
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
		all, _ := e.opened(p)
		for _, id := range all {
			if pl, ok := e.places[id]; ok && takes(c, d, pl) {
				in = append(in, id)
			}
		}
		if len(in) > 0 {
			out[d.ID] = e.scope(p, in, until)
		}
	}
	return out, nil
}

// Behind returns the places a person's groups open that need the person's
// code, by ID, sorted: those no group of theirs keeps always open (ADR
// 0010). It counts every place, inside the ceiling or not, and whatever the
// person's end, as the People page says whether they need a code.
func Behind(p Person, groups []Group) []string {
	e := everything{groups: make(map[string]Group, len(groups))}
	for _, g := range groups {
		e.groups[g.ID] = g
	}
	all, open := e.opened(p)
	return slices.DeleteFunc(all, func(id string) bool { return contains(open, id) })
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
			if in, _ := e.opened(p); len(in) > 0 {
				out[d.ID] = e.scope(p, in, until)
			}
		}
	}
	return out, nil
}

// Widened returns, sorted, the devices that reach more after than before: a
// place they did not reach, a place that needed a code and is now always
// open, a longer window, or the same places for longer. These are the
// changes ADR 0007 asks a fresh factor for. Scopes leaves out a device that
// reaches nothing, so one that reached nothing before gains every place.
func Widened(before, after map[string]Scope) []string {
	var out []string
	for id, a := range after {
		b := before[id]
		later := a.Until == 0 && b.Until != 0 || a.Until != 0 && b.Until != 0 && a.Until > b.Until
		gained := func(was []string) func(string) bool {
			return func(p string) bool { return !contains(was, p) }
		}
		if later || b.Window != 0 && a.Window > b.Window || slices.ContainsFunc(a.Places, gained(b.Places)) ||
			slices.ContainsFunc(a.Open, gained(b.Open)) {
			out = append(out, id)
		}
	}
	slices.Sort(out)
	return out
}

type sentRecord struct {
	Grants []sentGrant `json:"grants"`
	Web    []sentWeb   `json:"web,omitempty"` // written only when there is one
}

type sentWeb struct {
	Place string `json:"place"`
	Until int64  `json:"until"`
}

type sentGrant struct {
	Where       string `json:"where"` // as typed: "10.20.0.0/16:22,443"
	Until       int64  `json:"until"`
	NeedsUnlock bool   `json:"needs_unlock,omitempty"` // only while unlocked; written only when true
}

// Sent returns what borte-netd last took for each device, by device ID. A
// device with no record has none.
func Sent(tx *bolt.Tx) (map[string]Holding, error) {
	out := make(map[string]Holding)
	err := tx.Bucket(store.Grants).ForEach(func(k, v []byte) error {
		h, err := decodeSent(k, v)
		if err != nil {
			return err
		}
		if tx.Bucket(store.Devices).Get(k) == nil {
			return ErrSentRecord
		}
		out[string(k)] = h
		return nil
	})
	return out, err
}

// SetSent records what borte-netd now holds for a device. A device Borte no
// longer keeps is left alone: borte-netd dropped all it held with it.
func SetSent(tx *bolt.Tx, device string, h Holding) error {
	if _, err := DeviceByID(tx, device); errors.Is(err, ErrNoDevice) {
		return nil
	} else if err != nil {
		return err
	}
	r := sentRecord{Grants: make([]sentGrant, 0, len(h.Grants))}
	sorted := slices.Clone(h.Grants)
	slices.SortFunc(sorted, compareGrants)
	for i, g := range sorted {
		if i > 0 && compareGrants(sorted[i-1], g) == 0 || g.Until < 0 {
			return ErrInput
		}
		r.Grants = append(r.Grants, sentGrant{Where: g.Where.Typed(), Until: g.Until, NeedsUnlock: g.NeedsUnlock})
	}
	web := slices.Clone(h.Web)
	slices.SortFunc(web, compareWeb)
	for i, g := range web {
		if i > 0 && web[i-1].Place == g.Place || g.Until < 0 || places.Number(g.Place) == 0 {
			return ErrInput
		}
		r.Web = append(r.Web, sentWeb(g))
	}
	v, err := json.Marshal(r)
	if err != nil {
		return err
	}
	return tx.Bucket(store.Grants).Put([]byte(device), v)
}

// decodeSent takes a record only as SetSent wrote it: each grant where a
// place could be, in its one typed form, once per protocol, network and
// kind, in order, and each web place once, by ID, in order. Its bytes are
// those SetSent writes, so a field twice, a null, a false kind or an empty
// list of web places is damage too.
func decodeSent(id, v []byte) (Holding, error) {
	var r sentRecord
	if err := strict(id, v, maxSent, &r); err != nil || r.Grants == nil {
		return Holding{}, ErrSentRecord
	}
	if again, err := json.Marshal(r); err != nil || !bytes.Equal(again, v) {
		return Holding{}, ErrSentRecord
	}
	var h Holding
	for i, s := range r.Grants {
		w, err := places.ParseWhere(s.Where)
		if err != nil || w.Typed() != s.Where || s.Until < 0 {
			return Holding{}, ErrSentRecord
		}
		g := Grant{Where: w, Until: s.Until, NeedsUnlock: s.NeedsUnlock}
		if i > 0 && compareGrants(h.Grants[i-1], g) >= 0 {
			return Holding{}, ErrSentRecord
		}
		h.Grants = append(h.Grants, g)
	}
	for i, s := range r.Web {
		if places.Number(s.Place) == 0 || s.Until < 0 || i > 0 && r.Web[i-1].Place >= s.Place {
			return Holding{}, ErrSentRecord
		}
		h.Web = append(h.Web, WebGrant(s))
	}
	return h, nil
}

// Shares reports whether two grants are held under one protocol, network
// and kind, where borte-netd keeps one grant for a device.
func (g Grant) Shares(o Grant) bool { return compareGrants(g, o) == 0 }

// Shares reports whether two web grants are for one place, for which
// borte-netd keeps one end for a device.
func (g WebGrant) Shares(o WebGrant) bool { return g.Place == o.Place }

// Diff says what borte-netd must do so that a device holding sent holds
// want: what to take back, the grants whose protocol, network and kind want
// no longer names and the web places it no longer names, and what to send,
// new or changed. A grant sent replaces the one it shares a protocol,
// network and kind with, whole, and a web place's end the one before.
func Diff(sent, want Holding) (revoke, grant Holding) {
	for _, s := range sent.Grants {
		if !slices.ContainsFunc(want.Grants, s.Shares) {
			revoke.Grants = append(revoke.Grants, s)
		}
	}
	for _, w := range want.Grants {
		if !slices.ContainsFunc(sent.Grants, w.Same) {
			grant.Grants = append(grant.Grants, w)
		}
	}
	for _, s := range sent.Web {
		if !slices.ContainsFunc(want.Web, s.Shares) {
			revoke.Web = append(revoke.Web, s)
		}
	}
	for _, w := range want.Web {
		if !slices.Contains(sent.Web, w) {
			grant.Web = append(grant.Web, w)
		}
	}
	return revoke, grant
}
