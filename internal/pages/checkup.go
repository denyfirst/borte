package pages

import (
	"cmp"
	"context"
	"encoding/hex"
	"net/netip"
	"slices"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/netwire"
	"github.com/denyfirst/borte/internal/people"
	"github.com/denyfirst/borte/internal/why"
)

// Checkup is what root's terminal says of the devices (ADR 0017): the
// answers of the "Why?" page, in one line each, for the day no page opens.
type Checkup struct {
	Devices []Checked
	More    int // how many devices are left out
	// Reached is that packets from a device came in at some time, and Last
	// when they last did, or zero when that is not known.
	Reached bool
	Last    time.Time
}

// Checked is one device and how far it gets.
type Checked struct {
	Called string // "Aysel's phone", or "a device" while nobody holds it
	Addr   netip.Addr
	why.Line
}

// Check says how far devices get: the admins' first, for they open the pages,
// then those Borte found last, and at most of them. With only, it says how
// far the device at that address gets, and nothing of any other. It changes
// nothing.
func (c AdminConfig) Check(ctx context.Context, only netip.Addr, most int) (Checkup, error) {
	c.Fresh(ctx)
	now := c.Now()
	var out Checkup
	err := c.Store.View(func(tx *bolt.Tx) error {
		held, err := people.Devices(tx)
		if err != nil {
			return err
		}
		held = heldNow(held, c.Peers(), now)
		if only.IsValid() {
			held = slices.DeleteFunc(held, func(d people.Device) bool { return d.Addr != only })
		}
		b, err := c.whyBook(tx, held, now)
		if err != nil {
			return err
		}
		for _, d := range held {
			p, live := b.live[d.Key]
			last := moment(lastSeen(d, p, live))
			if h := c.Signs(d.Addr, d.Key).Heard; h.After(last) {
				last = h
			}
			out.Reached = out.Reached || !last.IsZero() || p.Received > 0
			if last.After(out.Last) {
				out.Last = last
			}
		}
		first := func(d people.Device) int {
			if _, admin := b.admins[d.ID]; admin {
				return 0
			}
			return 1
		}
		slices.SortStableFunc(held, func(x, y people.Device) int { return cmp.Or(first(x)-first(y), cmp.Compare(y.Found, x.Found)) })
		out.More = max(len(held)-most, 0)
		for _, d := range held[:len(held)-out.More] {
			f, owner, err := b.facts(d)
			if err != nil {
				return err
			}
			admin := b.admins[d.ID]
			x := Checked{Called: calledIn(d, owner.Name, admin), Addr: d.Addr, Line: why.LineOf(f)}
			if !d.Assigned() && admin == "" {
				x.Called = "a device"
			}
			out.Devices = append(out.Devices, x)
		}
		return nil
	})
	return out, err
}

// heldNow are the devices borte-netd holds as peers says. Borte keeps a device
// root's terminal enrolled or revoked only at borted's next own read, up to
// half a minute later, and root asks at once. Before borted's first read peers
// is nil, and those kept are all there is to say.
func heldNow(kept []people.Device, peers []netwire.PeerInfo, now time.Time) []people.Device {
	if peers == nil {
		return kept
	}
	type at struct {
		key  [32]byte
		addr netip.Addr
	}
	of := make(map[at]people.Device, len(kept))
	for _, d := range kept {
		of[at{d.Key, d.Addr}] = d
	}
	out := make([]people.Device, 0, len(peers))
	for _, p := range peers {
		d, ok := of[at{p.Key, p.Addr}]
		if !ok {
			d = people.Device{ID: hex.EncodeToString(p.Key[:]), Key: p.Key, Addr: p.Addr, Found: now.Unix(), Until: p.Until}
		}
		out = append(out, d)
	}
	return out
}

// Ago says how long ago t was, in the largest whole unit: "just now",
// "4 minutes ago".
func Ago(t, now time.Time) string { return ago(t, now) }
