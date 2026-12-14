package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/denyfirst/borte/internal/grants"
	"github.com/denyfirst/borte/internal/netwire"
	"github.com/denyfirst/borte/internal/session"
)

const (
	// adminsWithin bounds one whole read.
	adminsWithin = 20 * time.Second
	// maxPeerPages bounds one read to 65,536 devices.
	maxPeerPages = 8192
	// grantsWithin bounds one sync of the grants after a read.
	grantsWithin = 20 * time.Second
)

// errPeers is a read of the devices that did not reach the last page.
var errPeers = errors.New("borte-netd's pages of devices did not come whole")

// asker is borte-netd's client as the admin-device set uses it.
type asker interface {
	Ask(ctx context.Context, req netwire.Request) (netwire.Reply, error)
}

// adminDevices is the admin-device set as borte-netd last gave it whole,
// each device by its address and public key, less the devices the admin
// pages revoked since. The resolver reads it to answer the pages' name with
// the admin address, the gate's page and root's socket to say which
// admins' devices are in it. It decides nothing else: the firewall decides
// who reaches the admin address.
type adminDevices struct {
	set atomic.Pointer[[]adminDevice] // in address order: read takes only pages that move on
	// all is every device borte-netd held at the last whole read, for the
	// admin pages' sentences about them.
	all atomic.Pointer[[]netwire.PeerInfo]
	// mu orders what changes the set. Each read and each drop takes the
	// next ticket. A read keeps what it read only if no read that began
	// after it kept its own first, and leaves out the devices dropped after
	// it began: borte-netd may have given it them before they went.
	mu      sync.Mutex
	tickets uint64
	kept    uint64    // the ticket of the read the set came from
	dropped []dropped // after the read the set came from began
	// windows are the unlock windows borte-netd took after the read the
	// devices came from began, which a read that began before them does
	// not show.
	noted []noted

	// sessions, if set, are the admin pages' sessions: each whole read
	// ends those whose device is no longer in the set.
	sessions *session.Store
	// seen, if set, runs after each whole read: borted adopts the devices
	// and sends them their grants. mark, if set, is taken before each read
	// begins and handed to seen with what it read.
	seen func(ctx context.Context, peers []netwire.PeerInfo, mark uint64)
	mark func() uint64
}

// has reports whether addr is in the set.
func (a *adminDevices) has(addr netip.Addr) bool {
	set := a.set.Load()
	if set == nil {
		return false
	}
	_, ok := slices.BinarySearchFunc(*set, addr, byAddr)
	return ok
}

// dropped is a device the admin pages revoked, with the ticket it took.
type dropped struct {
	ticket uint64
	device adminDevice
}

// ticket is the next ticket, for a read about to begin or a drop.
func (a *adminDevices) ticket() uint64 {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.tickets++
	return a.tickets
}

// read walks every page of devices and replaces the set only once it has
// the last page, so a read that fails halfway keeps the last whole set.
// Root's socket reads too, after its changes, so two reads can overlap:
// the later one's set is kept.
func (a *adminDevices) read(ctx context.Context, netd asker) (devices, admin int, err error) {
	ctx, cancel := context.WithTimeout(ctx, adminsWithin)
	defer cancel()
	ticket := a.ticket()
	var set []adminDevice
	var all []netwire.PeerInfo
	var after netip.Addr
	for range maxPeerPages {
		reply, err := netd.Ask(ctx, netwire.Request{Verb: netwire.Peers, After: after})
		if err != nil {
			return 0, 0, err
		}
		if reply.Status != netwire.OK {
			return 0, 0, fmt.Errorf("%w: status %d", errPeers, reply.Status)
		}
		for _, p := range reply.Peers {
			// Each page moves on, so the walk ends within the bound.
			if after.IsValid() && p.Addr.Compare(after) <= 0 {
				return 0, 0, errPeers
			}
			after = p.Addr
			all = append(all, p)
			if p.Admin {
				set = append(set, adminDevice{addr: p.Addr, key: p.Key})
			}
		}
		devices += len(reply.Peers)
		if !reply.More {
			if a.take(ticket, set, all) && a.sessions != nil {
				a.sessions.Keep(func(s session.Session) bool { return a.holds(s.Device, s.Key) })
			}
			return devices, len(set), nil
		}
		if len(reply.Peers) == 0 {
			return 0, 0, errPeers
		}
	}
	return 0, 0, errPeers
}

// take makes a whole read that began at ticket the set, unless a read that
// began after it was taken first, and reports whether it did. It leaves out
// the devices dropped after the read began, and forgets those dropped
// before: borte-netd no longer held them when it began.
func (a *adminDevices) take(ticket uint64, set []adminDevice, all []netwire.PeerInfo) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if ticket < a.kept {
		return false
	}
	set = slices.DeleteFunc(set, func(d adminDevice) bool {
		return slices.ContainsFunc(a.dropped, func(x dropped) bool { return x.ticket > ticket && x.device == d })
	})
	a.dropped = slices.DeleteFunc(a.dropped, func(x dropped) bool { return x.ticket < ticket })
	a.noted = slices.DeleteFunc(a.noted, func(x noted) bool { return x.ticket < ticket })
	for _, x := range a.noted {
		all = withWindow(all, x)
	}
	a.set.Store(&set)
	a.all.Store(&all)
	a.kept = ticket
	return true
}

// noted is an unlock window borte-netd took, with the ticket it took: until
// when the device is unlocked, or 0 for a lock.
type noted struct {
	ticket uint64
	device adminDevice
	until  int64
}

// window notes a window borte-netd took for the device at addr with that
// public key at once, not at the next read, so the pages say so: until when
// it is unlocked, or 0 when it was locked. A read that began before it
// keeps it too.
func (a *adminDevices) window(addr netip.Addr, key [32]byte, until int64) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.tickets++
	x := noted{ticket: a.tickets, device: adminDevice{addr: addr, key: key}, until: until}
	a.noted = append(a.noted, x)
	if all := a.all.Load(); all != nil {
		changed := withWindow(slices.Clone(*all), x)
		a.all.Store(&changed)
	}
}

// withWindow puts x's window on its device in all, which it changes in
// place: a device another key now holds at that address is left as it is.
func withWindow(all []netwire.PeerInfo, x noted) []netwire.PeerInfo {
	i, ok := slices.BinarySearchFunc(all, x.device.addr, func(p netwire.PeerInfo, addr netip.Addr) int { return p.Addr.Compare(addr) })
	if ok && all[i].Key == x.device.key {
		all[i].Unlocked = x.until
	}
	return all
}

// drop takes a device the admin pages revoked out of the set at once, not
// at the next read: borte-netd no longer holds it. The gate's page and
// root's socket stop counting it, and the resolver stops giving it the
// admin address. A read that began before the drop leaves it out too.
func (a *adminDevices) drop(addr netip.Addr, key [32]byte) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.tickets++
	gone := adminDevice{addr: addr, key: key}
	a.dropped = append(a.dropped, dropped{ticket: a.tickets, device: gone})
	if set := a.set.Load(); set != nil {
		left := slices.DeleteFunc(slices.Clone(*set), func(d adminDevice) bool { return d == gone })
		a.set.Store(&left)
	}
}

// keep reads the set at start and every interval until ctx ends. It says
// when borte-netd answers and when it stops, not at every read.
func (a *adminDevices) keep(ctx context.Context, netd asker, every time.Duration, log *slog.Logger) {
	answering, said := false, false
	for {
		var mark uint64
		if a.mark != nil {
			mark = a.mark()
		}
		devices, admin, err := a.read(ctx, netd)
		switch {
		case ctx.Err() != nil:
			return
		case err == nil && !answering:
			log.Info("borte-netd answers", "devices", devices, "admin_devices", admin)
		case err != nil && (answering || !said):
			log.Warn("borte-netd does not answer; the resolver keeps the last admin-device set it gave", "why", err.Error())
		}
		answering, said = err == nil, true
		if err == nil && a.seen != nil {
			a.seen(ctx, a.peers(), mark)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(every):
		}
	}
}

// adminDevice is one device in the set.
type adminDevice struct {
	addr netip.Addr
	key  [32]byte
}

func byAddr(d adminDevice, addr netip.Addr) int { return d.addr.Compare(addr) }

// holds reports whether the device at addr with that public key is in the
// set: an address another device took over does not count.
func (a *adminDevices) holds(addr netip.Addr, key [32]byte) bool {
	set := a.set.Load()
	if set == nil {
		return false
	}
	i, ok := slices.BinarySearchFunc(*set, addr, byAddr)
	return ok && (*set)[i].key == key
}

// enrolled reports whether borte-netd held the device at addr with that
// public key at the last whole read, and the admin pages have not revoked
// it since.
func (a *adminDevices) enrolled(addr netip.Addr, key [32]byte) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	d := adminDevice{addr: addr, key: key}
	if slices.ContainsFunc(a.dropped, func(x dropped) bool { return x.device == d }) {
		return false
	}
	all := a.peers()
	i, ok := slices.BinarySearchFunc(all, addr, func(p netwire.PeerInfo, addr netip.Addr) int { return p.Addr.Compare(addr) })
	return ok && all[i].Key == key
}

// peers returns every device borte-netd held at the last whole read, in
// address order; nil before the first.
func (a *adminDevices) peers() []netwire.PeerInfo {
	all := a.all.Load()
	if all == nil {
		return nil
	}
	return *all
}

// keepGrants adopts the devices borte-netd holds and sends each one the
// grants it lacks, given a read that began at mark. A failure is logged,
// and the next read tries again.
func keepGrants(ctx context.Context, s *grants.Syncer, peers []netwire.PeerInfo, mark uint64, log *slog.Logger) {
	if err := s.Adopt(peers, mark); err != nil {
		log.Error("keeping borte-netd's devices", "why", err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(ctx, grantsWithin)
	defer cancel()
	switch waiting, err := s.Sync(ctx); {
	case err != nil:
		log.Warn("borte-netd did not take the grants Borte sent; it tries again", "why", err.Error())
	case waiting > 0:
		log.Warn("borte-netd did not take some grants; Borte tries again", "devices", waiting)
	}
}
