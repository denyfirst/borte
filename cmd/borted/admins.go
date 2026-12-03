package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"sync/atomic"
	"time"

	"github.com/denyfirst/borte/internal/netwire"
)

const (
	// adminsWithin bounds one whole read.
	adminsWithin = 20 * time.Second
	// maxPeerPages bounds one read to 65,536 devices.
	maxPeerPages = 8192
)

// errPeers is a read of the devices that did not reach the last page.
var errPeers = errors.New("borte-netd's pages of devices did not come whole")

// asker is borte-netd's client as the admin-device set uses it.
type asker interface {
	Ask(ctx context.Context, req netwire.Request) (netwire.Reply, error)
}

// admins is the admin-device set as borte-netd last gave it whole. The
// resolver reads it to answer the pages' name with the admin address. It
// decides nothing else: the firewall decides who reaches the admin
// address.
type admins struct {
	set atomic.Pointer[[]netip.Addr] // in order: read takes only pages that move on
}

// has reports whether addr is in the set.
func (a *admins) has(addr netip.Addr) bool {
	set := a.set.Load()
	if set == nil {
		return false
	}
	_, ok := slices.BinarySearchFunc(*set, addr, netip.Addr.Compare)
	return ok
}

// read walks every page of devices and replaces the set only once it has
// the last page, so a read that fails halfway keeps the last whole set.
func (a *admins) read(ctx context.Context, netd asker) (devices, admin int, err error) {
	ctx, cancel := context.WithTimeout(ctx, adminsWithin)
	defer cancel()
	var set []netip.Addr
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
			if p.Admin {
				set = append(set, p.Addr)
			}
		}
		devices += len(reply.Peers)
		if !reply.More {
			a.set.Store(&set)
			return devices, len(set), nil
		}
		if len(reply.Peers) == 0 {
			return 0, 0, errPeers
		}
	}
	return 0, 0, errPeers
}

// keep reads the set at start and every interval until ctx ends. It says
// when borte-netd answers and when it stops, not at every read.
func (a *admins) keep(ctx context.Context, netd asker, every time.Duration, log *slog.Logger) {
	answering, said := false, false
	for {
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
		select {
		case <-ctx.Done():
			return
		case <-time.After(every):
		}
	}
}
