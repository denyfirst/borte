package main

import (
	"context"
	"net/netip"

	"github.com/denyfirst/borte/internal/pages"
	"github.com/denyfirst/borte/internal/rootwire"
)

// mostChecked is how many devices at most one answer to root reads the store
// for: more than a reply has room for.
const mostChecked = 200

// checker says how far devices get, as the pages do. It is the admin pages'
// own configuration, so root's terminal and the "Why?" page never differ.
type checker interface {
	Check(ctx context.Context, only netip.Addr, most int) (pages.Checkup, error)
}

// check answers root's question of how far the devices get ([ADR 0017]), or
// the one at req.Device.
//
// [ADR 0017]: https://github.com/denyfirst/borte/blob/main/docs/adr/0017-why-it-does-not-connect.md
func (r *root) check(ctx context.Context, req rootwire.Request) rootwire.Reply {
	known, err := r.devices.Check(ctx, req.Device, mostChecked)
	if err != nil {
		r.log.Error("reading the devices for root", "why", err.Error())
		return refuse("borted could not read its devices; see: journalctl -u borted")
	}
	c := &rootwire.Check{More: known.More, Reached: known.Reached}
	if !known.Last.IsZero() {
		c.Last = known.Last.Unix()
	}
	if leaf := r.leaf(); leaf != nil {
		c.CertEnds = leaf.NotAfter.Unix()
	}
	all := make([]rootwire.Checked, 0, len(known.Devices))
	for _, d := range known.Devices {
		x := rootwire.Checked{Called: d.Called, Addr: d.Addr, Say: d.Say, More: d.Line.More, Calls: d.Calls, On: d.On}
		if !d.At.IsZero() {
			x.At = d.At.Unix()
		}
		all = append(all, x)
	}
	c.Hold(all)
	return rootwire.Reply{OK: true, Check: c}
}
