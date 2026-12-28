package main

import (
	"context"
	"crypto/x509"
	"errors"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/denyfirst/borte/internal/netwire"
	"github.com/denyfirst/borte/internal/pages"
	"github.com/denyfirst/borte/internal/rootwire"
	"github.com/denyfirst/borte/internal/why"
)

// checkedAs is a checker that says out, or err.
type checkedAs struct {
	out  pages.Checkup
	err  error
	only netip.Addr
	most int
}

func (c *checkedAs) Check(_ context.Context, only netip.Addr, most int) (pages.Checkup, error) {
	c.only, c.most = only, most
	return c.out, c.err
}

// TestRootIsToldHowFarDevicesGet: borted hands on what the pages know, with
// when their certificate ends, and changes and records nothing.
func TestRootIsToldHowFarDevicesGet(t *testing.T) {
	r, netd := newRoot(t)
	phone, laptop := netip.MustParseAddr("10.77.0.10"), netip.MustParseAddr("10.77.0.11")
	c := &checkedAs{out: pages.Checkup{More: 3, Reached: true, Last: rootNow, Devices: []pages.Checked{
		{Called: "Leyla's admin device", Addr: phone, Line: why.Line{Say: "last heard", At: rootNow.Add(-time.Hour)}},
		{Called: "Aysel's laptop", Addr: laptop, Line: why.Line{Say: "its tunnel is on", More: "Aysel has no code yet", Calls: true, On: true}},
	}}}
	r.devices, r.leaf = c, func() *x509.Certificate { return nil }
	ask := func(req rootwire.Request) rootwire.Reply {
		t.Helper()
		got := r.handle(t.Context(), req)
		if _, err := rootwire.EncodeReply(req, got); err != nil {
			t.Fatalf("the reply cannot be written: %v", err)
		}
		return got
	}
	req := rootwire.Request{Verb: rootwire.DeviceCheck}
	want := &rootwire.Check{More: 3, Reached: true, Last: rootNow.Unix(), Devices: []rootwire.Checked{
		{Called: "Leyla's admin device", Addr: phone, Say: "last heard", At: rootNow.Unix() - 3600},
		{Called: "Aysel's laptop", Addr: laptop, Say: "its tunnel is on", More: "Aysel has no code yet", Calls: true, On: true},
	}}
	if got := ask(req); !got.OK || !reflect.DeepEqual(got.Check, want) || c.only.IsValid() || c.most != mostChecked {
		t.Errorf("root is told %+v, of %v, %d at most", got.Check, c.only, c.most)
	}

	// One device alone, and the pages' certificate, even one that has ended.
	ends := rootNow.Add(-time.Minute)
	r.leaf = func() *x509.Certificate { return &x509.Certificate{NotAfter: ends} }
	c.out = pages.Checkup{}
	req.Device = laptop
	if got := ask(req); !got.OK || !reflect.DeepEqual(got.Check, &rootwire.Check{CertEnds: ends.Unix()}) || c.only != laptop {
		t.Errorf("root is told %+v, of %v", got.Check, c.only)
	}

	// More devices than a reply has room for are counted, not dropped.
	c.out = pages.Checkup{More: 1, Devices: slices.Repeat([]pages.Checked{{Called: strings.Repeat("a", 200), Addr: phone, Line: why.Line{Say: "nothing heard, ever"}}}, mostChecked)}
	req.Device = netip.Addr{}
	if got := ask(req); !got.OK || len(got.Check.Devices) == 0 || len(got.Check.Devices)+got.Check.More != mostChecked+1 {
		t.Errorf("%d devices and %d more", len(got.Check.Devices), got.Check.More)
	}

	c.err = errors.New("bolt: a page of the store is torn")
	if got := ask(req); got.OK || got.Why != "borted could not read its devices; see: journalctl -u borted" {
		t.Errorf("a store that cannot be read: %+v, %q", got.OK, got.Why)
	}
	if len(r.audit(t)) != 0 || !slices.Equal(netd.changed(), []netwire.Verb{}) {
		t.Errorf("asking changed something: %v", netd.changed())
	}
}
