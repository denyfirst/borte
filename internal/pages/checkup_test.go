package pages

import (
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/denyfirst/borte/internal/netwire"
	"github.com/denyfirst/borte/internal/why"
)

// checks is what root's terminal gets of the gate: each device in one line,
// and how many are left out.
func (l *lab) checks(only netip.Addr, most int) (Checkup, []string) {
	l.t.Helper()
	fresh := l.fresh
	out, err := l.config(name, "").Check(l.t.Context(), only, most)
	if err != nil {
		l.t.Fatal(err)
	}
	if l.fresh != fresh+1 {
		l.t.Errorf("the devices were read anew %d times", l.fresh-fresh)
	}
	var lines []string
	for _, d := range out.Devices {
		s := d.Called + ", " + d.Addr.String() + ": " + d.Say
		if !d.At.IsZero() {
			s += " " + Ago(d.At, l.now)
		}
		if d.Line.More != "" {
			s += "; " + d.Line.More
		}
		lines = append(lines, s)
	}
	return out, lines
}

// TestRootsTerminalSaysTheSameOfEachDevice: the admins' devices come first,
// then those found last; a device nobody holds is on the list with how far it
// gets, for that is what root asks while one is set up.
func TestRootsTerminalSaysTheSameOfEachDevice(t *testing.T) {
	x := newWhyLab(t)
	x.peers[0].Unlocked = 0
	x.now = x.now.Add(time.Minute)
	x.peers[0].Handshake = x.now.Unix() - 30
	x.enrol(append(x.peers, device(22, 0))...)
	x.now = x.now.Add(time.Minute)
	leyla := netwire.PeerInfo{Key: x.inSet[leylaAt], Addr: leylaAt, Admin: true}
	x.enrol(append(x.peers, leyla, device(23, 0))...)
	nobody := x.peers[1]
	x.signs = map[signsOf]why.Signs{
		{x.phone.Addr, x.phone.Key}: {Since: x.now.Add(-time.Hour), Read: x.now, Heard: x.now.Add(-5 * time.Second), Asked: x.now.Add(-time.Minute)},
		{nobody.Addr, nobody.Key}:   {Since: x.now.Add(-time.Hour), Read: x.now, Heard: x.now.Add(-5 * time.Minute)},
	}
	want := []string{
		"Leyla Aliyeva's admin device, " + leylaAt.String() + ": nothing heard, ever",
		"a device, 10.77.0.23: nothing heard, ever; it has no person yet",
		"a device, 10.77.0.22: its tunnel never came on; last heard 5 minutes ago; it has no person yet",
		"Aysel's phone, 10.77.0.21: its tunnel is on; Aysel's code is what is missing",
	}
	out, lines := x.checks(netip.Addr{}, 9)
	if !slices.Equal(lines, want) || out.More != 0 || !out.Reached || !out.Last.Equal(x.now.Add(-5*time.Second)) {
		t.Errorf("%d more, last %v ago:\n%q", out.More, x.now.Sub(out.Last), lines)
	}
	// Those left out are counted, and what reached the gate counts them in.
	if out, lines = x.checks(netip.Addr{}, 2); !slices.Equal(lines, want[:2]) || out.More != 2 || !out.Last.Equal(x.now.Add(-5*time.Second)) {
		t.Errorf("%d more, last %v ago:\n%q", out.More, x.now.Sub(out.Last), lines)
	}
	// One device, and nothing of any other.
	if out, lines = x.checks(nobody.Addr, 9); !slices.Equal(lines, want[2:3]) || out.More != 0 || !out.Last.Equal(x.now.Add(-5*time.Minute)) {
		t.Errorf("one device: %d more, last %v ago:\n%q", out.More, x.now.Sub(out.Last), lines)
	}
	if out, lines = x.checks(leylaAt, 9); !slices.Equal(lines, want[:1]) || out.Reached {
		t.Errorf("one device nothing came from: %+v", out)
	}
	if out, lines = x.checks(netip.MustParseAddr("10.77.0.99"), 9); len(lines) != 0 || out.More != 0 || out.Reached {
		t.Errorf("an address of no device: %+v", out)
	}
}

// TestWhatCameInBeforeBortedBeganCounts: the gate was reached when borte-netd
// counted bytes, though nobody knows when they came, and when Borte kept a
// handshake from before borte-netd began.
func TestWhatCameInBeforeBortedBeganCounts(t *testing.T) {
	x := newWhyLab(t)
	x.signs, x.peers[0].Handshake = nil, 0
	if out, _ := x.checks(netip.Addr{}, 9); !out.Reached || !out.Last.IsZero() {
		t.Errorf("bytes with no time: reached %v, last %v", out.Reached, out.Last)
	}
	x.enrol(device(phoneKey, x.now.Unix()-30))
	x.now = x.now.Add(2 * time.Hour)
	x.enrol(device(phoneKey, 0))
	if out, _ := x.checks(netip.Addr{}, 9); !out.Reached || !out.Last.Equal(x.now.Add(-2*time.Hour-30*time.Second)) {
		t.Errorf("a handshake kept: reached %v, last %v ago", out.Reached, x.now.Sub(out.Last))
	}
}

// TestRootIsToldOfADeviceAtOnce: a device root's terminal has just enrolled is
// on the list before Borte keeps it, an admin's first and under their name, and
// one it has just revoked is not. Asking keeps neither.
func TestRootIsToldOfADeviceAtOnce(t *testing.T) {
	x := newWhyLab(t)
	x.now = x.now.Add(time.Minute)
	kept := len(x.devices())
	x.peers = []netwire.PeerInfo{{Key: x.phone.Key, Addr: leylaAt.Prev()}, {Key: x.inSet[leylaAt], Addr: leylaAt, Admin: true}}
	want := []string{"Leyla Aliyeva's admin device, 10.77.0.10: nothing heard, ever", "a device, 10.77.0.9: nothing heard, ever; it has no person yet"}
	if _, lines := x.checks(netip.Addr{}, 9); !slices.Equal(lines, want) {
		t.Errorf("the list is\n%q", lines)
	}
	if _, lines := x.checks(leylaAt, 9); !slices.Equal(lines, want[:1]) {
		t.Errorf("the one is\n%q", lines)
	}
	if len(x.devices()) != kept {
		t.Error("asking kept a device")
	}
	// Before borted's first read, those Borte keeps are all there is.
	x.peers = nil
	if out, _ := x.checks(netip.Addr{}, 9); len(out.Devices) != kept || out.Devices[0].Addr != x.phone.Addr {
		t.Errorf("before the first read: %+v", out.Devices)
	}
}
