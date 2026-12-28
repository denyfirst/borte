package main

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/denyfirst/borte/internal/netwire"
	"github.com/denyfirst/borte/internal/why"
)

var signsStart = time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)

// after is the time so many seconds after the first read.
func after(sec int) time.Time { return signsStart.Add(time.Duration(sec) * time.Second) }

// counted is the device at 10.77.0.21 as borte-netd counts it.
func counted(received uint64, handshake time.Time) netwire.PeerInfo {
	p := netwire.PeerInfo{Key: [32]byte{21}, Addr: netip.MustParseAddr("10.77.0.21"), Received: received}
	if !handshake.IsZero() {
		p.Handshake = handshake.Unix()
	}
	return p
}

var phone = adminDevice{addr: netip.MustParseAddr("10.77.0.21"), key: [32]byte{21}}

func TestADeviceIsHeardWhenItsBytesMove(t *testing.T) {
	var s signs
	if got := s.get(phone); got != (why.Signs{}) {
		t.Fatalf("something is known before the first read: %+v", got)
	}
	for _, step := range []struct {
		name     string
		at       int
		received uint64
		heard    int // seconds after the first read; -1 for never
	}{
		{"the first read: nobody can say when its bytes came", 0, 5000, -1},
		{"nothing new", 30, 5000, -1},
		{"a keepalive", 60, 5032, 60},
		{"nothing new since", 90, 5032, 60},
		{"borte-netd counts anew, and nothing came yet", 120, 0, 60},
		{"nothing came still", 150, 0, 60},
		{"it calls", 180, 148, 180},
		{"borte-netd counts anew, and it called already", 210, 32, 210},
		{"silent", 240, 32, 210},
	} {
		s.saw([]netwire.PeerInfo{counted(step.received, time.Time{})}, after(step.at-1), after(step.at))
		got := s.get(phone)
		want := time.Time{}
		if step.heard >= 0 {
			want = after(step.heard)
		}
		if got.Heard != want || got.Since != after(0) || got.Read != after(step.at) {
			t.Errorf("%s: %+v", step.name, got)
		}
	}
	// A device first held after the first read is new: its bytes are new too.
	other := counted(148, time.Time{})
	other.Addr, other.Key = netip.MustParseAddr("10.77.0.22"), [32]byte{22}
	s.saw([]netwire.PeerInfo{counted(32, time.Time{}), other}, after(269), after(270))
	if got := s.get(adminDevice{addr: other.Addr, key: other.Key}); got.Heard != after(270) {
		t.Errorf("a new device that called: %+v", got)
	}
}

func TestAnAskedNameIsRememberedWhileTheTunnelIsOn(t *testing.T) {
	var s signs
	on := []netwire.PeerInfo{counted(100, after(-10))}
	s.saw(on, after(-1), after(0))
	s.ask(phone, after(5))
	s.saw(on, after(29), after(30))
	if got := s.get(phone).Asked; got != after(5) {
		t.Fatalf("asked %v", got)
	}
	s.ask(phone, after(40))
	if got := s.get(phone).Asked; got != after(40) {
		t.Fatalf("asked again: %v", got)
	}
	// It is off once its handshake is three minutes old as the read begins.
	off := int(why.OnWithin/time.Second) - 10
	s.saw(on, after(off-1), after(off))
	if got := s.get(phone).Asked; got != after(40) {
		t.Fatalf("a second before its tunnel is off: %v", got)
	}
	s.saw(on, after(off), after(off+1))
	if got := s.get(phone).Asked; !got.IsZero() {
		t.Fatalf("its tunnel is off, and it still asked at %v", got)
	}
	// It comes on and asks while a read that saw it off is under way.
	s.ask(phone, after(off+30))
	s.saw(on, after(off+29), after(off+31))
	if got := s.get(phone).Asked; got != after(off+30) {
		t.Fatalf("an answer given during the read is gone: %v", got)
	}
}

func TestNothingIsRememberedOfADeviceThatIsGone(t *testing.T) {
	var s signs
	s.saw([]netwire.PeerInfo{counted(1, after(0))}, after(0), after(0))
	s.saw([]netwire.PeerInfo{counted(2, after(0))}, after(1), after(1))
	s.ask(phone, after(2))
	if got := s.get(phone); got.Heard.IsZero() || got.Asked.IsZero() {
		t.Fatalf("not remembered: %+v", got)
	}
	// Another device takes its address over: it gets nothing of the other's.
	taken := counted(0, after(3))
	taken.Key = [32]byte{99}
	s.saw([]netwire.PeerInfo{taken}, after(3), after(4))
	if len(s.of) != 1 {
		t.Fatalf("%d devices are remembered", len(s.of))
	}
	if got := s.get(adminDevice{addr: taken.Addr, key: taken.Key}); !got.Heard.IsZero() || !got.Asked.IsZero() {
		t.Fatalf("the new device at its address has %+v", got)
	}
	if got := s.get(phone); !got.Heard.IsZero() || !got.Asked.IsZero() {
		t.Fatalf("the one that is gone has %+v", got)
	}
}

// Whole reads and the resolver write one memory; a read that fails, and one
// that a later read overtook, write none of it.
func TestTheReadsAndTheResolverFillOneMemory(t *testing.T) {
	now := after(0)
	a := adminDevices{now: func() time.Time { return now }}
	a.asked(phone.addr)
	if got := a.remembered(phone.addr, phone.key); got != (why.Signs{}) {
		t.Fatalf("a device nobody holds is remembered: %+v", got)
	}
	read := func(p netwire.PeerInfo) error {
		_, _, err := a.read(context.Background(), paged([]netwire.PeerInfo{p}, nil))
		return err
	}
	if err := read(counted(10, after(0))); err != nil {
		t.Fatal(err)
	}
	now = after(30)
	a.asked(phone.addr)
	a.asked(netip.MustParseAddr("10.77.0.5"))
	a.asked(netip.MustParseAddr("10.77.0.99"))
	if len(a.signs.of) != 1 {
		t.Fatalf("%d devices are remembered, and borte-netd holds one", len(a.signs.of))
	}
	if err := read(counted(42, after(0))); err != nil {
		t.Fatal(err)
	}
	want := why.Signs{Since: after(0), Read: after(30), Heard: after(30), Asked: after(30)}
	if got := a.remembered(phone.addr, phone.key); got != want || len(a.signs.of) != 1 {
		t.Fatalf("%+v, of %d devices", got, len(a.signs.of))
	}
	now = after(60)
	if _, _, err := a.read(context.Background(), askFunc(func(context.Context, netwire.Request) (netwire.Reply, error) {
		return netwire.Reply{}, errors.New("borte-netd went away")
	})); err == nil {
		t.Fatal("a failed read passes")
	}
	if got := a.remembered(phone.addr, phone.key); got != want {
		t.Fatalf("a failed read changed %+v", got)
	}
	// Another device at its address has nothing of it.
	if got := a.remembered(phone.addr, [32]byte{99}); !got.Heard.IsZero() || !got.Asked.IsZero() {
		t.Fatalf("another key at its address: %+v", got)
	}
	early := a.ticket()
	if err := read(counted(42, after(0))); err != nil {
		t.Fatal(err)
	}
	want.Read = after(60)
	now = after(61)
	if a.take(early, after(59), nil, []netwire.PeerInfo{counted(7, after(0))}) || a.signs.get(phone) != want {
		t.Fatalf("an overtaken read changed %+v", a.signs.get(phone))
	}
	// A device the pages enrolled may ask before borte-netd's next answer.
	a.add(netip.MustParseAddr("10.77.0.22"), [32]byte{22})
	a.asked(netip.MustParseAddr("10.77.0.22"))
	if got := a.signs.get(adminDevice{addr: netip.MustParseAddr("10.77.0.22"), key: [32]byte{22}}); got.Asked != after(61) {
		t.Fatalf("a new device's question is lost: %+v", got)
	}
}
