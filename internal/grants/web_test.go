package grants

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/ceiling"
	bortenetd "github.com/denyfirst/borte/internal/netd"
	"github.com/denyfirst/borte/internal/netwire"
	"github.com/denyfirst/borte/internal/people"
	"github.com/denyfirst/borte/internal/places"
)

// web keeps a web place and returns it.
func (l *lab) web(label, at string) places.Place {
	l.t.Helper()
	app, err := places.ParseApp(at)
	if err != nil {
		l.t.Fatal(err)
	}
	var p places.Place
	l.update(func(tx *bolt.Tx) error {
		p, err = places.AddWeb(tx, l.sync.Ceiling, label, places.Web{Label: label, App: app}, "i-globe", now)
		return err
	})
	return p
}

// opens has the group open these places, the direct ones always, to the
// people in it.
func (l *lab) opens(ids ...string) {
	l.t.Helper()
	var direct []string
	for _, id := range l.places {
		if slices.Contains(ids, id) {
			direct = append(direct, id)
		}
	}
	l.update(func(tx *bolt.Tx) error {
		in, err := people.Members(tx, l.group.ID)
		if err != nil {
			return err
		}
		var members []string
		for _, p := range in {
			members = append(members, p.ID)
		}
		_, _, _, err = people.ChangeGroup(tx, l.group.ID, people.Opening{Window: people.DefaultWindow, Name: "Engineering", Places: ids, AlwaysOpen: direct, People: members})
		return err
	})
}

// backends are the apps Borte says borte-netd may hold.
func (l *lab) backends() map[string]netip.AddrPort {
	l.t.Helper()
	var out map[string]netip.AddrPort
	if err := l.s.View(func(tx *bolt.Tx) error { var err error; out, err = places.Backends(tx); return err }); err != nil {
		l.t.Fatal(err)
	}
	return out
}

// asks fails unless borte-netd was asked exactly this since the last time.
func (l *lab) asks(want ...string) {
	l.t.Helper()
	if got := l.netd.took(); got != strings.Join(want, "\n") {
		l.t.Fatalf("borte-netd was asked\n%s\nnot\n%s", got, strings.Join(want, "\n"))
	}
}

func num(p places.Place) string { return fmt.Sprintf("%08x", places.Number(p.ID)) }

// borte-netd is told of a web place's app before any device is given the
// place and once for all of them, and no grant ever names the app. Once no
// device may open the place, the app goes first, with one request.
func TestSyncOpensAWebPlaceOnlyWhileSomeDeviceMayOpenIt(t *testing.T) {
	l := newLab(t)
	wiki := l.web("wiki", "http://10.20.1.81")
	// No group opens it yet, so borte-netd never hears of it.
	l.give(peer(1), peer(2))
	var leyla people.Person
	phone := l.devices()[1].ID
	l.update(func(tx *bolt.Tx) error {
		var err error
		if leyla, err = people.Add(tx, people.Details{Name: "Leyla", Groups: []string{l.group.ID}}, now); err != nil {
			return err
		}
		_, _, err = people.Assign(tx, phone, leyla.ID, "Phone")
		return err
	})
	l.opens()
	l.syncs(0)
	l.asks()
	l.opens(wiki.ID)
	var waiting int
	if err := l.s.View(func(tx *bolt.Tx) error { var err error; waiting, err = Waiting(tx, l.sync.Ceiling, now); return err }); err != nil || waiting != 2 {
		t.Fatalf("%d waiting: %v", waiting, err)
	}
	l.syncs(0)
	l.asks("web place "+num(wiki)+" at 10.20.1.81:80", "open "+num(wiki)+" to 10.77.0.1 until 0", "open "+num(wiki)+" to 10.77.0.2 until 0")
	if got := l.backends(); len(got) != 1 || got[wiki.ID] != wiki.Web.App.At {
		t.Fatalf("%v", got)
	}
	l.syncs(0)
	l.asks()
	// An end is sent over the old one.
	end := now.Unix() + 3600
	rauf := func(until int64, groups ...string) {
		l.update(func(tx *bolt.Tx) error {
			_, _, err := people.Change(tx, l.rauf.ID, people.Details{Name: "Rauf", Groups: groups, Until: until}, now)
			return err
		})
	}
	rauf(end, l.group.ID)
	l.syncs(0)
	l.asks("web place "+num(wiki)+" at 10.20.1.81:80", fmt.Sprintf("open %s to 10.77.0.1 until %d", num(wiki), end))
	// Leyla leaves the group: the place is taken from her device alone.
	l.update(func(tx *bolt.Tx) error {
		_, _, err := people.Change(tx, leyla.ID, people.Details{Name: "Leyla"}, now)
		return err
	})
	l.syncs(0)
	l.asks("close " + num(wiki) + " to 10.77.0.2")
	// No one may open it any more: the app goes, with the grant.
	rauf(end)
	l.syncs(0)
	l.asks("no web place " + num(wiki))
	if len(l.backends()) != 0 {
		t.Fatalf("%v", l.backends())
	}
	// And opened again, both are sent again.
	rauf(end, l.group.ID)
	l.syncs(0)
	l.asks("web place "+num(wiki)+" at 10.20.1.81:80", fmt.Sprintf("open %s to 10.77.0.1 until %d", num(wiki), end))
	// A place removed is taken back too, though the store no longer has it.
	l.update(func(tx *bolt.Tx) error {
		if _, err := places.Remove(tx, wiki.ID); err != nil {
			return err
		}
		_, err := people.ForgetPlace(tx, wiki.ID)
		return err
	})
	l.syncs(0)
	l.asks("no web place " + num(wiki))
	l.syncs(0)
	l.asks()
}

// A device that leaves takes the record of what it held with it. The app
// borte-netd still lets borte-proxy reach for it is taken back all the same.
func TestSyncTakesBackAnAppWhoseOnlyDeviceLeft(t *testing.T) {
	l := newLab(t)
	wiki := l.web("wiki", "http://10.20.1.81")
	l.give(peer(1))
	l.opens(wiki.ID)
	l.syncs(0)
	l.netd.took()
	if err := l.sync.Adopt(nil, l.sync.Mark()); err != nil {
		t.Fatal(err)
	}
	l.syncs(0)
	l.asks("no web place " + num(wiki))
}

// What borte-netd refuses, or does not answer, is tried again, and an app it
// may hold is never lost sight of: it is kept before borte-netd is asked.
func TestSyncTriesAWebPlaceAgain(t *testing.T) {
	l := newLab(t)
	wiki, docs := l.web("wiki", "http://10.20.1.81"), l.web("docs", "http://10.20.1.82:443")
	l.give(peer(1))
	l.opens(wiki.ID, docs.ID)
	first, second := wiki, docs
	if wiki.ID > docs.ID {
		first, second = docs, wiki
	}
	add := func(p places.Place) string { return "web place " + num(p) + " at " + p.Web.App.At.String() }
	grant := func(p places.Place) string { return "open " + num(p) + " to 10.77.0.1 until 0" }
	gone := errors.New("borte-netd did not answer")

	// Its ceiling is narrower than borted's: the place is given to no device,
	// and the other one still is.
	l.netd.answer = func(r netwire.Request) (netwire.Status, error) {
		if r.Place == places.Number(first.ID) {
			return netwire.Refused, nil
		}
		return netwire.OK, nil
	}
	l.syncs(1)
	l.asks(add(first), add(second), grant(second))
	if !strings.Contains(l.log.String(), "borte-netd did not give a device a web place") {
		t.Fatal(l.log.String())
	}
	// Both apps are taken, but the device is refused a place: it is not said
	// to hold it, and is sent it again, until the place it holds is refused
	// back, when it is still said to hold that.
	l.netd.answer = func(r netwire.Request) (netwire.Status, error) {
		if r.Verb == netwire.GrantWebPlace {
			return netwire.NotFound, nil
		}
		return netwire.OK, nil
	}
	for range 2 {
		l.syncs(1)
		l.asks(add(first), grant(first))
	}
	l.opens(first.ID)
	l.netd.answer = func(r netwire.Request) (netwire.Status, error) {
		if r.Verb == netwire.RemoveWebPlace || r.Verb == netwire.RevokeWebPlace {
			return netwire.Failed, nil
		}
		return netwire.NotFound, nil
	}
	for range 2 {
		l.syncs(1)
		l.asks("no web place "+num(second), "close "+num(second)+" to 10.77.0.1", add(first))
	}
	l.opens(first.ID, second.ID)
	// The app is told of, then borte-netd goes away: the app is kept, and no
	// device is said to hold the place.
	l.netd.answer = func(r netwire.Request) (netwire.Status, error) {
		if r.Verb == netwire.GrantWebPlace {
			return 0, gone
		}
		return netwire.OK, nil
	}
	if waiting, err := l.sync.Sync(context.Background()); !errors.Is(err, gone) || waiting != 1 {
		t.Fatalf("%d waiting: %v", waiting, err)
	}
	l.asks(add(first))
	if len(l.backends()) != 2 {
		t.Fatalf("%v", l.backends())
	}
	// No one may open either now. borte-netd takes neither back, then one,
	// then answers nothing, then no longer holds the other.
	l.opens()
	l.netd.answer = func(r netwire.Request) (netwire.Status, error) { return 0, gone }
	if waiting, err := l.sync.Sync(context.Background()); !errors.Is(err, gone) || waiting != 1 || len(l.backends()) != 2 {
		t.Fatalf("%d waiting, %v: %v", waiting, l.backends(), err)
	}
	l.netd.answer = func(r netwire.Request) (netwire.Status, error) {
		if r.Place == places.Number(second.ID) {
			return netwire.Failed, nil
		}
		return netwire.OK, nil
	}
	l.syncs(1)
	l.asks("no web place "+num(first), "no web place "+num(second), "close "+num(second)+" to 10.77.0.1")
	if got := l.backends(); len(got) != 1 || !got[second.ID].IsValid() || !strings.Contains(l.log.String(), "borte-netd did not take a web place back") {
		t.Fatalf("%v; log %q", got, l.log.String())
	}
	l.netd.answer = func(r netwire.Request) (netwire.Status, error) { return netwire.NotFound, nil }
	l.syncs(0)
	l.asks("no web place " + num(second))
	if len(l.backends()) != 0 {
		t.Fatalf("%v", l.backends())
	}
}

// When the sync stops after an app went and before it reached the devices,
// a device given the place again is sent it again: borte-netd dropped it.
func TestAWebPlaceTakenBackIsNotThoughtHeld(t *testing.T) {
	l := newLab(t)
	wiki := l.web("wiki", "http://10.20.1.81")
	l.give(peer(1))
	l.opens(wiki.ID)
	l.syncs(0)
	l.opens(l.places["Git"])
	gone := errors.New("borte-netd did not answer")
	l.netd.answer = func(r netwire.Request) (netwire.Status, error) {
		if r.Verb == netwire.Grant {
			return 0, gone
		}
		return netwire.OK, nil
	}
	if _, err := l.sync.Sync(context.Background()); !errors.Is(err, gone) {
		t.Fatal(err)
	}
	l.netd.answer = nil
	l.netd.took()
	l.opens(wiki.ID)
	l.syncs(0)
	l.asks("web place "+num(wiki)+" at 10.20.1.81:80", "open "+num(wiki)+" to 10.77.0.1 until 0")
}

// engine is the real engine of borte-netd behind the sync, with no kernel.
type engine struct{ *bortenetd.Engine }

func (e engine) Ask(ctx context.Context, req netwire.Request) (netwire.Reply, error) {
	// Both ways over the wire, so what is asked is what borte-netd reads.
	b, err := netwire.Encode(req)
	if err != nil {
		return netwire.Reply{}, err
	}
	read, err := netwire.Decode(b)
	if err != nil {
		return netwire.Reply{}, err
	}
	return e.Handle(ctx, read.Verb.Socket(), read), nil
}

// kernel takes every change and remembers the apps borte-proxy may reach.
type kernel struct{ apps map[netip.AddrPort]bool }

func (k *kernel) Apply(changes []bortenetd.Change) error {
	for _, c := range changes {
		switch c.Op {
		case bortenetd.OpAllowBackend:
			k.apps[c.Backend] = true
		case bortenetd.OpDisallowBackend:
			delete(k.apps, c.Backend)
		}
	}
	return nil
}
func (*kernel) RotateServerKey() ([32]byte, error)               { return [32]byte{1}, nil }
func (*kernel) Stats() (map[[32]byte]bortenetd.PeerStats, error) { return nil, nil }
func (*kernel) RemovePeers() error                               { return nil }

// Through borte-netd itself: what a group opens is what borte-proxy's
// question is answered by, for the person's device alone, while unlocked,
// and borte-proxy may reach the apps of those places and no other.
func TestAGroupOpensAWebPlaceInBorteNetd(t *testing.T) {
	l := newLab(t)
	at := now
	k := &kernel{apps: map[netip.AddrPort]bool{}}
	c, err := ceiling.Parse([]byte(labCeiling))
	if err != nil {
		t.Fatal(err)
	}
	e, err := bortenetd.NewEngine(c, bortenetd.Tunnel{Block: netip.MustParsePrefix("10.77.0.0/24"), Gateway: []netip.Addr{netip.MustParseAddr("10.77.0.254")}},
		[32]byte{9}, k, func() time.Time { return at }, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	nd := engine{e}
	l.sync.Netd = nd
	ask := func(r netwire.Request) netwire.Reply {
		t.Helper()
		reply, err := nd.Ask(t.Context(), r)
		if err != nil {
			t.Fatal(err)
		}
		return reply
	}
	for _, p := range []netwire.PeerInfo{peer(1), peer(2)} {
		if r := ask(netwire.Request{Verb: netwire.AddPeer, Key: p.Key, Addr: p.Addr}); r.Status != netwire.OK {
			t.Fatalf("%+v", r)
		}
	}
	wiki, docs := l.web("wiki", "http://10.20.1.81"), l.web("docs", "http://10.20.1.82")
	l.give(peer(1), peer(2))
	l.opens(wiki.ID)
	l.syncs(0)
	may := func(device byte, p places.Place) netwire.Status {
		t.Helper()
		return ask(netwire.Request{Verb: netwire.May, Addr: peer(device).Addr, Place: places.Number(p.ID)}).Status
	}
	if s := may(1, wiki); s != netwire.Locked {
		t.Fatalf("a locked device: %d", s)
	}
	for _, d := range []byte{1, 2} {
		if r := ask(netwire.Request{Verb: netwire.Unlock, Key: peer(d).Key, Addr: peer(d).Addr, Until: at.Unix() + 3600}); r.Status != netwire.OK {
			t.Fatalf("%+v", r)
		}
	}
	if a, b, other := may(1, wiki), may(1, docs), may(2, wiki); a != netwire.OK || b != netwire.Refused || other != netwire.Refused {
		t.Fatalf("Rauf's: %d, and %d for a place not opened; another's: %d", a, b, other)
	}
	if len(k.apps) != 1 || !k.apps[wiki.Web.App.At] {
		t.Fatalf("borte-proxy may reach %v", k.apps)
	}
	l.opens(docs.ID)
	l.syncs(0)
	if a, b := may(1, wiki), may(1, docs); a != netwire.Refused || b != netwire.OK || len(k.apps) != 1 || !k.apps[docs.Web.App.At] {
		t.Fatalf("after the change: %d and %d, and borte-proxy may reach %v", a, b, k.apps)
	}
	l.opens()
	l.syncs(0)
	if s := may(1, docs); s != netwire.Refused || len(k.apps) != 0 {
		t.Fatalf("after the group opens nothing: %d, and borte-proxy may reach %v", s, k.apps)
	}
}
