package netd

import (
	"net/netip"
	"reflect"
	"testing"
	"time"

	"github.com/denyfirst/borte/internal/netwire"
)

func look(at string) netwire.Request {
	return netwire.Request{Verb: netwire.Look, Backend: netip.MustParseAddrPort(at)}
}

// A look opens one app's address to borte-proxy for ten seconds, by a kernel
// timeout, and changes nothing the engine keeps: no web place, no backend,
// nothing saved, nothing the proxy's question answers differently.
func TestALookOpensOneAppToTheProxyForTenSeconds(t *testing.T) {
	e, a, clk := newTestEngine(t)
	store := &memoryStore{}
	e.SetStore(store)
	before := e.s.snapshot()
	if r := do(e, look("10.20.5.10:8080")); !reflect.DeepEqual(r, netwire.Reply{Status: netwire.OK}) {
		t.Fatalf("Look: %+v", r)
	}
	want := []Change{{Op: OpAllowLook, Backend: netip.MustParseAddrPort("10.20.5.10:8080"), Until: clk.at(10 * time.Second)}}
	if got := a.last(); !reflect.DeepEqual(got, want) {
		t.Fatalf("Look changes: %+v, want %+v", got, want)
	}
	if len(store.saved) != 0 || !reflect.DeepEqual(e.s.snapshot(), before) || len(e.s.places) != 0 {
		t.Fatalf("a look changed the kept state: %d saves, %d places", len(store.saved), len(e.s.places))
	}
	// Any address and port the ceiling allows for TCP.
	for _, at := range []string{"10.20.1.5:22", "10.20.200.1:443"} {
		if r := do(e, look(at)); r.Status != netwire.OK {
			t.Fatalf("Look at %s: %+v", at, r)
		}
	}

	// A second look at an address still open opens it anew, for ten seconds
	// from now, and takes no more room.
	clk.add(6 * time.Second)
	if r := do(e, look("10.20.5.10:8080")); r.Status != netwire.OK {
		t.Fatalf("Look again: %+v", r)
	}
	if got := a.last(); len(got) != 1 || got[0].Until != clk.at(10*time.Second) {
		t.Fatalf("Look again changes: %+v", got)
	}
	if len(e.looks) != 3 {
		t.Fatalf("%d looks open, want 3", len(e.looks))
	}
}

// Only an address a web place's app could have is opened: inside the
// ceiling for TCP, and outside the tunnel, so a look never reaches a device,
// the gateway's own addresses or anything root did not allow.
func TestALookIsRefusedOutsideTheCeilingAndInsideTheTunnel(t *testing.T) {
	e, a, _ := newTestEngine(t)
	for at, want := range map[string]netwire.Status{
		"10.20.5.11:8080":    netwire.Refused, // the ceiling allows 8080 on 10.20.5.10 alone
		"10.20.5.10:8081":    netwire.Refused,
		"10.20.1.5:53":       netwire.Refused, // UDP only
		"10.21.0.1:443":      netwire.Refused,
		"172.16.1.1:443":     netwire.Refused,
		"[fd20:1::5]:443":    netwire.Refused,
		"10.77.0.10:8080":    netwire.Invalid, // a device
		"10.77.0.1:443":      netwire.Invalid, // the gateway's pages
		"10.77.0.3:443":      netwire.Invalid, // its web places
		"10.77.0.255:443":    netwire.Invalid,
		"10.77.0.0:443":      netwire.Invalid,
		"203.0.113.9:443":    netwire.Refused,
		"169.254.169.254:80": netwire.Refused,
	} {
		if r := do(e, look(at)); !reflect.DeepEqual(r, netwire.Reply{Status: want}) {
			t.Errorf("Look at %s: %+v, want %d", at, r, want)
		}
	}
	if len(a.applied) != 0 || len(e.looks) != 0 {
		t.Fatalf("a refused look reached the kernel: %+v", a.applied)
	}
}

// At most MaxLooks addresses are open at once. A fifth waits until one of the
// first closes; a look the kernel refused holds no room.
func TestNoMoreThanFourLooksAreOpenAtOnce(t *testing.T) {
	e, a, clk := newTestEngine(t)
	open := []string{"10.20.1.1:22", "10.20.1.2:22", "10.20.1.3:443", "10.20.1.4:443"}
	for i, at := range open {
		if r := do(e, look(at)); r.Status != netwire.OK {
			t.Fatalf("look %d: %+v", i+1, r)
		}
		clk.add(time.Second)
	}
	applied := len(a.applied)
	if r := do(e, look("10.20.1.5:22")); r.Status != netwire.Refused || len(a.applied) != applied {
		t.Fatalf("a fifth look: %+v, %d kernel changes", r, len(a.applied)-applied)
	}
	// One already open may be looked at again.
	if r := do(e, look(open[3])); r.Status != netwire.OK {
		t.Fatalf("an open look again: %+v", r)
	}
	// Once the first closes, there is room for one more, and one only.
	clk.add(6 * time.Second) // the first opened ten seconds ago
	if r := do(e, look("10.20.1.5:22")); r.Status != netwire.OK {
		t.Fatalf("a look once the first closed: %+v", r)
	}
	if r := do(e, look("10.20.1.6:22")); r.Status != netwire.Refused {
		t.Fatalf("a look while four are open: %+v", r)
	}

	// A kernel refusal answers Failed and holds no room.
	e2, a2, _ := newTestEngine(t)
	a2.applyFail = true
	if r := do(e2, look("10.20.1.1:22")); r.Status != netwire.Failed || len(e2.looks) != 0 {
		t.Fatalf("a look the kernel refused: %+v, %d open", r, len(e2.looks))
	}
	a2.applyFail = false
	for i, at := range open {
		if r := do(e2, look(at)); r.Status != netwire.OK {
			t.Fatalf("look %d after a refusal: %+v", i+1, r)
		}
	}
}

// A look is borted's alone: on the proxy's socket the engine answers it as
// a question, with the refusal any other request there gets, and opens
// nothing.
func TestTheProxyCannotOpenALookForItself(t *testing.T) {
	e, a, _ := newTestEngine(t)
	r := e.Handle(t.Context(), netwire.QuestionSocket, look("10.20.5.10:8080"))
	if r.Status != netwire.Refused || len(a.applied) != 0 || len(e.looks) != 0 {
		t.Fatalf("a look on the question socket: %+v, %d kernel changes", r, len(a.applied))
	}
}
