package netd

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/denyfirst/borte/internal/ceiling"
	"github.com/denyfirst/borte/internal/netwire"
)

// memoryStore keeps every saved snapshot, and can refuse to save.
type memoryStore struct {
	saved []Snapshot
	fail  bool
	log   *[]string
}

func (m *memoryStore) Save(s Snapshot) error {
	if m.log != nil {
		*m.log = append(*m.log, "save")
	}
	if m.fail {
		return errors.New("disk says no")
	}
	m.saved = append(m.saved, s)
	return nil
}

func (m *memoryStore) last() Snapshot { return m.saved[len(m.saved)-1] }

func encodeSnap(t *testing.T, s Snapshot) []byte {
	t.Helper()
	b, err := EncodeSnapshot(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// populate gives an engine one of everything: devices with and without a
// preshared key, grants open and locked, one of each on the same network,
// an unlock, a web place and its
// grant, and a revoked device's quarantine.
func populate(t *testing.T, e *Engine, clk *clock) {
	t.Helper()
	for _, r := range []netwire.Request{
		{Verb: netwire.AddPeer, Key: keyN(1), Addr: netip.MustParseAddr("10.77.0.10"), WithPSK: true},
		{Verb: netwire.AddPeer, Key: keyN(2), Addr: netip.MustParseAddr("10.77.0.11"), Until: clk.at(48 * time.Hour)},
		{Verb: netwire.AddPeer, Key: keyN(3), Addr: netip.MustParseAddr("10.77.0.12")},
		ssh(netip.MustParseAddr("10.77.0.10")),
		{Verb: netwire.Grant, Addr: netip.MustParseAddr("10.77.0.10"), Proto: ceiling.TCP, Network: netip.MustParsePrefix("10.20.1.0/24"),
			Ports: []ceiling.PortRange{{First: 443, Last: 443}}},
		{Verb: netwire.Grant, Addr: netip.MustParseAddr("10.77.0.11"), Proto: ceiling.UDP, Network: netip.MustParsePrefix("10.20.0.0/16"),
			Ports: []ceiling.PortRange{{First: 53, Last: 53}}, Until: clk.at(24 * time.Hour)},
		{Verb: netwire.Unlock, Key: keyN(1), Addr: netip.MustParseAddr("10.77.0.10"), Until: clk.at(10 * time.Hour)},
		{Verb: netwire.AddWebPlace, Place: 7, Backend: netip.MustParseAddrPort("10.20.5.10:8080")},
		{Verb: netwire.GrantWebPlace, Addr: netip.MustParseAddr("10.77.0.10"), Place: 7},
		{Verb: netwire.RemovePeer, Key: keyN(3)},
	} {
		if rep := do(e, r); rep.Status != netwire.OK {
			t.Fatalf("%d: %+v", r.Verb, rep)
		}
	}
}

func TestStateSurvivesARestartExactly(t *testing.T) {
	e, _, clk := newTestEngine(t)
	store := &memoryStore{}
	e.SetStore(store)
	populate(t, e, clk)
	saved := encodeSnap(t, store.last())
	// The same state always saves to the same bytes, in whatever order its
	// maps give their keys.
	for range 20 {
		if again := encodeSnap(t, e.s.snapshot()); !bytes.Equal(again, saved) {
			t.Fatalf("the same state saved differently:\n%s\nwant\n%s", again, saved)
		}
	}
	if !bytes.Contains(saved, []byte(`"psk"`)) || bytes.Count(saved, []byte(`"key"`)) != 2 {
		t.Fatalf("the saved state lost a peer or its preshared key:\n%s", saved)
	}

	snap, err := DecodeSnapshot(saved)
	if err != nil {
		t.Fatal(err)
	}
	e2, a2, _ := newTestEngine(t)
	e2.now = clk.now
	store2 := &memoryStore{}
	e2.SetStore(store2)
	if err := e2.Restore(snap); err != nil {
		t.Fatal(err)
	}
	if got := encodeSnap(t, e2.s.snapshot()); !bytes.Equal(got, saved) {
		t.Fatalf("restored state differs:\n%s\nwant\n%s", got, saved)
	}
	if got := encodeSnap(t, store2.last()); !bytes.Equal(got, saved) {
		t.Fatal("the restored state was not saved back")
	}
	// The kernel got everything back, the preshared key included.
	ops := map[Op]int{}
	for _, c := range a2.last() {
		ops[c.Op]++
		if c.Op == OpAddPeer && c.Key == keyN(1) && (!c.HasPSK || c.PSK != *snap.Peers[0].PSK) {
			t.Fatalf("the preshared key was not restored: %+v", c)
		}
	}
	if ops[OpAddPeer] != 2 || ops[OpAllow] != 3 || ops[OpUnlock] != 1 || ops[OpAllowBackend] != 1 {
		t.Fatalf("restored kernel changes: %v", ops)
	}
	// What the kernel refuses may end a connection only from the batch that
	// puts the grants back.
	if len(a2.applied) != 1 || ops[OpEndRefused] != 1 {
		t.Fatalf("%d batches, with OpEndRefused %d times; want the one that restores, with it once", len(a2.applied), ops[OpEndRefused])
	}
	// The quarantine and the proxy's answers carry over too.
	if r := do(e2, netwire.Request{Verb: netwire.AddPeer, Key: keyN(9), Addr: netip.MustParseAddr("10.77.0.12")}); r.Status != netwire.Invalid {
		t.Fatalf("the quarantine was lost: %+v", r)
	}
	if r := do(e2, netwire.Request{Verb: netwire.May, Addr: netip.MustParseAddr("10.77.0.10"), Place: 7}); r.Status != netwire.OK {
		t.Fatalf("the proxy's answer changed: %+v", r)
	}
}

func TestRestoreTakesTodaysCeilingAndClock(t *testing.T) {
	e, _, clk := newTestEngine(t)
	store := &memoryStore{}
	e.SetStore(store)
	populate(t, e, clk)
	snap := store.last()

	// Root narrowed the ceiling: no SSH, no 8080. A day and a half went by.
	narrow, err := ceiling.Parse([]byte("borte-ceiling v1\nallow 10.20.0.0/16 udp 53\n"))
	if err != nil {
		t.Fatal(err)
	}
	later := &clock{clk.t.Add(36 * time.Hour)}
	a := &fakeApplier{}
	e2, err := NewEngine(narrow, tunnel, serverKey, a, later.now, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := e2.Restore(snap); err != nil {
		t.Fatal(err)
	}
	for _, c := range a.last() {
		switch {
		case c.Op == OpAllow && c.Proto == ceiling.TCP:
			t.Fatalf("a grant outside today's ceiling was restored: %+v", c)
		case c.Op == OpAllowBackend:
			t.Fatalf("a backend outside today's ceiling was restored: %+v", c)
		case c.Op == OpAllow && c.Proto == ceiling.UDP:
			t.Fatalf("a grant that ended was restored: %+v", c)
		case c.Op == OpUnlock:
			t.Fatalf("an unlock window that ended was restored: %+v", c)
		}
	}
	s := e2.s.snapshot()
	if len(s.Grants) != 0 || len(s.Places) != 0 || len(s.Web) != 0 || len(s.Unlocked) != 0 || len(s.Quarantine) != 0 {
		t.Fatalf("dropped entries stayed in the state: %+v", s)
	}
	if len(s.Peers) != 2 {
		t.Fatalf("%d peers restored, want both still enrolled", len(s.Peers))
	}
	// Past the second device's end, it is not restored at all.
	evenLater := &clock{clk.t.Add(49 * time.Hour)}
	e3, _ := NewEngine(narrow, tunnel, serverKey, &fakeApplier{}, evenLater.now, nil)
	if err := e3.Restore(snap); err != nil || len(e3.s.peers) != 1 {
		t.Fatalf("an expired device was restored: %d peers, %v", len(e3.s.peers), err)
	}
	// A tunnel moved elsewhere restores no device.
	moved := Tunnel{Block: netip.MustParsePrefix("10.88.0.0/24"), Gateway: []netip.Addr{netip.MustParseAddr("10.88.0.1")}}
	e4, _ := NewEngine(narrow, moved, serverKey, &fakeApplier{}, clk.now, nil)
	if err := e4.Restore(snap); err != nil || len(e4.s.peers) != 0 {
		t.Fatalf("a device outside today's tunnel was restored: %d, %v", len(e4.s.peers), err)
	}
}

// A state the next start could not read back is never saved: the change that
// would make it is refused, and the state kept is still whole. The largest
// one saved reads back.
func TestAStateTooLargeToReadBackIsNotSaved(t *testing.T) {
	s := newState().snapshot()
	size := func(n int) int {
		s.Quarantine = make([]SnapshotUntil, n)
		for i := range s.Quarantine {
			s.Quarantine[i] = SnapshotUntil{netip.MustParseAddr("10.77.0.2"), 1_800_000_000}
		}
		b, err := json.MarshalIndent(s, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		return len(b) + 1 // the newline
	}
	one := size(2) - size(1)
	most := (MaxSnapshot-size(1))/one + 1
	if n := size(most); n > MaxSnapshot || n+one <= MaxSnapshot {
		t.Fatalf("%d bytes are not the most", n)
	}
	b, err := EncodeSnapshot(s)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeSnapshot(b); err != nil {
		t.Fatalf("a saved state does not read back: %v", err)
	}
	size(most + 1)
	if _, err := EncodeSnapshot(s); !errors.Is(err, ErrSnapshot) {
		t.Fatalf("a state too large was written: %v", err)
	}
}

func TestRestoreRefusesADamagedState(t *testing.T) {
	e, a, clk := newTestEngine(t)
	store := &memoryStore{}
	e.SetStore(store)
	populate(t, e, clk)
	good := string(encodeSnap(t, store.last()))
	key1 := Key32(keyN(1))
	k1, _ := key1.MarshalText()
	for name, text := range map[string]string{
		"not JSON":             "{",
		"an unknown field":     strings.Replace(good, `"version": 1,`, `"version": 1, "admin": true,`, 1),
		"another version":      strings.Replace(good, `"version": 1,`, `"version": 2,`, 1),
		"something after it":   good + "{}",
		"a zero key":           strings.Replace(good, string(k1), "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", 1),
		"a short key":          strings.Replace(good, string(k1), "AAEC", 1),
		"a non-canonical key":  strings.Replace(good, string(k1), string(k1[:42])+"B=", 1),
		"a key with a newline": strings.Replace(good, string(k1), string(k1[:20])+`\n`+string(k1[20:]), 1),
		"too large":            strings.Repeat(" ", MaxSnapshot+1),
	} {
		if _, err := DecodeSnapshot([]byte(text)); !errors.Is(err, ErrSnapshot) {
			t.Errorf("%s: decoded, want refused (%v)", name, err)
		}
	}
	snap, err := DecodeSnapshot([]byte(good))
	if err != nil {
		t.Fatal(err)
	}
	for name, damage := range map[string]func(*Snapshot){
		"a key twice":           func(s *Snapshot) { s.Peers[1].Key = s.Peers[0].Key },
		"an address twice":      func(s *Snapshot) { s.Peers[1].Addr = s.Peers[0].Addr },
		"a grant twice":         func(s *Snapshot) { s.Grants = append(s.Grants, s.Grants[0]) },
		"a locked grant twice":  func(s *Snapshot) { s.Grants = append(s.Grants, s.Grants[1]) },
		"an unlock twice":       func(s *Snapshot) { s.Unlocked = append(s.Unlocked, s.Unlocked[0]) },
		"a web place twice":     func(s *Snapshot) { s.Places = append(s.Places, s.Places[0]) },
		"web place zero":        func(s *Snapshot) { s.Places[0].Place = 0 },
		"a web grant twice":     func(s *Snapshot) { s.Web = append(s.Web, s.Web[0]) },
		"quarantine in use":     func(s *Snapshot) { s.Quarantine[0].Addr = s.Peers[0].Addr },
		"another version again": func(s *Snapshot) { s.Version = 0 },
	} {
		s, _ := DecodeSnapshot([]byte(good))
		damage(&s)
		e2, a2, _ := newTestEngine(t)
		a2.stats = map[[32]byte]PeerStats{keyN(1): {}}
		if err := e2.Restore(s); !errors.Is(err, ErrSnapshot) || len(a2.applied) != 0 || len(e2.s.peers) != 0 || a2.cleared != 1 {
			t.Errorf("%s: %v, %d kernel batches, %d peers, peers removed %d times; want refused, nothing applied, every peer removed once",
				name, err, len(a2.applied), len(e2.s.peers), a2.cleared)
		}
	}
	// Restoring into an engine that already holds a device is refused, and
	// leaves its kernel alone.
	if err := e.Restore(snap); !errors.Is(err, ErrSnapshot) || a.cleared != 0 || len(e.s.peers) != 2 {
		t.Fatalf("restoring over a live state: %v, peers removed %d times, %d peers left", err, a.cleared, len(e.s.peers))
	}
}

// TestRestoreKeepsTheKernelsSessionsAndRemovesTheRest: borte-netd opens
// the tunnel without clearing it, so the kernel may still hold the last
// run's peers. The restored ones are only set again, which keeps their
// sessions; every other one is removed, ahead of the rest of the batch.
func TestRestoreKeepsTheKernelsSessionsAndRemovesTheRest(t *testing.T) {
	e, _, clk := newTestEngine(t)
	store := &memoryStore{}
	e.SetStore(store)
	populate(t, e, clk)
	snap := store.last()

	// The kernel kept both saved devices, the revoked one, as if its
	// removal had failed, and one that no state ever held.
	e2, a2, _ := newTestEngine(t)
	e2.now = clk.now
	a2.stats = map[[32]byte]PeerStats{keyN(1): {Handshake: 5}, keyN(2): {}, keyN(3): {}, keyN(8): {}}
	if err := e2.Restore(snap); err != nil {
		t.Fatal(err)
	}
	batch := a2.last()
	want := []Change{{Op: OpRemovePeer, Key: keyN(3)}, {Op: OpRemovePeer, Key: keyN(8)}}
	if len(a2.applied) != 1 || len(batch) < len(want) || !reflect.DeepEqual(batch[:len(want)], want) {
		t.Fatalf("%d batches, starting %+v; want one, starting with both strays removed", len(a2.applied), batch)
	}
	added := map[[32]byte]bool{}
	for _, c := range batch[len(want):] {
		switch c.Op {
		case OpRemovePeer:
			t.Fatalf("a restored peer was removed, ending its session: %+v", c)
		case OpAddPeer:
			added[c.Key] = true
		}
	}
	if !added[keyN(1)] || !added[keyN(2)] || len(added) != 2 || a2.cleared != 0 || len(e2.s.peers) != 2 {
		t.Fatalf("set again %v, peers removed %d times, %d restored; want both saved devices set and kept", added, a2.cleared, len(e2.s.peers))
	}

	// A kernel that kept nothing gets no removal.
	e3, a3, _ := newTestEngine(t)
	e3.now = clk.now
	if err := e3.Restore(snap); err != nil {
		t.Fatal(err)
	}
	for _, c := range a3.last() {
		if c.Op == OpRemovePeer {
			t.Fatalf("a removal with nothing to remove: %+v", c)
		}
	}

	// A first start, or a state that holds no device, with a kernel that
	// kept a peer: only the removal, and refusals end connections from here.
	e4, a4, _ := newTestEngine(t)
	a4.stats = map[[32]byte]PeerStats{keyN(9): {Handshake: 5}}
	if err := e4.Restore(newState().snapshot()); err != nil {
		t.Fatal(err)
	}
	if want := [][]Change{{{Op: OpRemovePeer, Key: keyN(9)}, {Op: OpEndRefused}}}; !reflect.DeepEqual(a4.applied, want) {
		t.Fatalf("applied %+v, want only the stray removed", a4.applied)
	}
}

// TestAFailedRestoreLetsNoOneIn: whatever stops a restore, every peer the
// kernel kept is removed and the engine holds nothing, as when borte-netd
// cleared the tunnel at every start.
func TestAFailedRestoreLetsNoOneIn(t *testing.T) {
	e, _, clk := newTestEngine(t)
	store := &memoryStore{}
	e.SetStore(store)
	populate(t, e, clk)
	snap := store.last()

	for name, fail := range map[string]func(*Engine, *fakeApplier){
		"the kernel's peers cannot be read": func(_ *Engine, a *fakeApplier) { a.statsFail = true },
		"the kernel refuses the state":      func(_ *Engine, a *fakeApplier) { a.applyFail = true },
		"the disk refuses the state":        func(e *Engine, _ *fakeApplier) { e.SetStore(&memoryStore{fail: true}) },
	} {
		e2, a2, _ := newTestEngine(t)
		e2.now = clk.now
		a2.stats = map[[32]byte]PeerStats{keyN(1): {Handshake: 5}}
		fail(e2, a2)
		if err := e2.Restore(snap); err == nil || a2.cleared != 1 || len(e2.s.peers) != 0 || len(e2.s.places) != 0 {
			t.Errorf("%s: %v, peers removed %d times, %d peers and %d places held; want an error, every peer removed, nothing held",
				name, err, a2.cleared, len(e2.s.peers), len(e2.s.places))
		}
	}
}

type loader struct {
	s   Snapshot
	err error
}

func (l loader) Load() (Snapshot, error) { return l.s, l.err }

// TestResumeLetsNoOneInWhenTheStateCannotBeRead: a saved state that cannot
// be read fails as a damaged one does. A running engine is never emptied.
func TestResumeLetsNoOneInWhenTheStateCannotBeRead(t *testing.T) {
	e, a, clk := newTestEngine(t)
	store := &memoryStore{}
	e.SetStore(store)
	populate(t, e, clk)
	snap := store.last()
	unreadable := errors.New("the file cannot be read")

	e2, a2, _ := newTestEngine(t)
	a2.stats = map[[32]byte]PeerStats{keyN(1): {Handshake: 5}}
	if err := e2.Resume(loader{err: unreadable}); !errors.Is(err, unreadable) || a2.cleared != 1 || len(a2.applied) != 0 {
		t.Fatalf("an unreadable state: %v, peers removed %d times, %d batches; want the error and every peer removed", err, a2.cleared, len(a2.applied))
	}

	e3, a3, _ := newTestEngine(t)
	e3.now = clk.now
	a3.stats = map[[32]byte]PeerStats{keyN(1): {Handshake: 5}}
	if err := e3.Resume(loader{s: snap}); err != nil || a3.cleared != 0 || len(e3.s.peers) != 2 {
		t.Fatalf("a readable state: %v, peers removed %d times, %d peers; want it restored", err, a3.cleared, len(e3.s.peers))
	}

	for name, l := range map[string]loader{"unreadable": {err: unreadable}, "readable": {s: snap}} {
		if err := e.Resume(l); !errors.Is(err, ErrSnapshot) || a.cleared != 0 || len(e.s.peers) != 2 {
			t.Fatalf("resuming a running engine, %s: %v, peers removed %d times, %d peers; want refused and untouched", name, err, a.cleared, len(e.s.peers))
		}
	}
}

// orderedApplier records when the kernel is reached, next to the saves.
type orderedApplier struct {
	fakeApplier
	log *[]string
}

func (o *orderedApplier) Apply(changes []Change) error {
	*o.log = append(*o.log, "apply")
	return o.fakeApplier.Apply(changes)
}

func TestEngineSavesBeforeTheKernelAndPutsTheOldStateBack(t *testing.T) {
	var events []string
	c, _ := ceiling.Parse([]byte(testCeiling))
	clk := &clock{start}
	a := &orderedApplier{log: &events}
	e, err := NewEngine(c, tunnel, serverKey, a, clk.now, nil)
	if err != nil {
		t.Fatal(err)
	}
	store := &memoryStore{log: &events}
	e.SetStore(store)
	dev := netip.MustParseAddr("10.77.0.10")
	do(e, netwire.Request{Verb: netwire.AddPeer, Key: keyN(1), Addr: dev})
	if strings.Join(events, ",") != "save,apply" || len(store.last().Peers) != 1 {
		t.Fatalf("events %v: the new state must be saved before the kernel changes", events)
	}

	// A revocation is on disk before the kernel hears of it, so a crash in
	// between restarts without the device.
	events = nil
	a.fail = true
	if r := do(e, netwire.Request{Verb: netwire.RemovePeer, Key: keyN(1)}); r.Status != netwire.Failed {
		t.Fatalf("RemovePeer the kernel refused: %+v", r)
	}
	if strings.Join(events, ",") != "save,apply,save" {
		t.Fatalf("events %v", events)
	}
	if n := len(store.saved); len(store.saved[n-2].Peers) != 0 || len(store.saved[n-1].Peers) != 1 {
		t.Fatal("the revocation was not saved first, or the old state was not put back after the refusal")
	}

	// When the disk refuses, the kernel is not touched.
	events = nil
	a.fail = false
	store.fail = true
	if r := do(e, netwire.Request{Verb: netwire.RemovePeer, Key: keyN(1)}); r.Status != netwire.Failed || strings.Join(events, ",") != "save" {
		t.Fatalf("a save failure: %+v, events %v", r, events)
	}
	if len(e.s.peers) != 1 {
		t.Fatal("the state changed although nothing was saved")
	}
}
