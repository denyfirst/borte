package netd

import (
	"bytes"
	"cmp"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net/netip"
	"slices"
	"time"

	"github.com/denyfirst/borte/internal/ceiling"
	"github.com/denyfirst/borte/internal/netwire"
	"github.com/denyfirst/borte/internal/privfile"
)

// SnapshotVersion is the state file's format.
const SnapshotVersion = 1

// MaxSnapshot bounds the state file.
const MaxSnapshot = 16 << 20

// StateFile is the state's name inside borte-netd's own directory.
const StateFile = "state.json"

// Snapshot is the engine's desired state as saved: enough to put the kernel
// back after a restart. It holds devices' preshared keys, so it lives only
// in borte-netd's own directory (privfile).
type Snapshot struct {
	Version    int             `json:"version"`
	Peers      []SnapshotPeer  `json:"peers"`
	Quarantine []SnapshotUntil `json:"quarantine"`
	Grants     []SnapshotGrant `json:"grants"`
	Unlocked   []SnapshotUntil `json:"unlocked"`
	Places     []SnapshotPlace `json:"places"`
	Web        []SnapshotWeb   `json:"web"`
}

// Key32 is a 32-byte key written as standard base64.
type Key32 [32]byte

// MarshalText writes the key in standard base64.
func (k Key32) MarshalText() ([]byte, error) {
	return []byte(base64.StdEncoding.EncodeToString(k[:])), nil
}

// UnmarshalText reads exactly one canonical base64 key that is not zero.
func (k *Key32) UnmarshalText(b []byte) error {
	raw, err := base64.StdEncoding.Strict().DecodeString(string(b))
	if err != nil || len(raw) != 32 || base64.StdEncoding.EncodeToString(raw) != string(b) {
		return errors.New("not a canonical base64 key")
	}
	copy(k[:], raw)
	if *k == (Key32{}) {
		return errors.New("a zero key")
	}
	return nil
}

type SnapshotPeer struct {
	Key   Key32      `json:"key"`
	Addr  netip.Addr `json:"addr"`
	Until int64      `json:"until"`
	PSK   *Key32     `json:"psk,omitempty"`
	Admin bool       `json:"admin,omitempty"` // in the admin-device set
}

type SnapshotUntil struct {
	Addr  netip.Addr `json:"addr"`
	Until int64      `json:"until"`
}

type SnapshotGrant struct {
	Addr        netip.Addr          `json:"addr"`
	Proto       ceiling.Proto       `json:"proto"`
	Network     netip.Prefix        `json:"network"`
	Ports       []ceiling.PortRange `json:"ports"`
	Until       int64               `json:"until"`
	NeedsUnlock bool                `json:"needs_unlock"`
}

type SnapshotPlace struct {
	Place   uint32         `json:"place"`
	Backend netip.AddrPort `json:"backend"`
}

type SnapshotWeb struct {
	Addr  netip.Addr `json:"addr"`
	Place uint32     `json:"place"`
	Until int64      `json:"until"`
}

// snapshot writes the state in a fixed order, so the same state always
// saves to the same bytes.
func (s state) snapshot() Snapshot {
	out := Snapshot{Version: SnapshotVersion, Peers: []SnapshotPeer{}, Quarantine: []SnapshotUntil{}, Grants: []SnapshotGrant{},
		Unlocked: []SnapshotUntil{}, Places: []SnapshotPlace{}, Web: []SnapshotWeb{}}
	for _, k := range sortedKeys(s.peers) {
		p := s.peers[k]
		sp := SnapshotPeer{Key: Key32(k), Addr: p.addr, Until: p.until, Admin: p.admin}
		if p.hasPSK {
			psk := Key32(p.psk)
			sp.PSK = &psk
		}
		out.Peers = append(out.Peers, sp)
	}
	for _, a := range slices.SortedFunc(maps.Keys(s.quarantine), netip.Addr.Compare) {
		out.Quarantine = append(out.Quarantine, SnapshotUntil{a, s.quarantine[a]})
	}
	for _, k := range sortedGrants(s.grants) {
		g := s.grants[k]
		out.Grants = append(out.Grants, SnapshotGrant{k.addr, k.proto, k.network, slices.Clone(g.ports), g.until, k.needsUnlock})
	}
	for _, a := range slices.SortedFunc(maps.Keys(s.unlocked), netip.Addr.Compare) {
		out.Unlocked = append(out.Unlocked, SnapshotUntil{a, s.unlocked[a]})
	}
	for _, p := range slices.Sorted(maps.Keys(s.places)) {
		out.Places = append(out.Places, SnapshotPlace{p, s.places[p]})
	}
	for _, k := range slices.SortedFunc(maps.Keys(s.web), func(a, b webKey) int {
		return cmp.Or(a.addr.Compare(b.addr), cmp.Compare(a.place, b.place))
	}) {
		out.Web = append(out.Web, SnapshotWeb{k.addr, k.place, s.web[k]})
	}
	return out
}

// EncodeSnapshot writes a snapshot as the state file holds it. It refuses
// one the next start could not read back: the change that made it so large
// is then not made, and no device loses what it holds at a restart.
func EncodeSnapshot(s Snapshot) ([]byte, error) {
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return nil, err
	}
	if len(b) >= MaxSnapshot {
		return nil, fmt.Errorf("%w: it would be larger than the next start reads", ErrSnapshot)
	}
	return append(b, '\n'), nil
}

// ErrSnapshot is returned for a state file that is not exactly what
// EncodeSnapshot writes: borte-netd then refuses to start rather than guess.
var ErrSnapshot = errors.New("the state file is damaged")

// DecodeSnapshot reads a state file strictly: one JSON object of the
// current version, no unknown field, nothing after it.
func DecodeSnapshot(data []byte) (Snapshot, error) {
	if len(data) > MaxSnapshot {
		return Snapshot{}, ErrSnapshot
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var s Snapshot
	if err := dec.Decode(&s); err != nil {
		return Snapshot{}, fmt.Errorf("%w: %v", ErrSnapshot, err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return Snapshot{}, fmt.Errorf("%w: something follows the state", ErrSnapshot)
	}
	if s.Version != SnapshotVersion {
		return Snapshot{}, fmt.Errorf("%w: version %d", ErrSnapshot, s.Version)
	}
	return s, nil
}

// Restore puts a saved state back, into an engine that holds nothing yet,
// and makes the kernel match it. Every entry is checked again against
// today's tunnel, ceiling and clock: a grant the ceiling no longer covers,
// an address outside the tunnel, or anything already over is dropped, so a
// narrower ceiling takes effect at the next start. An entry that could not
// have been saved (a key or address twice, a grant for no device) means the
// file is damaged, and nothing is restored.
//
// The kernel may still hold the last run's peers: borte-netd opens the
// tunnel without clearing it, so that a restart ends no device's session.
// A restored peer keeps its session, and every other peer is removed. If
// the restore fails, every peer is removed and the engine holds nothing: a
// gate that cannot say who may be inside lets no one in.
func (e *Engine) Restore(s Snapshot) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.live() {
		return ErrSnapshot // a running engine: its kernel stays as it is
	}
	if err := e.restore(s); err != nil {
		e.s = newState()
		return errors.Join(err, e.apply.RemovePeers())
	}
	return nil
}

// Loader reads a saved state, as FileStore does.
type Loader interface {
	Load() (Snapshot, error)
}

// Resume restores the state l holds, as borte-netd does when it starts. A
// state that cannot be read fails as a damaged one does: every peer is
// removed.
func (e *Engine) Resume(l Loader) error {
	s, err := l.Load()
	if err == nil {
		return e.Restore(s)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.live() {
		return errors.Join(err, ErrSnapshot)
	}
	return errors.Join(err, e.apply.RemovePeers())
}

// live is whether the engine holds a state already.
func (e *Engine) live() bool { return len(e.s.peers) != 0 || len(e.s.places) != 0 }

func (e *Engine) restore(s Snapshot) error {
	if s.Version != SnapshotVersion {
		return ErrSnapshot
	}
	now := e.now().Unix()
	tx := newState()
	var changes []Change
	dropped := 0
	damaged := func(what string) error { return fmt.Errorf("%w: %s", ErrSnapshot, what) }

	for _, p := range s.Peers {
		if _, twice := tx.peers[p.Key]; twice {
			return damaged("a key twice")
		}
		if _, twice := tx.byAddr[p.Addr]; twice {
			return damaged("an address twice")
		}
		if !e.deviceAddr(p.Addr) || !future(p.Until, now) || p.Until > netwire.MaxUntil {
			dropped++
			continue
		}
		pr := peer{addr: p.Addr, until: p.Until, admin: p.Admin}
		if p.PSK != nil {
			pr.psk, pr.hasPSK = *p.PSK, true
		}
		tx.peers[p.Key] = pr
		tx.byAddr[p.Addr] = p.Key
		changes = append(changes, Change{Op: OpAddPeer, Key: p.Key, Addr: p.Addr, PSK: pr.psk, HasPSK: pr.hasPSK})
		if pr.admin {
			changes = append(changes, Change{Op: OpAdmit, Addr: p.Addr, Until: p.Until})
		}
	}
	for _, q := range s.Quarantine {
		if _, used := tx.byAddr[q.Addr]; used {
			return damaged("a quarantined address in use")
		}
		if q.Until > now && e.tunnel.Block.Contains(q.Addr) {
			tx.quarantine[q.Addr] = min(q.Until, now+int64(QuarantineFor/time.Second))
		}
	}
	for _, g := range s.Grants {
		k := grantKey{g.Addr, g.Proto, g.Network, g.NeedsUnlock}
		if _, twice := tx.grants[k]; twice {
			return damaged("a grant twice")
		}
		if _, known := tx.byAddr[g.Addr]; !known || !future(g.Until, now) || g.Until > netwire.MaxUntil ||
			g.Network.Addr().Is4() != g.Addr.Is4() || g.Network.Masked() != g.Network || !e.ceiling.Covers(g.Proto, g.Network, g.Ports) {
			dropped++
			continue
		}
		gr := grant{ports: slices.Clone(g.Ports), until: g.Until}
		tx.grants[k] = gr
		changes = append(changes, allow(k, gr))
	}
	for _, u := range s.Unlocked {
		key, known := tx.byAddr[u.Addr]
		if _, twice := tx.unlocked[u.Addr]; twice {
			return damaged("an unlock twice")
		}
		if !known || u.Until <= now {
			dropped++
			continue
		}
		until := min(u.Until, now+int64(MaxUnlock/time.Second))
		if p := tx.peers[key]; p.until != 0 {
			until = min(until, p.until)
		}
		tx.unlocked[u.Addr] = until
		changes = append(changes, Change{Op: OpUnlock, Addr: u.Addr, Until: until})
	}
	for _, p := range s.Places {
		if _, twice := tx.places[p.Place]; twice || p.Place == 0 {
			return damaged("a web place twice")
		}
		if e.tunnel.Block.Contains(p.Backend.Addr()) || !e.ceiling.Allows(ceiling.TCP, p.Backend) {
			dropped++
			continue
		}
		if !backendInUse(tx.places, p.Backend, p.Place) {
			changes = append(changes, Change{Op: OpAllowBackend, Backend: p.Backend})
		}
		tx.places[p.Place] = p.Backend
	}
	for _, w := range s.Web {
		k := webKey{w.Addr, w.Place}
		if _, twice := tx.web[k]; twice {
			return damaged("a web grant twice")
		}
		_, device := tx.byAddr[w.Addr]
		_, place := tx.places[w.Place]
		if !device || !place || !future(w.Until, now) {
			dropped++
			continue
		}
		tx.web[k] = w.Until
	}

	// Every peer the kernel kept that the state does not hold goes first,
	// in the same batch: a device the state dropped is out before anything
	// is put back.
	held, err := e.apply.Stats()
	if err != nil {
		return err
	}
	var gone []Change
	for _, k := range sortedKeys(held) {
		if _, kept := tx.peers[k]; !kept {
			gone = append(gone, Change{Op: OpRemovePeer, Key: k})
		}
	}
	changes = append(gone, changes...)

	// Until now the kernel held no grant and dropped every device's packet
	// without a word, which an open connection outlasts. From here on what
	// it refuses is refused for good, and it says so.
	changes = append(changes, Change{Op: OpEndRefused})
	if err := e.apply.Apply(changes); err != nil {
		return err
	}
	e.s = tx
	if dropped > 0 {
		e.log.Warn("netd: entries were not restored: over, outside the tunnel, or outside today's ceiling", "count", dropped)
	}
	return e.save(tx) // the file now says what the kernel holds
}

// FileStore keeps the state in borte-netd's own directory.
type FileStore struct {
	Dir   string
	Owner uint32
}

// Save writes the snapshot in one rename.
func (f FileStore) Save(s Snapshot) error {
	b, err := EncodeSnapshot(s)
	if err != nil {
		return err
	}
	return privfile.Write(f.Dir, StateFile, f.Owner, b)
}

// Load reads the saved state, or an empty one on the first start.
func (f FileStore) Load() (Snapshot, error) {
	b, err := privfile.Read(f.Dir, StateFile, f.Owner, MaxSnapshot)
	if errors.Is(err, fs.ErrNotExist) {
		return newState().snapshot(), nil
	}
	if err != nil {
		return Snapshot{}, err
	}
	return DecodeSnapshot(b)
}
