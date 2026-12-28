package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/admins"
	"github.com/denyfirst/borte/internal/audit"
	"github.com/denyfirst/borte/internal/factor"
	"github.com/denyfirst/borte/internal/grants"
	"github.com/denyfirst/borte/internal/netwire"
	"github.com/denyfirst/borte/internal/notice"
	"github.com/denyfirst/borte/internal/rootwire"
	"github.com/denyfirst/borte/internal/seal"
	"github.com/denyfirst/borte/internal/session"
	"github.com/denyfirst/borte/internal/store"
	"github.com/denyfirst/borte/internal/store/storetest"
	"github.com/denyfirst/borte/internal/telling"
)

// memNetd is borte-netd in memory: it enrols, revokes, keeps the
// admin-device set and pages its devices as borte-netd does. Any verb can
// be made to answer a status, or not to answer.
type memNetd struct {
	mu     sync.Mutex
	peers  map[[32]byte]netwire.PeerInfo
	asked  []netwire.Verb
	status map[netwire.Verb]netwire.Status
	silent map[netwire.Verb]bool
	// after, when set before any request, runs after each answer, outside
	// the lock: a test's way in between two of borted's requests.
	after func(netwire.Verb)
}

var (
	serverKey = [32]byte{0x5e}
	testPSK   = [32]byte{0x95}
)

func newMemNetd() *memNetd {
	return &memNetd{peers: map[[32]byte]netwire.PeerInfo{}, status: map[netwire.Verb]netwire.Status{}, silent: map[netwire.Verb]bool{}}
}

func (m *memNetd) Ask(_ context.Context, req netwire.Request) (netwire.Reply, error) {
	if m.after != nil {
		defer m.after(req.Verb)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.asked = append(m.asked, req.Verb)
	if m.silent[req.Verb] {
		return netwire.Reply{}, errors.New("borte-netd went away")
	}
	if s, ok := m.status[req.Verb]; ok {
		return netwire.Reply{Status: s}, nil
	}
	byAddr := func(a netip.Addr) ([32]byte, bool) {
		for k, p := range m.peers {
			if p.Addr == a {
				return k, true
			}
		}
		return [32]byte{}, false
	}
	switch req.Verb {
	case netwire.AddPeer:
		if _, taken := byAddr(req.Addr); taken {
			return netwire.Reply{Status: netwire.Invalid}, nil
		}
		if _, taken := m.peers[req.Key]; taken {
			return netwire.Reply{Status: netwire.Invalid}, nil
		}
		m.peers[req.Key] = netwire.PeerInfo{Key: req.Key, Addr: req.Addr}
		r := netwire.Reply{Status: netwire.OK, ServerKey: serverKey}
		if req.WithPSK {
			r.PSK = testPSK
		}
		return r, nil
	case netwire.RemovePeer:
		if _, ok := m.peers[req.Key]; !ok {
			return netwire.Reply{Status: netwire.NotFound}, nil
		}
		delete(m.peers, req.Key)
		return netwire.Reply{Status: netwire.OK}, nil
	case netwire.AddAdmin, netwire.RemoveAdmin:
		k, ok := byAddr(req.Addr)
		if !ok {
			return netwire.Reply{Status: netwire.NotFound}, nil
		}
		p := m.peers[k]
		p.Admin = req.Verb == netwire.AddAdmin
		m.peers[k] = p
		return netwire.Reply{Status: netwire.OK}, nil
	case netwire.Peers:
		all := slices.SortedFunc(maps.Values(m.peers), func(a, b netwire.PeerInfo) int { return a.Addr.Compare(b.Addr) })
		all = slices.DeleteFunc(all, func(p netwire.PeerInfo) bool { return req.After.IsValid() && p.Addr.Compare(req.After) <= 0 })
		end := min(len(all), netwire.PeersPerReply)
		return netwire.Reply{Status: netwire.OK, Peers: all[:end], More: end < len(all)}, nil
	}
	return netwire.Reply{Status: netwire.Invalid}, nil
}

// changed returns the verbs asked that change something, in order.
func (m *memNetd) changed() []netwire.Verb {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.DeleteFunc(slices.Clone(m.asked), func(v netwire.Verb) bool { return v == netwire.Peers })
}

func (m *memNetd) peer(key [32]byte) (netwire.PeerInfo, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.peers[key]
	return p, ok
}

var rootNow = time.Unix(1_800_000_015, 0)

func newRoot(t *testing.T) (*root, *memNetd) {
	t.Helper()
	db, err := store.Open(storetest.Dir(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	keys, err := seal.New(bytes.Repeat([]byte{4}, seal.KeySize))
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := parseConfig(goodArgs, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	netd := newMemNetd()
	syncer := &grants.Syncer{Store: db, Netd: netd, Now: func() time.Time { return rootNow }, Log: slog.New(slog.DiscardHandler)}
	return &root{cfg: cfg, db: db, keys: keys, netd: netd, set: &adminDevices{}, grants: syncer, sessions: &session.Store{},
		log: slog.New(slog.DiscardHandler), now: func() time.Time { return rootNow }}, netd
}

// readPeers reads every device memNetd holds, as one whole read.
func readPeers(t *testing.T, netd *memNetd) []netwire.PeerInfo {
	t.Helper()
	reply, err := netd.Ask(context.Background(), netwire.Request{Verb: netwire.Peers})
	if err != nil || reply.Status != netwire.OK || reply.More {
		t.Errorf("reading borte-netd's devices: %v, %+v", err, reply.Status)
	}
	return reply.Peers
}

// A read of borte-netd's devices that runs while root adds an admin, after
// the device is enrolled and before the admin is kept, is not adopted:
// Borte finds the device only with its admin, and says whose it is.
func TestRootAddingAnAdminIsNeverAdoptedHalfWay(t *testing.T) {
	r, netd := newRoot(t)
	req, _ := addition(t, "Leyla Aliyeva", "10.77.0.10", 1)
	var during chan error
	netd.after = func(v netwire.Verb) {
		if v != netwire.AddPeer || during != nil {
			return
		}
		mark := r.grants.Mark()
		peers := readPeers(t, netd)
		during = make(chan error, 1)
		go func() { during <- r.grants.Adopt(peers, mark) }()
		// Time enough for the read to be adopted here, if nothing held it.
		time.Sleep(100 * time.Millisecond)
	}
	if reply := r.handle(context.Background(), req); !reply.OK {
		t.Fatalf("refused: %s", reply.Why)
	}
	if during == nil {
		t.Fatal("no read ran during the change")
	}
	if err := <-during; err != nil {
		t.Fatal(err)
	}
	if rs := r.audit(t); len(rs) != 1 || rs[0].Action != "admin-add" {
		t.Fatalf("the read during the change was adopted: %+v", rs)
	}
	// The next read finds the device as Leyla Aliyeva's.
	mark := r.grants.Mark()
	if err := r.grants.Adopt(readPeers(t, netd), mark); err != nil {
		t.Fatal(err)
	}
	rs := r.audit(t)
	if len(rs) != 2 || rs[0].Action != "device-found" || rs[0].Say != "Borte found the device 10.77.0.10 (Leyla Aliyeva's admin device) in borte-netd. "+
		"It reaches the admin pages, and no place until an admin gives it a person." {
		t.Fatalf("%+v", rs)
	}
}

// addition is a request to add an admin whose app shows the code for now.
func addition(t *testing.T, name string, device string, n byte) (rootwire.Request, factor.Seed) {
	t.Helper()
	seed, err := factor.NewSeed()
	if err != nil {
		t.Fatal(err)
	}
	return rootwire.Request{Verb: rootwire.AdminAdd, Name: name, Device: netip.MustParseAddr(device), Key: bytes.Repeat([]byte{n}, 32),
		PSK: true, Seed: seed.Text(), Code: factor.Code(seed, rootNow)}, seed
}

func (r *root) admins(t *testing.T) []admins.Admin {
	t.Helper()
	var all []admins.Admin
	if err := r.db.View(func(tx *bolt.Tx) error {
		var err error
		all, err = admins.List(tx)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return all
}

func (r *root) audit(t *testing.T) []audit.Record {
	t.Helper()
	var all []audit.Record
	if err := r.db.View(func(tx *bolt.Tx) error {
		var err error
		all, err = audit.Newest(tx, 0, 100)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return all
}

func TestRootAddsAnAdminWithTheCodeTheirAppShows(t *testing.T) {
	r, netd := newRoot(t)
	req, _ := addition(t, "Leyla Aliyeva", "10.77.0.10", 1)
	reply := r.handle(context.Background(), req)
	if !reply.OK {
		t.Fatalf("refused: %s", reply.Why)
	}
	if !bytes.Equal(reply.ServerKey, serverKey[:]) || !bytes.Equal(reply.PSK, testPSK[:]) || len(reply.Recovery) != factor.RecoveryCodes {
		t.Fatalf("the reply: %d recovery codes", len(reply.Recovery))
	}
	if _, err := rootwire.EncodeReply(req, reply); err != nil {
		t.Fatalf("the reply does not travel: %v", err)
	}
	// Enrolled, then put in the admin-device set, in that order.
	if got := netd.changed(); !slices.Equal(got, []netwire.Verb{netwire.AddPeer, netwire.AddAdmin}) {
		t.Fatalf("asked borte-netd %v", got)
	}
	if p, ok := netd.peer([32]byte(req.Key)); !ok || !p.Admin || p.Addr != req.Device {
		t.Fatalf("borte-netd holds %+v, %v", p, ok)
	}
	all := r.admins(t)
	if len(all) != 1 || all[0].Name != req.Name || all[0].Device != req.Device || all[0].DeviceKey != [32]byte(req.Key) {
		t.Fatalf("kept %+v", all)
	}
	if !r.set.holds(req.Device, [32]byte(req.Key)) {
		t.Fatal("the admin-device set was not read again")
	}
	records := r.audit(t)
	if len(records) != 1 || records[0].Outcome != audit.Done || records[0].Action != "admin-add" || records[0].Actor != "root" ||
		!strings.Contains(records[0].Say, "Leyla Aliyeva") || !strings.Contains(records[0].Say, "10.77.0.10") {
		t.Fatalf("the audit log: %+v", records)
	}
	if k, ok := telling.KindOf(records[0]); !ok || k != notice.Admin {
		t.Errorf("a new admin goes out as %d, %v", k, ok)
	}
	// A device whose owner made its key gets no preshared key.
	remote, _ := addition(t, "Farid", "10.77.0.11", 2)
	remote.PSK = false
	if reply := r.handle(context.Background(), remote); !reply.OK || reply.PSK != nil {
		t.Fatalf("remote: %+v", reply.Why)
	}
}

// Whatever can be checked is checked before borte-netd changes anything,
// and each refusal is in the audit log.
func TestRootRefusesBeforeBorteNetdChangesAnything(t *testing.T) {
	r, netd := newRoot(t)
	taken, _ := addition(t, "Leyla", "10.77.0.10", 1)
	if reply := r.handle(context.Background(), taken); !reply.OK {
		t.Fatal(reply.Why)
	}
	before := len(netd.changed())
	for name, change := range map[string]func(*rootwire.Request){
		"a code from another step": func(q *rootwire.Request) { q.Code = factor.Code(factor.Seed{1}, rootNow) },
		"a code two steps late": func(q *rootwire.Request) {
			s, _ := factor.ParseSeed(q.Seed)
			q.Code = factor.Code(s, rootNow.Add(-61*time.Second))
		},
		"a name of two lines":        func(q *rootwire.Request) { q.Name = "Far\nid" },
		"a name like a code":         func(q *rootwire.Request) { q.Name = "123456" },
		"a name taken in capitals":   func(q *rootwire.Request) { q.Name = "LEYLA" },
		"another admin's device":     func(q *rootwire.Request) { q.Device = taken.Device },
		"another admin's device key": func(q *rootwire.Request) { q.Key = taken.Key },
		"outside the block":          func(q *rootwire.Request) { q.Device = netip.MustParseAddr("10.78.0.11") },
		"the block's own address":    func(q *rootwire.Request) { q.Device = netip.MustParseAddr("10.77.0.0") },
		"the pages' address":         func(q *rootwire.Request) { q.Device = r.cfg.Pages },
		"the admin address":          func(q *rootwire.Request) { q.Device = r.cfg.Admin },
		"the places' address":        func(q *rootwire.Request) { q.Device = r.cfg.Places },
		"a sign-in key in lowercase": func(q *rootwire.Request) { q.Seed = strings.ToLower(q.Seed) },
		"a short device key":         func(q *rootwire.Request) { q.Key = q.Key[:31] },
	} {
		req, _ := addition(t, "Farid", "10.77.0.11", 2)
		change(&req)
		records := len(r.audit(t))
		reply := r.handle(context.Background(), req)
		if reply.OK || reply.Why == "" {
			t.Errorf("%s: taken", name)
			continue
		}
		if got := len(netd.changed()); got != before {
			t.Errorf("%s: borte-netd was asked to change something: %v", name, netd.changed()[before:])
		}
		if got := r.audit(t); len(got) != records+1 || got[0].Outcome != audit.Refused || got[0].Action != "admin-add" {
			t.Errorf("%s: the refusal is not in the audit log", name)
		}
		if _, err := rootwire.EncodeReply(req, reply); err != nil && name != "a short device key" {
			t.Errorf("%s: the refusal does not travel: %v", name, err)
		}
	}
	if got := r.admins(t); len(got) != 1 {
		t.Fatalf("%d admins", len(got))
	}
}

// After borte-netd enrolled the device, a step that fails removes it again,
// and no admin is kept.
func TestRootUndoesTheEnrolmentWhenALaterStepFails(t *testing.T) {
	for name, c := range map[string]struct {
		break_ func(*root, *memNetd)
		undone bool
	}{
		"the admin-device set refuses":   {func(_ *root, m *memNetd) { m.status[netwire.AddAdmin] = netwire.Failed }, true},
		"the admin-device set is silent": {func(_ *root, m *memNetd) { m.silent[netwire.AddAdmin] = true }, true},
		"the store refuses the admin":    {func(r *root, _ *memNetd) { r.keys = nil }, true},
		"and the removal fails too": {func(_ *root, m *memNetd) {
			m.status[netwire.AddAdmin] = netwire.Failed
			m.status[netwire.RemovePeer] = netwire.Failed
		}, false},
	} {
		r, netd := newRoot(t)
		c.break_(r, netd)
		req, _ := addition(t, "Leyla", "10.77.0.10", 1)
		reply := r.handle(context.Background(), req)
		if reply.OK || reply.PSK != nil || reply.Recovery != nil {
			t.Errorf("%s: taken", name)
			continue
		}
		_, enrolled := netd.peer([32]byte(req.Key))
		if c.undone && (enrolled || !strings.Contains(reply.Why, "removed again")) {
			t.Errorf("%s: the device stays (%s)", name, reply.Why)
		}
		if !c.undone && !strings.Contains(reply.Why, "borte device revoke 10.77.0.10") {
			t.Errorf("%s: root is not told how to remove it: %s", name, reply.Why)
		}
		if len(r.admins(t)) != 0 {
			t.Errorf("%s: an admin was kept", name)
		}
		if got := r.audit(t); len(got) != 1 || got[0].Outcome != audit.Refused {
			t.Errorf("%s: the audit log holds %+v", name, got)
		}
	}
}

func TestRootRemovesAnAdmin(t *testing.T) {
	r, netd := newRoot(t)
	leyla, _ := addition(t, "Leyla", "10.77.0.10", 1)
	farid, _ := addition(t, "Farid", "10.77.0.11", 2)
	for _, q := range []rootwire.Request{leyla, farid} {
		if reply := r.handle(context.Background(), q); !reply.OK {
			t.Fatal(reply.Why)
		}
	}
	// Each has a session open on the admin pages.
	ids := map[string]admins.Admin{}
	for _, a := range r.admins(t) {
		ids[a.Name] = a
		if _, _, err := r.sessions.Start(a.ID, a.Device, a.DeviceKey, time.Now(), true); err != nil {
			t.Fatal(err)
		}
	}
	// Leyla leaves the admin devices; her device stays enrolled.
	reply := r.handle(context.Background(), rootwire.Request{Verb: rootwire.AdminRemove, Name: "leyla"})
	if !reply.OK || reply.Device != leyla.Device || reply.Fate != rootwire.LeftSet {
		t.Fatalf("removing Leyla: %s, %s", reply.Why, reply.Fate)
	}
	if p, ok := netd.peer([32]byte(leyla.Key)); !ok || p.Admin {
		t.Fatalf("Leyla's device: %+v, %v", p, ok)
	}
	if r.set.has(leyla.Device) {
		t.Fatal("the set still holds Leyla's device")
	}
	if r.sessions.Open(ids["Leyla"].ID, time.Now()) || !r.sessions.Open(ids["Farid"].ID, time.Now()) {
		t.Fatal("removing Leyla did not end her session alone")
	}
	// Farid's removal, with his device revoked.
	reply = r.handle(context.Background(), rootwire.Request{Verb: rootwire.AdminRemove, Name: "Farid", Revoke: true})
	if !reply.OK || reply.Fate != rootwire.Revoked {
		t.Fatalf("removing Farid: %s, %s", reply.Why, reply.Fate)
	}
	if _, ok := netd.peer([32]byte(farid.Key)); ok {
		t.Fatal("Farid's device stays enrolled")
	}
	if len(r.admins(t)) != 0 {
		t.Fatal("an admin is left")
	}
	records := r.audit(t)
	if len(records) != 4 ||
		records[1].Say != "Root removed the admin Leyla; their device 10.77.0.10 left the admin-device set and stays enrolled." ||
		records[0].Say != "Root removed the admin Farid and revoked their device 10.77.0.11." {
		t.Fatalf("the audit log: %+v", records)
	}
	// No such admin.
	if reply := r.handle(context.Background(), rootwire.Request{Verb: rootwire.AdminRemove, Name: "Leyla"}); reply.OK {
		t.Fatal("removed twice")
	}
	if got := r.audit(t); got[0].Outcome != audit.Refused {
		t.Fatal("the refusal is not in the audit log")
	}
}

// Leaving the set goes by the device's key: an address another device
// holds now is left alone, and a device already gone needs nothing.
func TestRootRemovesOnlyTheAdminsOwnDeviceFromTheSet(t *testing.T) {
	r, netd := newRoot(t)
	leyla, _ := addition(t, "Leyla", "10.77.0.10", 1)
	if reply := r.handle(context.Background(), leyla); !reply.OK {
		t.Fatal(reply.Why)
	}
	// Behind borted's back, Leyla's device is revoked and another admin
	// device takes her address.
	netd.mu.Lock()
	delete(netd.peers, [32]byte(leyla.Key))
	netd.peers[[32]byte{9}] = netwire.PeerInfo{Key: [32]byte{9}, Addr: leyla.Device, Admin: true}
	netd.mu.Unlock()
	asked := len(netd.changed())
	if reply := r.handle(context.Background(), rootwire.Request{Verb: rootwire.AdminRemove, Name: "Leyla"}); !reply.OK || reply.Fate != rootwire.WasGone {
		t.Fatalf("%s, %s", reply.Why, reply.Fate)
	}
	if got := netd.changed()[asked:]; len(got) != 0 {
		t.Fatalf("borte-netd was asked %v", got)
	}
	if p, _ := netd.peer([32]byte{9}); !p.Admin {
		t.Fatal("the other device left the admin-device set")
	}
	if got := r.audit(t)[0].Say; got != "Root removed the admin Leyla; their device 10.77.0.10 was no longer enrolled." {
		t.Fatalf("the audit log says %q", got)
	}
}

// Root and the audit log are told what became of the admin's device: out
// of the set already and still enrolled, gone before root asked, or gone
// between borted's read of borte-netd's devices and the removal.
func TestRootSaysWhatBecameOfTheAdminsDevice(t *testing.T) {
	for name, tc := range map[string]struct {
		before func(m *memNetd, key [32]byte)
		revoke bool
		fate   rootwire.Fate
		say    string
		stays  bool // the device stays enrolled
		asks   []netwire.Verb
	}{
		"out of the set already": {
			before: func(m *memNetd, key [32]byte) { p := m.peers[key]; p.Admin = false; m.peers[key] = p },
			fate:   rootwire.WasOut, stays: true,
			say: "Root removed the admin Leyla; their device 10.77.0.10 was already out of the admin-device set and stays enrolled.",
		},
		"revoked before": {
			before: func(m *memNetd, key [32]byte) { delete(m.peers, key) },
			fate:   rootwire.WasGone,
			say:    "Root removed the admin Leyla; their device 10.77.0.10 was no longer enrolled.",
		},
		"revoked before, asked to revoke": {
			before: func(m *memNetd, key [32]byte) { delete(m.peers, key) },
			revoke: true, fate: rootwire.WasGone,
			asks: []netwire.Verb{netwire.RemovePeer},
			say:  "Root removed the admin Leyla; their device 10.77.0.10 was no longer enrolled.",
		},
		"gone after the read": {
			before: func(m *memNetd, _ [32]byte) { m.status[netwire.RemoveAdmin] = netwire.NotFound },
			fate:   rootwire.WasGone, stays: true, // in memory: only the answer says it is gone
			asks: []netwire.Verb{netwire.RemoveAdmin},
			say:  "Root removed the admin Leyla; their device 10.77.0.10 was no longer enrolled.",
		},
	} {
		r, netd := newRoot(t)
		leyla, _ := addition(t, "Leyla", "10.77.0.10", 1)
		if reply := r.handle(context.Background(), leyla); !reply.OK {
			t.Fatal(reply.Why)
		}
		netd.mu.Lock()
		tc.before(netd, [32]byte(leyla.Key))
		netd.mu.Unlock()
		asked := len(netd.changed())
		reply := r.handle(context.Background(), rootwire.Request{Verb: rootwire.AdminRemove, Name: "Leyla", Revoke: tc.revoke})
		if !reply.OK || reply.Device != leyla.Device || reply.Fate != tc.fate {
			t.Errorf("%s: %s, %s, %s", name, reply.Why, reply.Device, reply.Fate)
		}
		if got := r.audit(t)[0].Say; got != tc.say {
			t.Errorf("%s: the audit log says %q", name, got)
		}
		if _, ok := netd.peer([32]byte(leyla.Key)); ok != tc.stays {
			t.Errorf("%s: enrolled %v", name, ok)
		}
		if got := netd.changed()[asked:]; !slices.Equal(got, tc.asks) {
			t.Errorf("%s: borte-netd was asked %v", name, got)
		}
		if len(r.admins(t)) != 0 {
			t.Errorf("%s: the admin was kept", name)
		}
	}
}

func TestRootRemovesNothingWhenBorteNetdIsSilent(t *testing.T) {
	for _, revoke := range []bool{false, true} {
		r, netd := newRoot(t)
		leyla, _ := addition(t, "Leyla", "10.77.0.10", 1)
		if reply := r.handle(context.Background(), leyla); !reply.OK {
			t.Fatal(reply.Why)
		}
		netd.silent[netwire.Peers], netd.silent[netwire.RemoveAdmin], netd.silent[netwire.RemovePeer] = true, true, true
		reply := r.handle(context.Background(), rootwire.Request{Verb: rootwire.AdminRemove, Name: "Leyla", Revoke: revoke})
		if reply.OK || !strings.Contains(reply.Why, "nothing changed") {
			t.Fatalf("revoke %v: %+v", revoke, reply.Why)
		}
		if len(r.admins(t)) != 1 {
			t.Fatalf("revoke %v: the admin was removed", revoke)
		}
	}
	// borte-netd answers, but its devices cannot be read: whose device holds
	// the address is unknown, so the set is left alone.
	r, netd := newRoot(t)
	leyla, _ := addition(t, "Leyla", "10.77.0.10", 1)
	if reply := r.handle(context.Background(), leyla); !reply.OK {
		t.Fatal(reply.Why)
	}
	netd.silent[netwire.Peers] = true
	netd.asked = nil
	reply := r.handle(context.Background(), rootwire.Request{Verb: rootwire.AdminRemove, Name: "Leyla"})
	if reply.OK || !strings.Contains(reply.Why, "nothing changed") || slices.Contains(netd.asked, netwire.RemoveAdmin) || len(r.admins(t)) != 1 {
		t.Fatalf("the devices unread: %+v, asked %v", reply.Why, netd.asked)
	}
}

func TestRootListsAdminsAndWhetherTheirDeviceIsInTheSet(t *testing.T) {
	r, netd := newRoot(t)
	if reply := r.handle(context.Background(), rootwire.Request{Verb: rootwire.AdminList}); !reply.OK || reply.Admins != nil {
		t.Fatalf("no admins: %+v", reply.Why)
	}
	leyla, _ := addition(t, "Leyla", "10.77.0.10", 1)
	farid, _ := addition(t, "Farid", "10.77.0.11", 2)
	for _, q := range []rootwire.Request{leyla, farid} {
		if reply := r.handle(context.Background(), q); !reply.OK {
			t.Fatal(reply.Why)
		}
	}
	// Farid's device is revoked behind borted's back.
	netd.mu.Lock()
	delete(netd.peers, [32]byte(farid.Key))
	netd.mu.Unlock()
	req := rootwire.Request{Verb: rootwire.AdminList}
	reply := r.handle(context.Background(), req)
	if !reply.OK || len(reply.Admins) != 2 {
		t.Fatalf("listed %+v", reply)
	}
	f, l := reply.Admins[0], reply.Admins[1]
	if f.Name != "Farid" || f.InSet || l.Name != "Leyla" || !l.InSet || l.RecoveryLeft != factor.RecoveryCodes || l.Added != rootNow.Unix() {
		t.Fatalf("listed %+v", reply.Admins)
	}
	if _, err := rootwire.EncodeReply(req, reply); err != nil {
		t.Fatal(err)
	}
}

func TestAdminSetTellsDevicesByAddressAndKey(t *testing.T) {
	var a adminDevices
	peers := []netwire.PeerInfo{
		{Addr: netip.MustParseAddr("10.77.0.10"), Key: [32]byte{1}, Admin: true},
		{Addr: netip.MustParseAddr("10.77.0.11"), Key: [32]byte{2}},
	}
	if _, _, err := a.read(context.Background(), askFunc(func(context.Context, netwire.Request) (netwire.Reply, error) {
		return netwire.Reply{Status: netwire.OK, Peers: peers}, nil
	})); err != nil {
		t.Fatal(err)
	}
	if !a.holds(peers[0].Addr, [32]byte{1}) || a.holds(peers[0].Addr, [32]byte{2}) || a.holds(peers[1].Addr, [32]byte{2}) {
		t.Fatal("the set does not tell devices by address and key")
	}
	var empty adminDevices
	if empty.holds(peers[0].Addr, [32]byte{1}) {
		t.Fatal("an unread set holds a device")
	}
}

func TestRootMakesNewRecoveryCodesForAnAdmin(t *testing.T) {
	r, _ := newRoot(t)
	req, _ := addition(t, "Leyla Aliyeva", "10.77.0.10", 1)
	first := r.handle(context.Background(), req)
	if !first.OK {
		t.Fatalf("refused: %s", first.Why)
	}
	reply := r.handle(context.Background(), rootwire.Request{Verb: rootwire.AdminCodes, Name: "leyla aliyeva"})
	if !reply.OK || len(reply.Recovery) != factor.RecoveryCodes || reply.Recovery[0] == first.Recovery[0] {
		t.Fatalf("%d codes, %q", len(reply.Recovery), reply.Why)
	}
	if _, err := rootwire.EncodeReply(rootwire.Request{Verb: rootwire.AdminCodes, Name: "Leyla"}, reply); err != nil {
		t.Error(err)
	}
	log := r.audit(t)
	if got := log[0]; got.Actor != "root" || got.Action != "admin-codes" || got.Outcome != audit.Done ||
		got.Say != "Root made ten new recovery codes for the admin Leyla Aliyeva. None of the earlier ones works any more." {
		t.Errorf("%+v", got)
	}
	if k, ok := telling.KindOf(log[0]); !ok || k != notice.AdminCodes {
		t.Errorf("new recovery codes go out as %d, %v", k, ok)
	}
	for _, c := range reply.Recovery {
		for _, rec := range log {
			if strings.Contains(rec.Say, c) {
				t.Error("the audit log holds a recovery code")
			}
		}
	}
	if reply := r.handle(context.Background(), rootwire.Request{Verb: rootwire.AdminCodes, Name: "Farid"}); reply.OK || reply.Why != admins.ErrNotFound.Error() {
		t.Errorf("an admin who is not there: %+v", reply)
	}
	if got := r.audit(t)[0]; got.Outcome != audit.Refused || got.Say != "Root's request for new recovery codes for the admin Farid was refused: no admin has that name." {
		t.Errorf("%+v", got)
	}
	// What is no admin's name does not reach the log.
	if reply := r.handle(context.Background(), rootwire.Request{Verb: rootwire.AdminCodes, Name: " Farid"}); reply.OK {
		t.Error("codes for no one")
	}
	if got := r.audit(t)[0]; got.Outcome != audit.Refused || got.Say != "Root's request for new recovery codes was refused: no admin has that name." {
		t.Errorf("%+v", got)
	}
	if err := r.db.Close(); err != nil {
		t.Fatal(err)
	}
	if reply := r.handle(context.Background(), rootwire.Request{Verb: rootwire.AdminCodes, Name: "Leyla Aliyeva"}); reply.OK || reply.Recovery != nil {
		t.Error("codes that were not kept were given to root")
	}
}
