//go:build linux

package kernel

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/nftables"
	"github.com/ti-mo/conntrack"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/denyfirst/borte/internal/ceiling"
	"github.com/denyfirst/borte/internal/firewall"
	"github.com/denyfirst/borte/internal/netd"
	"github.com/denyfirst/borte/internal/netwire"
	"github.com/denyfirst/borte/internal/wgconf"
	"github.com/denyfirst/borte/internal/wireguard"
)

// TestKernelRevokesInFourStepsForReal drives the real engine against the
// real kernel in a fresh network namespace: enrol a device with a preshared
// key, grant and unlock it, then revoke it, and read back from the kernel
// that its peer, its set elements and its connections are gone.
func TestKernelRevokesInFourStepsForReal(t *testing.T) {
	if os.Getenv("BORTE_KERNEL_TESTS") != "1" || os.Geteuid() != 0 {
		t.Skip("kernel tests run only as root in a fresh network namespace (BORTE_KERNEL_TESTS=1)")
	}
	block := netip.MustParsePrefix("10.77.0.0/24")
	pages, admin, places := netip.MustParseAddr("10.77.0.1"), netip.MustParseAddr("10.77.0.2"), netip.MustParseAddr("10.77.0.3")
	fw, err := firewall.New(firewall.Config{Interface: "wg0", MTU: wgconf.MTU, Block: block, Pages: pages, Admin: admin, Places: places, ProxyUID: 981, CertdUID: 983, NoticeUID: 984, UpdatesUID: 985}, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	defer fw.Close()
	keyDir := t.TempDir()
	if err := os.Chmod(keyDir, 0o700); err != nil { // t.TempDir makes it 0755, which the key store refuses
		t.Fatal(err)
	}
	wg, err := wireguard.Open(wireguard.Config{Interface: "wg0", ListenPort: 51820, MTU: wgconf.MTU, Block: block,
		Addresses: []netip.Addr{pages, admin, places}, KeyDir: keyDir})
	if err != nil {
		t.Fatal(err)
	}
	defer wg.Close()
	c, err := ceiling.Parse([]byte("borte-ceiling v1\nallow 10.20.0.0/16 tcp 22,443\n"))
	if err != nil {
		t.Fatal(err)
	}
	e, err := netd.NewEngine(c, netd.Tunnel{Block: block, Gateway: []netip.Addr{pages, admin, places}}, wg.PublicKey(),
		&Kernel{Firewall: fw, WireGuard: wg}, time.Now, nil)
	if err != nil {
		t.Fatal(err)
	}
	do := func(r netwire.Request) netwire.Reply { return e.Handle(context.Background(), r.Verb.Socket(), r) }

	peer, _ := wgtypes.GeneratePrivateKey()
	dev := netip.MustParseAddr("10.77.0.10")
	if r := do(netwire.Request{Verb: netwire.AddPeer, Key: peer.PublicKey(), Addr: dev, WithPSK: true}); r.Status != netwire.OK || r.ServerKey != wg.PublicKey() {
		t.Fatalf("AddPeer: %+v", r)
	}
	grant := netwire.Request{Verb: netwire.Grant, Addr: dev, Proto: ceiling.TCP, Network: netip.MustParsePrefix("10.20.1.0/24"),
		Ports: []ceiling.PortRange{{First: 22, Last: 22}}, NeedsUnlock: true}
	if r := do(grant); r.Status != netwire.OK {
		t.Fatalf("Grant: %+v", r)
	}
	if r := do(netwire.Request{Verb: netwire.Unlock, Key: peer.PublicKey(), Addr: dev, Until: time.Now().Add(time.Hour).Unix()}); r.Status != netwire.OK {
		t.Fatalf("Unlock: %+v", r)
	}
	outside := grant
	outside.Ports = []ceiling.PortRange{{First: 3389, Last: 3389}}
	if r := do(outside); r.Status != netwire.Refused {
		t.Fatalf("a grant outside the ceiling: %+v", r)
	}

	ct, err := conntrack.Dial(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ct.Close()
	if err := ct.Create(conntrack.NewFlow(unix.IPPROTO_TCP, conntrack.StatusConfirmed, dev, netip.MustParseAddr("10.20.1.5"), 41000, 22, 300, 0)); err != nil {
		t.Fatalf("creating a flow: %v", err)
	}

	counts := func() (peers, locked, unlocked, flows int) {
		wc, err := wgctrl.New()
		if err != nil {
			t.Fatal(err)
		}
		defer wc.Close()
		d, err := wc.Device("wg0")
		if err != nil {
			t.Fatal(err)
		}
		nc, err := nftables.New()
		if err != nil {
			t.Fatal(err)
		}
		table := &nftables.Table{Name: firewall.TableName, Family: nftables.TableFamilyINet}
		for name, n := range map[string]*int{"grants_locked": &locked, "unlocked": &unlocked} {
			s, err := nc.GetSetByName(table, name)
			if err != nil {
				t.Fatal(err)
			}
			els, err := nc.GetSetElements(s)
			if err != nil {
				t.Fatal(err)
			}
			*n = len(els)
		}
		fl, err := ct.Dump(nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range fl {
			if f.TupleOrig.IP.SourceAddress == dev {
				flows++
			}
		}
		return len(d.Peers), locked, unlocked, flows
	}
	if p, l, u, f := counts(); p != 1 || l != 1 || u != 1 || f != 1 {
		t.Fatalf("before revocation: peers %d, locked grants %d, unlocked %d, flows %d", p, l, u, f)
	}

	if r := do(netwire.Request{Verb: netwire.RemovePeer, Key: peer.PublicKey()}); r.Status != netwire.OK {
		t.Fatalf("RemovePeer: %+v", r)
	}
	if p, l, u, f := counts(); p != 0 || l != 0 || u != 0 || f != 0 {
		t.Fatalf("after revocation: peers %d, locked grants %d, unlocked %d, flows %d", p, l, u, f)
	}
	if r := do(netwire.Request{Verb: netwire.AddPeer, Key: peer.PublicKey(), Addr: dev}); r.Status != netwire.Invalid {
		t.Fatalf("the quarantined address was reused at once: %+v", r)
	}

	// Everyone out: a new server key in the kernel and in the reply.
	other, _ := wgtypes.GeneratePrivateKey()
	do(netwire.Request{Verb: netwire.AddPeer, Key: other.PublicKey(), Addr: netip.MustParseAddr("10.77.0.11")})
	old := wg.PublicKey()
	r := do(netwire.Request{Verb: netwire.RotateServerKey})
	if r.Status != netwire.OK || r.ServerKey == old || r.ServerKey != wg.PublicKey() {
		t.Fatalf("RotateServerKey: %+v", r)
	}
	if p, _, _, _ := counts(); p != 0 {
		t.Fatalf("%d peers after everyone out", p)
	}
}

// TestKernelRestoresTheSavedStateAfterARestart saves through the real file
// store, then starts over as borte-netd does: a fresh table, the tunnel as
// the last run left it, a new engine restored from the file. The device's
// peer, its preshared key and its grant must be back in the kernel, and a
// peer the file does not hold must be gone. A damaged file leaves no peer.
func TestKernelRestoresTheSavedStateAfterARestart(t *testing.T) {
	try, store := restarts(t, netip.MustParsePrefix("10.77.0.0/24"))
	start := func() (*netd.Engine, func()) {
		e, stop, err := try()
		if err != nil {
			t.Fatal(err)
		}
		return e, stop
	}

	e, stop := start()
	peer, _ := wgtypes.GeneratePrivateKey()
	dev := netip.MustParseAddr("10.77.0.10")
	r := e.Handle(context.Background(), netwire.MainSocket, netwire.Request{Verb: netwire.AddPeer, Key: peer.PublicKey(), Addr: dev, WithPSK: true})
	if r.Status != netwire.OK {
		t.Fatalf("AddPeer: %+v", r)
	}
	grant := netwire.Request{Verb: netwire.Grant, Addr: dev, Proto: ceiling.TCP, Network: netip.MustParsePrefix("10.20.1.0/24"),
		Ports: []ceiling.PortRange{{First: 22, Last: 22}}}
	if g := e.Handle(context.Background(), netwire.MainSocket, grant); g.Status != netwire.OK {
		t.Fatalf("Grant: %+v", g)
	}
	wc, err := wgctrl.New()
	if err != nil {
		t.Fatal(err)
	}
	defer wc.Close()
	// A peer only the kernel holds, as a change the kernel took and the
	// engine then gave up would leave.
	stray, _ := wgtypes.GeneratePrivateKey()
	if err := wc.ConfigureDevice("wg0", wgtypes.Config{Peers: []wgtypes.PeerConfig{{PublicKey: stray.PublicKey(),
		AllowedIPs: []net.IPNet{{IP: net.IPv4(10, 77, 0, 99), Mask: net.CIDRMask(32, 32)}}}}}); err != nil {
		t.Fatal(err)
	}
	stop()

	_, stop = start() // the restart
	d, err := wc.Device("wg0")
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Peers) != 1 || d.Peers[0].PublicKey != peer.PublicKey() || d.Peers[0].PresharedKey != wgtypes.Key(r.PSK) {
		t.Fatalf("after the restart: %d peers, want only the saved one", len(d.Peers))
	}
	nc, err := nftables.New()
	if err != nil {
		t.Fatal(err)
	}
	s, err := nc.GetSetByName(&nftables.Table{Name: firewall.TableName, Family: nftables.TableFamilyINet}, "grants")
	if err != nil {
		t.Fatal(err)
	}
	if els, err := nc.GetSetElements(s); err != nil || len(els) != 1 {
		t.Fatalf("after the restart: %d grant elements, %v", len(els), err)
	}

	// A damaged file: the start fails, and no peer of the last run stays
	// inside.
	stop()
	if err := os.WriteFile(filepath.Join(store.Dir, netd.StateFile), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, stop, err = try()
	defer stop()
	if !errors.Is(err, netd.ErrSnapshot) {
		t.Fatalf("a damaged file: %v, want refused", err)
	}
	if d, err := wc.Device("wg0"); err != nil || len(d.Peers) != 0 {
		t.Fatalf("after a damaged file: %+v, %v; want no peer", d, err)
	}
}

// restarts returns what starts over as borte-netd does, and where the
// state is kept in between.
func restarts(t *testing.T, block netip.Prefix) (try func() (*netd.Engine, func(), error), store netd.FileStore) {
	t.Helper()
	if os.Getenv("BORTE_KERNEL_TESTS") != "1" || os.Geteuid() != 0 {
		t.Skip("kernel tests run only as root in a fresh network namespace (BORTE_KERNEL_TESTS=1)")
	}
	gateway := []netip.Addr{block.Addr().Next()}
	gateway = append(gateway, gateway[0].Next(), gateway[0].Next().Next())
	stateDir := t.TempDir()
	if err := os.Chmod(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	limit, err := ceiling.Parse([]byte("borte-ceiling v1\nallow 10.20.0.0/16 tcp 22\n"))
	if err != nil {
		t.Fatal(err)
	}
	store = netd.FileStore{Dir: stateDir, Owner: uint32(os.Geteuid())} // #nosec G115 -- a Linux UID fits in uint32.
	return func() (*netd.Engine, func(), error) {
		fw, err := firewall.New(firewall.Config{Interface: "wg0", MTU: wgconf.MTU, Block: block, Pages: gateway[0], Admin: gateway[1], Places: gateway[2], ProxyUID: 981, CertdUID: 983, NoticeUID: 984, UpdatesUID: 985}, time.Now)
		if err != nil {
			t.Fatal(err)
		}
		wg, err := wireguard.Open(wireguard.Config{Interface: "wg0", ListenPort: 51820, MTU: wgconf.MTU, Block: block, Addresses: gateway, KeyDir: stateDir})
		if err != nil {
			t.Fatal(err)
		}
		stop := func() { wg.Close(); _ = fw.Close() }
		e, err := netd.NewEngine(limit, netd.Tunnel{Block: block, Gateway: gateway}, wg.PublicKey(), &Kernel{Firewall: fw, WireGuard: wg}, time.Now, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := e.Resume(store); err != nil {
			return nil, stop, err
		}
		e.SetStore(store)
		return e, stop, nil
	}, store
}

// TestKernelRestoresManyDevicesAfterARestart: a start brings back every device
// and every grant in one transaction, however many there are. The kernel
// answers each of them before the first answer is read, and a new connection
// to it has room for some 270.
func TestKernelRestoresManyDevicesAfterARestart(t *testing.T) {
	const devices = 512
	try, store := restarts(t, netip.MustParsePrefix("10.64.0.0/16"))
	e, stop, err := try()
	if err != nil {
		t.Fatal(err)
	}
	// Only the last change is saved, and it saves the whole state.
	e.SetStore(nil)
	defer func() { stop() }()
	addr := netip.MustParseAddr("10.64.1.0")
	for i := range devices {
		if i == devices-1 {
			e.SetStore(store)
		}
		key, _ := wgtypes.GeneratePrivateKey()
		addr = addr.Next()
		for _, r := range []netwire.Request{
			{Verb: netwire.AddPeer, Key: key.PublicKey(), Addr: addr, WithPSK: true},
			{Verb: netwire.Grant, Addr: addr, Proto: ceiling.TCP, Network: netip.MustParsePrefix("10.20.1.0/24"), Ports: []ceiling.PortRange{{First: 22, Last: 22}}},
			{Verb: netwire.Grant, Addr: addr, Proto: ceiling.TCP, Network: netip.MustParsePrefix("10.20.2.0/24"), Ports: []ceiling.PortRange{{First: 22, Last: 22}}, NeedsUnlock: true},
		} {
			if got := e.Handle(context.Background(), netwire.MainSocket, r); got.Status != netwire.OK {
				t.Fatalf("device %d, verb %d: %v", i, r.Verb, got.Status)
			}
		}
	}
	stop()

	_, stop, err = try()
	if err != nil {
		t.Fatal(err)
	}
	wc, err := wgctrl.New()
	if err != nil {
		t.Fatal(err)
	}
	defer wc.Close()
	if d, err := wc.Device("wg0"); err != nil || len(d.Peers) != devices {
		t.Fatalf("after the restart: %d devices, %v; want %d", len(d.Peers), err, devices)
	}
	nc, err := nftables.New()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"grants", "grants_locked"} {
		set, err := nc.GetSetByName(&nftables.Table{Name: firewall.TableName, Family: nftables.TableFamilyINet}, name)
		if err != nil {
			t.Fatal(err)
		}
		if els, err := nc.GetSetElements(set); err != nil || len(els) != devices {
			t.Fatalf("after the restart: %d in %s, %v; want %d", len(els), name, err, devices)
		}
	}
}
