//go:build linux

package kernel

import (
	"context"
	"net/netip"
	"os"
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
	fw, err := firewall.New(firewall.Config{Interface: "wg0", Block: block, Pages: pages, Admin: admin, Places: places, ProxyUID: 981}, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	defer fw.Close()
	keyDir := t.TempDir()
	if err := os.Chmod(keyDir, 0o700); err != nil { // t.TempDir makes it 0755, which the key store refuses
		t.Fatal(err)
	}
	wg, err := wireguard.Open(wireguard.Config{Interface: "wg0", ListenPort: 51820, MTU: 1420, Block: block,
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
	if r := do(netwire.Request{Verb: netwire.Unlock, Addr: dev, Until: time.Now().Add(time.Hour).Unix()}); r.Status != netwire.OK {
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
