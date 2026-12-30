//go:build linux

package wireguard

import (
	"bytes"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/jsimonetti/rtnetlink/v2"
	"github.com/ti-mo/conntrack"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/denyfirst/borte/internal/netd"
)

// kernel skips unless the test runs as root in a network namespace of its
// own, as CI runs it: `sudo unshare --net` with BORTE_KERNEL_TESTS=1.
func kernel(t *testing.T) Config {
	t.Helper()
	if os.Getenv("BORTE_KERNEL_TESTS") != "1" || os.Geteuid() != 0 {
		t.Skip("kernel tests run only as root in a fresh network namespace (BORTE_KERNEL_TESTS=1)")
	}
	cfg := good
	cfg.Addresses = append([]netip.Addr(nil), good.Addresses...)
	// t.TempDir makes its directory 0755; the key store rightly refuses that.
	cfg.KeyDir = t.TempDir()
	if err := os.Chmod(cfg.KeyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	return cfg
}

func open(t *testing.T, cfg Config) *Device {
	t.Helper()
	d, err := Open(cfg)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(d.Close)
	return d
}

func device(t *testing.T, name string) *wgtypes.Device {
	t.Helper()
	c, err := wgctrl.New()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	dev, err := c.Device(name)
	if err != nil {
		t.Fatal(err)
	}
	return dev
}

func addresses(t *testing.T, d *Device) []netip.Prefix {
	t.Helper()
	all, err := d.rt.Address.List()
	if err != nil {
		t.Fatal(err)
	}
	var out []netip.Prefix
	for _, m := range all {
		if m.Index == d.index && m.Attributes != nil {
			a, _ := netip.AddrFromSlice(m.Attributes.Address)
			out = append(out, netip.PrefixFrom(a.Unmap(), int(m.PrefixLength)))
		}
	}
	slices.SortFunc(out, func(a, b netip.Prefix) int { return a.Addr().Compare(b.Addr()) })
	return out
}

func TestKernelOpensTheTunnelAndKeepsItsKey(t *testing.T) {
	cfg := kernel(t)
	d := open(t, cfg)
	dev := device(t, cfg.Interface)
	if dev.ListenPort != cfg.ListenPort || dev.PrivateKey.PublicKey() != wgtypes.Key(d.PublicKey()) || len(dev.Peers) != 0 {
		t.Fatalf("device: port %d, peers %d", dev.ListenPort, len(dev.Peers))
	}
	want := []netip.Prefix{netip.MustParsePrefix("10.77.0.1/24"), netip.MustParsePrefix("10.77.0.2/32"), netip.MustParsePrefix("10.77.0.3/32")}
	if got := addresses(t, d); !slices.Equal(got, want) {
		t.Fatalf("addresses %v, want %v", got, want)
	}
	link, err := d.rt.Link.Get(d.index)
	if err != nil || link.Attributes.MTU != uint32(cfg.MTU) || link.Flags&unix.IFF_UP == 0 { // #nosec G115 -- 1420.
		t.Fatalf("link: %+v, %v", link.Attributes, err)
	}
	info, err := os.Stat(filepath.Join(cfg.KeyDir, KeyFile))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("key file: %v, %v", info, err)
	}

	// An address that is not ours is removed on the next start, and the key
	// survives the restart.
	stray := netip.MustParseAddr("10.77.0.99")
	if err := d.rt.Address.New(&rtnetlink.AddressMessage{Family: unix.AF_INET, PrefixLength: 32, Index: d.index,
		Attributes: &rtnetlink.AddressAttributes{Address: stray.AsSlice(), Local: stray.AsSlice()}}); err != nil {
		t.Fatal(err)
	}
	before := d.PublicKey()
	d.Close()
	d2 := open(t, cfg)
	if d2.PublicKey() != before {
		t.Fatal("the server key changed across a restart")
	}
	if got := addresses(t, d2); !slices.Equal(got, want) {
		t.Fatalf("after restart: addresses %v, want %v", got, want)
	}
}

// TestKernelSaysWhereTheTunnelListens: only a tunnel that is up listens, on
// its own port, and one that is not there is no error.
func TestKernelSaysWhereTheTunnelListens(t *testing.T) {
	cfg := kernel(t)
	if got, err := Listens("borte-none"); err != nil || got != 0 {
		t.Errorf("none of that name: port %d, %v", got, err)
	}
	says := func(when string, want int) {
		t.Helper()
		if got, err := Listens(cfg.Interface); err != nil || got != want {
			t.Errorf("%s: port %d, %v", when, got, err)
		}
	}
	d := open(t, cfg)
	says("once it is up", cfg.ListenPort)
	if err := d.rt.Link.Set(&rtnetlink.LinkMessage{Index: d.index, Change: unix.IFF_UP}); err != nil {
		t.Fatal(err)
	}
	says("taken down", 0)

	// Another interface that is up is an error, not a tunnel that is down.
	const other = "bortetest1"
	if err := d.rt.Link.New(&rtnetlink.LinkMessage{Family: unix.AF_UNSPEC, Flags: unix.IFF_UP, Change: unix.IFF_UP,
		Attributes: &rtnetlink.LinkAttributes{Name: other, Info: &rtnetlink.LinkInfo{Kind: "dummy"}}}); err != nil {
		t.Fatal(err)
	}
	if got, err := Listens(other); err == nil || got != 0 {
		t.Errorf("no tunnel: port %d, %v", got, err)
	}
	link, err := net.InterfaceByName(other)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.rt.Link.Delete(uint32(link.Index)); err != nil { // #nosec G115 -- the kernel's own index.
		t.Fatal(err)
	}
}

func TestKernelAddsAndRemovesPeers(t *testing.T) {
	cfg := kernel(t)
	d := open(t, cfg)
	peerKey, _ := wgtypes.GeneratePrivateKey()
	psk, _ := wgtypes.GenerateKey()
	dev := netip.MustParseAddr("10.77.0.10")
	add := netd.Change{Op: netd.OpAddPeer, Key: peerKey.PublicKey(), Addr: dev, PSK: psk, HasPSK: true}
	if err := d.ApplyPeers([]netd.Change{add}); err != nil {
		t.Fatal(err)
	}
	peers := device(t, cfg.Interface).Peers
	if len(peers) != 1 || peers[0].PublicKey != peerKey.PublicKey() || peers[0].PresharedKey != psk ||
		len(peers[0].AllowedIPs) != 1 || peers[0].AllowedIPs[0].String() != "10.77.0.10/32" {
		t.Fatalf("peer: %+v", peers)
	}
	remove := netd.Change{Op: netd.OpRemovePeer, Key: peerKey.PublicKey(), Addr: dev}
	for range 2 { // removing a peer that is already gone is harmless
		if err := d.ApplyPeers([]netd.Change{remove}); err != nil {
			t.Fatalf("remove: %v", err)
		}
	}
	if n := len(device(t, cfg.Interface).Peers); n != 0 {
		t.Fatalf("%d peers after removal", n)
	}
	outside := add
	outside.Addr = netip.MustParseAddr("10.78.0.10")
	if err := d.ApplyPeers([]netd.Change{outside}); err == nil || len(device(t, cfg.Interface).Peers) != 0 {
		t.Fatal("a peer outside the tunnel was added")
	}
}

// TestKernelEndsTheTunnelUntilTheNextOpen: Down leaves the interface and its
// key, and no route into the tunnel; the next Open brings all of it back.
func TestKernelEndsTheTunnelUntilTheNextOpen(t *testing.T) {
	cfg := kernel(t)
	d := open(t, cfg)
	before := addresses(t, d)
	up := func() bool {
		t.Helper()
		l, err := net.InterfaceByName(cfg.Interface)
		if err != nil {
			t.Fatal(err)
		}
		return l.Flags&net.FlagUp != 0
	}
	leads := func() bool {
		c, err := net.Dial("udp4", "10.77.0.10:9") // sends nothing: only asks for a route
		if err == nil {
			_ = c.Close()
		}
		return err == nil
	}
	if !up() || !leads() {
		t.Fatal("the tunnel is not up to begin with")
	}
	for range 2 { // again is harmless
		if err := d.Down(); err != nil {
			t.Fatal(err)
		}
		if up() || leads() {
			t.Fatal("the tunnel is still up")
		}
	}
	key := d.PublicKey()
	d.Close()
	d = open(t, cfg)
	if !up() || !leads() || !slices.Equal(addresses(t, d), before) || d.PublicKey() != key {
		t.Fatalf("opened again: up %v, leads %v, %v", up(), leads(), addresses(t, d))
	}
}

// TestKernelKeepsThePeersAcrossAReopen: borte-netd's next start finds the
// last run's peers as they were, so their sessions can go on. Setting a
// peer again changes exactly what the saved state says, its preshared key
// included, and RemovePeers leaves none, for a start that cannot restore.
func TestKernelKeepsThePeersAcrossAReopen(t *testing.T) {
	cfg := kernel(t)
	d := open(t, cfg)
	withPSK, _ := wgtypes.GeneratePrivateKey()
	without, _ := wgtypes.GeneratePrivateKey()
	psk, _ := wgtypes.GenerateKey()
	first, second := netip.MustParseAddr("10.77.0.10"), netip.MustParseAddr("10.77.0.11")
	if err := d.ApplyPeers([]netd.Change{
		{Op: netd.OpAddPeer, Key: withPSK.PublicKey(), Addr: first, PSK: psk, HasPSK: true},
		{Op: netd.OpAddPeer, Key: without.PublicKey(), Addr: second},
	}); err != nil {
		t.Fatal(err)
	}
	d.Close()
	d = open(t, cfg)
	t.Cleanup(func() { _ = d.RemovePeers() }) // the package's other tests share the interface
	peers := map[wgtypes.Key]wgtypes.Peer{}
	for _, p := range device(t, cfg.Interface).Peers {
		peers[p.PublicKey] = p
	}
	one, two := peers[withPSK.PublicKey()], peers[without.PublicKey()]
	if len(peers) != 2 || one.PresharedKey != psk || two.PresharedKey != (wgtypes.Key{}) ||
		len(one.AllowedIPs) != 1 || one.AllowedIPs[0].String() != "10.77.0.10/32" ||
		len(two.AllowedIPs) != 1 || two.AllowedIPs[0].String() != "10.77.0.11/32" {
		t.Fatalf("after a reopen: %+v", peers)
	}

	// The saved state says the first peer has another address and no
	// preshared key: the kernel's copy follows, and keeps no trace of either.
	moved := netip.MustParseAddr("10.77.0.12")
	if err := d.ApplyPeers([]netd.Change{{Op: netd.OpAddPeer, Key: withPSK.PublicKey(), Addr: moved}}); err != nil {
		t.Fatal(err)
	}
	for _, p := range device(t, cfg.Interface).Peers {
		if p.PublicKey == withPSK.PublicKey() && (p.PresharedKey != (wgtypes.Key{}) || len(p.AllowedIPs) != 1 || p.AllowedIPs[0].String() != "10.77.0.12/32") {
			t.Fatalf("set again: %+v", p)
		}
	}

	for range 2 { // removing when there is nothing left is harmless
		if err := d.RemovePeers(); err != nil {
			t.Fatal(err)
		}
	}
	if n := len(device(t, cfg.Interface).Peers); n != 0 {
		t.Fatalf("%d peers after RemovePeers", n)
	}
}

func TestKernelRotatesTheServerKey(t *testing.T) {
	cfg := kernel(t)
	d := open(t, cfg)
	old := d.PublicKey()
	oldFile, _ := os.ReadFile(filepath.Join(cfg.KeyDir, KeyFile)) // #nosec G304 -- the test's own directory.
	pub, err := d.RotateServerKey()
	if err != nil || pub == old || pub != d.PublicKey() {
		t.Fatalf("rotate: %v", err)
	}
	if device(t, cfg.Interface).PublicKey != wgtypes.Key(pub) {
		t.Fatal("the kernel still holds the old key")
	}
	newFile, _ := os.ReadFile(filepath.Join(cfg.KeyDir, KeyFile)) // #nosec G304 -- the test's own directory.
	if bytes.Equal(oldFile, newFile) {
		t.Fatal("the key file was not replaced")
	}
	if _, err := os.Stat(filepath.Join(cfg.KeyDir, KeyFile+".new")); !os.IsNotExist(err) {
		t.Fatal("a temporary key file was left behind")
	}
	d.Close()
	if open(t, cfg).PublicKey() != pub {
		t.Fatal("a restart went back to the old key")
	}
}

func TestKernelDropsOnlyTheRevokedDevicesConnections(t *testing.T) {
	cfg := kernel(t)
	d := open(t, cfg)
	revoked, kept := netip.MustParseAddr("10.77.0.10"), netip.MustParseAddr("10.77.0.11")
	server := netip.MustParseAddr("10.20.1.5")
	for _, src := range []netip.Addr{revoked, kept} {
		if err := d.ct.Create(conntrack.NewFlow(unix.IPPROTO_UDP, 0, src, server, 40000, 53, 120, 0)); err != nil {
			t.Fatalf("creating a flow: %v", err)
		}
	}
	if err := d.DropConnections([]netd.Change{{Op: netd.OpDropConnections, Addr: revoked}}); err != nil {
		t.Fatal(err)
	}
	flows, err := d.ct.Dump(nil)
	if err != nil {
		t.Fatal(err)
	}
	var sources []netip.Addr
	for _, f := range flows {
		sources = append(sources, f.TupleOrig.IP.SourceAddress)
	}
	if slices.Contains(sources, revoked) || !slices.Contains(sources, kept) {
		t.Fatalf("flows left: %v", sources)
	}
}

func TestKernelRefusesAnInterfaceThatIsNotWireGuard(t *testing.T) {
	cfg := kernel(t)
	cfg.Interface = "bortetest0"
	rt, err := rtnetlink.Dial(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()
	if err := rt.Link.New(&rtnetlink.LinkMessage{Family: unix.AF_UNSPEC, Attributes: &rtnetlink.LinkAttributes{
		Name: cfg.Interface, Info: &rtnetlink.LinkInfo{Kind: "dummy"}}}); err != nil {
		t.Fatal(err)
	}
	if d, err := Open(cfg); err == nil {
		d.Close()
		t.Fatal("a dummy interface was taken for the tunnel")
	}
}

func TestKernelLosesTheTunnelAndNoOtherInterface(t *testing.T) {
	cfg := kernel(t)
	if err := Remove(cfg.Interface); err != nil {
		t.Fatalf("with no tunnel to remove: %v", err)
	}
	open(t, cfg)
	rt, err := rtnetlink.Dial(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()
	if err := rt.Link.New(&rtnetlink.LinkMessage{Family: unix.AF_UNSPEC, Attributes: &rtnetlink.LinkAttributes{Name: "br-lab", Info: &rtnetlink.LinkInfo{Kind: "bridge"}}}); err != nil {
		t.Fatal(err)
	}
	if err := Remove(cfg.Interface); err != nil {
		t.Fatal(err)
	}
	if err := Remove("br-lab"); err == nil {
		t.Error("an interface that is not WireGuard was removed")
	}
	links, err := rt.Link.List()
	if err != nil {
		t.Fatal(err)
	}
	bridge := false
	for _, l := range links {
		if l.Attributes.Name == cfg.Interface {
			t.Error("the tunnel is still there")
		}
		if l.Attributes.Name == "br-lab" {
			bridge = true
			_ = rt.Link.Delete(l.Index)
		}
	}
	if !bridge {
		t.Error("the bridge is gone")
	}
}
