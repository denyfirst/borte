//go:build linux

package lab

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jsimonetti/rtnetlink/v2"
	"github.com/jsimonetti/rtnetlink/v2/driver"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/denyfirst/borte/internal/ceiling"
	"github.com/denyfirst/borte/internal/firewall"
	"github.com/denyfirst/borte/internal/kernel"
	"github.com/denyfirst/borte/internal/netd"
	"github.com/denyfirst/borte/internal/netwire"
	"github.com/denyfirst/borte/internal/wgconf"
	"github.com/denyfirst/borte/internal/wireguard"
)

// The lab's addresses. Documentation ranges stand for the internet.
var (
	block        = netip.MustParsePrefix("10.77.0.0/24")
	pages        = netip.MustParseAddr("10.77.0.1")
	admin        = netip.MustParseAddr("10.77.0.2")
	places       = netip.MustParseAddr("10.77.0.3")
	behindNet    = netip.MustParsePrefix("10.20.0.0/16") // what the ceiling allows
	host1        = netip.MustParseAddr("10.20.1.5")      // a machine behind the gate
	host2        = netip.MustParseAddr("10.20.2.5")      // the same machine on a second network in the ceiling
	gateLAN      = netip.MustParseAddr("10.20.1.1")      // the gate's own address on the network behind
	gateLAN2     = netip.MustParseAddr("10.20.2.1")
	public       = netip.MustParseAddr("203.0.113.1") // the gate's address that the stranger sees
	strangerAddr = netip.MustParseAddr("203.0.113.2")
	metadata     = netip.MustParseAddr("169.254.169.254") // a cloud platform's metadata endpoint, reached through the network behind
	everywhere   = netip.IPv4Unspecified()
	defaultRoute = netip.MustParsePrefix("0.0.0.0/0")
)

const (
	wgPort      = 51820
	ceilingText = "borte-ceiling v1\nallow 10.20.0.0/16 tcp 22,443\nallow 10.20.0.0/16 udp 53\n"
	// quiet is how long a probe that must be dropped is given to arrive.
	quiet = time.Second
	// patience is how long a probe that must arrive may take, the
	// WireGuard handshake included.
	patience = 3 * time.Second
)

// ns is a network namespace, held by a file descriptor only.
type ns struct {
	name string
	fd   int
	rt   *rtnetlink.Conn
}

// onThread runs f on a locked thread and waits for it. The thread is never
// unlocked, so it ends with its goroutine: a thread that joined another
// namespace never runs anything else.
func onThread(f func() error) error {
	errc := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		errc <- f()
	}()
	return <-errc
}

// in runs f inside n. Sockets and netlink connections f opens stay in n
// after it returns, whichever thread uses them later.
func (n *ns) in(f func() error) error {
	return onThread(func() error {
		if err := unix.Setns(n.fd, unix.CLONE_NEWNET); err != nil {
			return fmt.Errorf("joining %s: %w", n.name, err)
		}
		return f()
	})
}

func newNS(t *testing.T, name string) *ns {
	t.Helper()
	n := &ns{name: name, fd: -1}
	err := onThread(func() (err error) {
		if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
			return err
		}
		n.fd, err = unix.Open("/proc/thread-self/ns/net", unix.O_RDONLY|unix.O_CLOEXEC, 0)
		return err
	})
	if err != nil {
		t.Fatalf("making the namespace %s: %v", name, err)
	}
	t.Cleanup(func() { _ = unix.Close(n.fd) })
	if err := n.in(func() (err error) { n.rt, err = rtnetlink.Dial(nil); return err }); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	t.Cleanup(func() { _ = n.rt.Close() })
	n.up(t, "lo")
	return n
}

func (n *ns) index(t *testing.T, name string) uint32 {
	t.Helper()
	links, err := n.rt.Link.List()
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range links {
		if l.Attributes != nil && l.Attributes.Name == name {
			return l.Index
		}
	}
	t.Fatalf("%s has no interface %s", n.name, name)
	return 0
}

func (n *ns) up(t *testing.T, name string) {
	t.Helper()
	err := n.rt.Link.Set(&rtnetlink.LinkMessage{Family: unix.AF_UNSPEC, Index: n.index(t, name), Flags: unix.IFF_UP, Change: unix.IFF_UP})
	if err != nil {
		t.Fatalf("%s: bringing %s up: %v", n.name, name, err)
	}
}

func (n *ns) addr(t *testing.T, name string, p netip.Prefix) {
	t.Helper()
	ip := net.IP(p.Addr().AsSlice())
	err := n.rt.Address.New(&rtnetlink.AddressMessage{Family: unix.AF_INET, PrefixLength: uint8(p.Bits()), Index: n.index(t, name),
		Attributes: &rtnetlink.AddressAttributes{Address: ip, Local: ip}})
	if err != nil {
		t.Fatalf("%s: %s on %s: %v", n.name, p, name, err)
	}
}

// route adds a route to dst through dev, by way of via when it is set.
func (n *ns) route(t *testing.T, dst netip.Prefix, via netip.Addr, dev string) {
	t.Helper()
	attrs := rtnetlink.RouteAttributes{OutIface: n.index(t, dev)}
	if dst.Bits() > 0 {
		attrs.Dst = net.IP(dst.Addr().AsSlice())
	}
	scope := uint8(unix.RT_SCOPE_LINK)
	if via.IsValid() {
		attrs.Gateway = net.IP(via.AsSlice())
		scope = unix.RT_SCOPE_UNIVERSE
	}
	err := n.rt.Route.Add(&rtnetlink.RouteMessage{Family: unix.AF_INET, DstLength: uint8(dst.Bits()), Table: unix.RT_TABLE_MAIN,
		Protocol: unix.RTPROT_STATIC, Scope: scope, Type: unix.RTN_UNICAST, Attributes: attrs})
	if err != nil {
		t.Fatalf("%s: a route to %s: %v", n.name, dst, err)
	}
}

func (n *ns) sysctl(t *testing.T, key, value string) {
	t.Helper()
	if err := n.in(func() error { return os.WriteFile("/proc/sys/"+key, []byte(value), 0) }); err != nil {
		t.Fatalf("%s: %s: %v", n.name, key, err)
	}
}

// received is how many IPv4 packets n has taken in, from its own
// /proc/net/snmp. Filtered packets count: the count is taken before any
// firewall hook.
func (n *ns) received(t *testing.T) uint64 {
	t.Helper()
	var data []byte
	if err := n.in(func() (err error) { data, err = os.ReadFile("/proc/thread-self/net/snmp"); return err }); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(data), "\n")
	for i := 0; i+1 < len(lines); i++ {
		if !strings.HasPrefix(lines[i], "Ip: ") || !strings.HasPrefix(lines[i+1], "Ip: ") {
			continue
		}
		names, values := strings.Fields(lines[i]), strings.Fields(lines[i+1])
		for j, name := range names {
			if name == "InReceives" && j < len(values) {
				v, err := strconv.ParseUint(values[j], 10, 64)
				if err != nil {
					t.Fatal(err)
				}
				return v
			}
		}
	}
	t.Fatalf("%s: no InReceives in /proc/net/snmp", n.name)
	return 0
}

// cable joins a and b with a veth pair and gives each end its addresses. a's
// end is made with a hardware address: when a is the machine itself, its udev
// changes one the kernel chose, a moment later, and what b learned is wrong.
func cable(t *testing.T, a *ns, aName string, aAddrs []netip.Prefix, b *ns, bName string, bAddrs []netip.Prefix) {
	t.Helper()
	hardware := make(net.HardwareAddr, 6)
	_, _ = rand.Read(hardware)
	hardware[0] = hardware[0]&0xfc | 0x02 // one machine's, and chosen here
	peer := &rtnetlink.LinkMessage{Family: unix.AF_UNSPEC, Attributes: &rtnetlink.LinkAttributes{
		Name: bName, NetNS: rtnetlink.NetNSForFD(uint32(b.fd))}}
	err := a.rt.Link.New(&rtnetlink.LinkMessage{Family: unix.AF_UNSPEC, Attributes: &rtnetlink.LinkAttributes{
		Name: aName, Address: hardware, Info: &rtnetlink.LinkInfo{Kind: "veth", Data: &driver.Veth{PeerInfo: peer}}}})
	if err != nil {
		t.Fatalf("a cable from %s to %s: %v", a.name, b.name, err)
	}
	for _, p := range aAddrs {
		a.addr(t, aName, p)
	}
	for _, p := range bAddrs {
		b.addr(t, bName, p)
	}
	a.up(t, aName)
	b.up(t, bName)
}

// device is a phone or laptop with kernel WireGuard, configured as its QR
// code would configure it.
type device struct {
	name   string
	ns     *ns
	addr   netip.Addr // its tunnel address
	gate   netip.Addr // the gate's address on its side of the internet
	key    wgtypes.Key
	server wgtypes.Key
	psk    wgtypes.Key
	wg     *wgctrl.Client
}

// tunnel gives d's namespace a WireGuard interface with d's address and
// the routes a device's configuration sets: the block and the ceiling's
// network.
func tunnel(t *testing.T, d *device) {
	t.Helper()
	var err error
	if d.key, err = wgtypes.GeneratePrivateKey(); err != nil {
		t.Fatal(err)
	}
	if err := d.ns.in(func() (err error) { d.wg, err = wgctrl.New(); return err }); err != nil {
		t.Fatalf("%s: %v", d.name, err)
	}
	t.Cleanup(func() { _ = d.wg.Close() })
	err = d.ns.rt.Link.New(&rtnetlink.LinkMessage{Family: unix.AF_UNSPEC, Attributes: &rtnetlink.LinkAttributes{
		Name: "wg0", MTU: wgconf.MTU, Info: &rtnetlink.LinkInfo{Kind: "wireguard"}}})
	if err != nil {
		t.Fatalf("%s: its WireGuard interface: %v", d.name, err)
	}
	d.ns.addr(t, "wg0", netip.PrefixFrom(d.addr, 32))
	d.ns.up(t, "wg0")
	d.ns.route(t, block, netip.Addr{}, "wg0")
	d.ns.route(t, behindNet, netip.Addr{}, "wg0")
}

// connect configures d's one peer, the gate. It also starts d's session
// afresh: the next packet makes it shake hands again.
func (d *device) connect(t *testing.T) {
	t.Helper()
	err := d.wg.ConfigureDevice("wg0", wgtypes.Config{PrivateKey: &d.key, ReplacePeers: true, Peers: []wgtypes.PeerConfig{{
		PublicKey: d.server, PresharedKey: &d.psk, Endpoint: &net.UDPAddr{IP: d.gate.AsSlice(), Port: wgPort},
		ReplaceAllowedIPs: true, AllowedIPs: []net.IPNet{ipnet(block), ipnet(behindNet)}}}})
	if err != nil {
		t.Fatalf("configuring %s: %v", d.name, err)
	}
}

// handshake is when d last completed a handshake with the gate.
func (d *device) handshake(t *testing.T) time.Time {
	t.Helper()
	dev, err := d.wg.Device("wg0")
	if err != nil || len(dev.Peers) != 1 {
		t.Fatalf("%s: reading its tunnel: %v", d.name, err)
	}
	return dev.Peers[0].LastHandshakeTime
}

// dial opens a TCP connection from d that the test keeps.
func (d *device) dial(t *testing.T, to netip.AddrPort) net.Conn {
	t.Helper()
	var c net.Conn
	if err := d.ns.in(func() (err error) {
		c, err = (&net.Dialer{Timeout: patience}).Dial("tcp4", to.String())
		return err
	}); err != nil {
		t.Fatalf("%s to %s: %v", d.name, to, err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

// world is one run of the lab.
type world struct {
	gate, behind, stranger *ns
	devices                []*device
	server                 wgtypes.Key
	engine                 *netd.Engine
	svc                    map[string]*service
	// What borte-netd holds and keeps across a restart.
	o      options
	keyDir string
	fw     *firewall.Firewall
	wg     *wireguard.Device
	saved  lastSaved
}

// lastSaved keeps the engine's last saved state, as the state file does.
type lastSaved struct {
	s  netd.Snapshot
	ok bool
}

func (l *lastSaved) Save(s netd.Snapshot) error {
	l.s, l.ok = s, true
	return nil
}

func (l *lastSaved) Load() (netd.Snapshot, error) {
	if !l.ok {
		return netd.Snapshot{Version: netd.SnapshotVersion}, nil // the first start
	}
	return l.s, nil
}

type options struct {
	// forwardOnlyTunnel is the install's setting on a host that forwarded
	// nothing before Borte. Without it the host was a router already, and
	// Borte's rules for the tunnel are the only wall a test meets.
	forwardOnlyTunnel bool
}

func build(t *testing.T, o options) *world {
	t.Helper()
	if os.Getenv("BORTE_KERNEL_TESTS") != "1" || os.Geteuid() != 0 {
		t.Skip("the lab runs only as root, as CI runs it: sudo unshare --net with BORTE_KERNEL_TESTS=1")
	}
	w := &world{gate: newNS(t, "gate"), behind: newNS(t, "behind"), stranger: newNS(t, "stranger"), svc: map[string]*service{}}
	// An installed gate forwards. Its reverse-path filter is off, so the
	// spoofing tests meet Borte's rules alone; Ubuntu's loose mode would
	// pass those packets anyway, since the block has a route through wg0.
	w.gate.sysctl(t, "net/ipv4/conf/all/rp_filter", "0")
	w.gate.sysctl(t, "net/ipv4/conf/default/rp_filter", "0")
	// Kubernetes' kube-proxy lets loopback addresses arrive from outside;
	// the lab does too, so a device's packet to 127.0.0.1 meets Borte's rule
	// and not only the kernel's default.
	w.gate.sysctl(t, "net/ipv4/conf/all/route_localnet", "1")
	w.gate.sysctl(t, "net/ipv4/conf/default/route_localnet", "1")
	w.gate.sysctl(t, "net/ipv4/ip_forward", "1")

	cable(t, w.gate, "lan", []netip.Prefix{netip.PrefixFrom(gateLAN, 24), netip.PrefixFrom(gateLAN2, 24)},
		w.behind, "eth0", []netip.Prefix{netip.PrefixFrom(host1, 24), netip.PrefixFrom(host2, 24), netip.PrefixFrom(metadata, 32)})
	w.behind.route(t, defaultRoute, gateLAN, "eth0")
	w.gate.route(t, netip.PrefixFrom(metadata, 32), host1, "lan")
	cable(t, w.gate, "net0", []netip.Prefix{netip.PrefixFrom(public, 30)}, w.stranger, "eth0", []netip.Prefix{netip.PrefixFrom(strangerAddr, 30)})
	w.stranger.route(t, defaultRoute, public, "eth0")

	w.o, w.keyDir = o, t.TempDir()
	if err := os.Chmod(w.keyDir, 0o700); err != nil { // t.TempDir makes it 0755, which the key store refuses
		t.Fatal(err)
	}
	w.start(t)
	t.Cleanup(w.stop)

	for i := range 2 {
		d := &device{name: fmt.Sprintf("device%d", i), ns: newNS(t, fmt.Sprintf("device%d", i)),
			addr: netip.AddrFrom4([4]byte{10, 77, 0, byte(10 + i)}), gate: netip.AddrFrom4([4]byte{198, 51, 100, byte(4*i + 1)})}
		// Each device reaches the gate over its own piece of the internet.
		cable(t, w.gate, fmt.Sprintf("pub%d", i), []netip.Prefix{netip.PrefixFrom(d.gate, 30)},
			d.ns, "eth0", []netip.Prefix{netip.PrefixFrom(d.gate.Next(), 30)})
		tunnel(t, d)
		w.devices = append(w.devices, d)
	}

	// Stand-ins for what listens on the gate: Borte's pages on the tunnel's
	// addresses, as borted and borte-proxy will, and the host's own
	// services on every address, as sshd does.
	w.serve(t, "pages-dns", w.gate, true, netip.AddrPortFrom(pages, 53))
	w.serve(t, "pages-dns-tcp", w.gate, false, netip.AddrPortFrom(pages, 53))
	w.serve(t, "pages", w.gate, false, netip.AddrPortFrom(pages, 443))
	w.serve(t, "admin", w.gate, false, netip.AddrPortFrom(admin, 443))
	w.serve(t, "places", w.gate, false, netip.AddrPortFrom(places, 443))
	w.serve(t, "places-http", w.gate, false, netip.AddrPortFrom(places, 80))
	w.serve(t, "host-ssh", w.gate, false, netip.AddrPortFrom(everywhere, 22))
	w.serve(t, "host-mdns", w.gate, true, netip.AddrPortFrom(everywhere, 5353))
	// The machine behind the gate, on both its addresses.
	w.serve(t, "ssh", w.behind, false, netip.AddrPortFrom(everywhere, 22))
	w.serve(t, "https", w.behind, false, netip.AddrPortFrom(everywhere, 443))
	w.serve(t, "rdp", w.behind, false, netip.AddrPortFrom(everywhere, 3389))
	w.serve(t, "dns", w.behind, true, netip.AddrPortFrom(everywhere, 53))
	w.serve(t, "metadata", w.behind, false, netip.AddrPortFrom(metadata, 80))
	// The stranger listens too: the network behind must not reach it.
	w.serve(t, "stranger", w.stranger, true, netip.AddrPortFrom(everywhere, 5353))
	// Each device listens on its tunnel address: no other device may reach it.
	for _, d := range w.devices {
		w.serve(t, d.name+"-ssh", d.ns, false, netip.AddrPortFrom(d.addr, 22))
		w.serve(t, d.name+"-dns", d.ns, true, netip.AddrPortFrom(d.addr, 53))
	}
	return w
}

// start does what borte-netd does when it starts: it builds the firewall's
// table afresh, opens the tunnel as the last run left it, and restores the
// saved state.
func (w *world) start(t *testing.T) {
	t.Helper()
	w.startWith(t, func() {})
}

// startWith runs before when the new table is in and the saved state is not
// yet restored.
func (w *world) startWith(t *testing.T, before func()) {
	t.Helper()
	err := w.gate.in(func() (err error) {
		w.fw, err = firewall.New(firewall.Config{Interface: "wg0", MTU: wgconf.MTU, Block: block, Pages: pages, Admin: admin, Places: places,
			ProxyUID: 981, CertdUID: 983, NoticeUID: 984, UpdatesUID: 985, ForwardOnlyTunnel: w.o.forwardOnlyTunnel}, time.Now)
		if err != nil {
			return err
		}
		w.wg, err = wireguard.Open(wireguard.Config{Interface: "wg0", ListenPort: wgPort, MTU: wgconf.MTU, Block: block,
			Addresses: []netip.Addr{pages, admin, places}, KeyDir: w.keyDir})
		return err
	})
	if err != nil {
		t.Fatalf("the gate: %v", err)
	}
	c, err := ceiling.Parse([]byte(ceilingText))
	if err != nil {
		t.Fatal(err)
	}
	w.server = wgtypes.Key(w.wg.PublicKey())
	w.engine, err = netd.NewEngine(c, netd.Tunnel{Block: block, Gateway: []netip.Addr{pages, admin, places}}, w.wg.PublicKey(),
		&kernel.Kernel{Firewall: w.fw, WireGuard: w.wg}, time.Now, nil)
	if err != nil {
		t.Fatal(err)
	}
	before()
	if err := w.engine.Resume(&w.saved); err != nil {
		t.Fatalf("restoring the saved state: %v", err)
	}
	w.engine.SetStore(&w.saved)
}

// stop ends borte-netd as systemd does: its netlink connections close, and
// the tunnel, its peers and the firewall's table stay.
func (w *world) stop() {
	w.wg.Close()
	_ = w.fw.Close()
}

// ask sends the engine a request, as borted does through borte-netd's socket.
func (w *world) ask(r netwire.Request) netwire.Reply {
	return w.engine.Handle(context.Background(), r.Verb.Socket(), r)
}

// enrol enrols d as `borte device add` does and configures its tunnel as
// its QR code would.
func (w *world) enrol(t *testing.T, d *device) {
	t.Helper()
	w.enrolUntil(t, d, 0)
}

// enrolUntil enrols d until the given Unix time; 0 is no end.
func (w *world) enrolUntil(t *testing.T, d *device, until int64) {
	t.Helper()
	r := w.ask(netwire.Request{Verb: netwire.AddPeer, Key: d.key.PublicKey(), Addr: d.addr, WithPSK: true, Until: until})
	if r.Status != netwire.OK {
		t.Fatalf("enrolling %s: %v", d.name, r.Status)
	}
	d.server, d.psk = wgtypes.Key(r.ServerKey), wgtypes.Key(r.PSK)
	d.connect(t)
}

func grant(d *device, p ceiling.Proto, network string, port uint16, needsUnlock bool) netwire.Request {
	return netwire.Request{Verb: netwire.Grant, Addr: d.addr, Proto: p, Network: netip.MustParsePrefix(network),
		Ports: []ceiling.PortRange{{First: port, Last: port}}, NeedsUnlock: needsUnlock}
}

func (w *world) grant(t *testing.T, d *device, p ceiling.Proto, network string, port uint16, needsUnlock bool) {
	t.Helper()
	if r := w.ask(grant(d, p, network, port, needsUnlock)); r.Status != netwire.OK {
		t.Fatalf("granting %s %s port %d: %v", d.name, network, port, r.Status)
	}
}

// service is an echo server that remembers each line or datagram it was
// sent and who sent it, as it saw them, and how each connection ended.
type service struct {
	name  string
	mu    sync.Mutex
	seen  map[string]netip.AddrPort
	conns []net.Conn
	ends  map[netip.AddrPort]error // by the other side's address, what its connection's read ended with
	udp   *net.UDPConn
}

func (w *world) serve(t *testing.T, name string, n *ns, udp bool, at netip.AddrPort) {
	t.Helper()
	s := &service{name: name, seen: map[string]netip.AddrPort{}, ends: map[netip.AddrPort]error{}}
	w.svc[name] = s
	if udp {
		var c *net.UDPConn
		if err := n.in(func() (err error) { c, err = net.ListenUDP("udp4", net.UDPAddrFromAddrPort(at)); return err }); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		t.Cleanup(func() { _ = c.Close() })
		s.udp = c
		go s.echoUDP(c)
		return
	}
	var l net.Listener
	if err := n.in(func() (err error) { l, err = net.Listen("tcp4", at.String()); return err }); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	t.Cleanup(func() {
		_ = l.Close()
		s.mu.Lock()
		defer s.mu.Unlock()
		for _, c := range s.conns {
			_ = c.Close()
		}
	})
	go s.accept(l)
}

func (s *service) accept(l net.Listener) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		s.mu.Lock()
		s.conns = append(s.conns, c)
		s.mu.Unlock()
		go func() {
			from := c.RemoteAddr().(*net.TCPAddr).AddrPort()
			r := bufio.NewReader(c)
			for {
				line, err := r.ReadString('\n')
				if err != nil {
					s.mu.Lock()
					s.ends[from] = err
					s.mu.Unlock()
					return
				}
				s.note(strings.TrimSuffix(line, "\n"), from)
				if _, err := io.WriteString(c, line); err != nil {
					return
				}
			}
		}()
	}
}

func (s *service) echoUDP(c *net.UDPConn) {
	buf := make([]byte, 1500)
	for {
		n, from, err := c.ReadFromUDPAddrPort(buf)
		if err != nil {
			return
		}
		s.note(string(buf[:n]), from)
		_, _ = c.WriteToUDPAddrPort(buf[:n], from)
	}
}

func (s *service) note(token string, from netip.AddrPort) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.seen[token]; !ok {
		s.seen[token] = netip.AddrPortFrom(from.Addr().Unmap(), from.Port())
	}
}

// saw waits up to d for token and says who sent it.
func (s *service) saw(token string, d time.Duration) (netip.AddrPort, bool) {
	deadline := time.Now().Add(d)
	for {
		s.mu.Lock()
		from, ok := s.seen[token]
		s.mu.Unlock()
		if ok || !time.Now().Before(deadline) {
			return from, ok
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// ended waits up to d for the connection from an address to end and says
// what it ended with; nil if it is still open.
func (s *service) ended(from netip.AddrPort, d time.Duration) error {
	deadline := time.Now().Add(d)
	for {
		s.mu.Lock()
		err := s.ends[from]
		s.mu.Unlock()
		if err != nil || !time.Now().Before(deadline) {
			return err
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// link is a TCP connection from a device to a service, seen from both ends.
type link struct {
	c      net.Conn
	r      *bufio.Reader
	server net.Conn       // the service's end
	from   netip.AddrPort // the device's side as the service sees it
}

// talk opens a connection from d to s at to and has one line echoed.
func talk(t *testing.T, d *device, s *service, to netip.AddrPort) *link {
	t.Helper()
	l := &link{c: d.dial(t, to)}
	l.r = bufio.NewReader(l.c)
	line := l.say(t, "hello")
	from, seen := s.saw(line, patience)
	if !seen {
		t.Fatalf("%s never saw the line it echoed", s.name)
	}
	l.from = from
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range s.conns {
		if c.RemoteAddr().(*net.TCPAddr).AddrPort() == from {
			l.server = c
		}
	}
	if l.server == nil {
		t.Fatalf("%s holds no connection from %v", s.name, from)
	}
	return l
}

// say has a line echoed over l, and returns it.
func (l *link) say(t *testing.T, when string) string {
	t.Helper()
	line := when + " " + nonce()
	if err := l.c.SetWriteDeadline(time.Now().Add(patience)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(l.c, line+"\n"); err != nil {
		t.Fatalf("the open connection, %s: %v", when, err)
	}
	if err := l.c.SetWriteDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	if got, err := l.read(patience); err != nil || got != line+"\n" {
		t.Fatalf("the open connection, %s: %q, %v", when, got, err)
	}
	return line
}

// read waits up to d for the device's side to be sent a line.
func (l *link) read(d time.Duration) (string, error) {
	if err := l.c.SetReadDeadline(time.Now().Add(d)); err != nil {
		return "", err
	}
	return l.r.ReadString('\n')
}

// datagram is the next datagram c is sent within d, or "".
func datagram(t *testing.T, c *net.UDPConn, d time.Duration) string {
	t.Helper()
	if err := c.SetReadDeadline(time.Now().Add(d)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 1500)
	n, err := c.Read(buf)
	if err != nil && !timedOut(err) {
		t.Fatal(err)
	}
	return string(buf[:n])
}

// push writes line on every connection the service holds.
func (s *service) push(line string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range s.conns {
		_, _ = io.WriteString(c, line)
	}
}

// probe is one try to reach a service.
type probe struct {
	name   string
	from   *ns
	src    netip.Addr // a local address of from to send from; zero: the kernel's choice
	to     netip.AddrPort
	udp    bool
	at     *service // the service that would see it
	want   bool     // whether it must arrive; if not, it must be dropped without an answer
	reset  bool     // it must not arrive either, and a TCP reset must say so at once
	seenAs netip.Addr
}

// expect runs every probe at once and reports each one that went wrong.
func (w *world) expect(t *testing.T, probes ...probe) {
	t.Helper()
	errs := make([]error, len(probes))
	var wg sync.WaitGroup
	for i, p := range probes {
		wg.Go(func() { errs[i] = p.run() })
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Errorf("%s: %v", probes[i].name, err)
		}
	}
}

func (p probe) run() error {
	if p.at == nil || p.from == nil {
		return errors.New("the probe names no service or no namespace")
	}
	token := p.name + " " + nonce()
	wait := quiet
	if p.want {
		wait = patience
	}
	if p.udp {
		if err := p.sendUDP(token); err != nil {
			return err
		}
	} else {
		if err := p.exchangeTCP(token); err != nil || !p.want {
			return err
		}
		wait = 0 // the echo came back, so the service has it
	}
	from, seen := p.at.saw(token, wait)
	switch {
	case p.want && !seen:
		return fmt.Errorf("%s never saw it", p.at.name)
	case !p.want && seen:
		return fmt.Errorf("%s saw it, from %v; it must be dropped", p.at.name, from)
	case seen && p.seenAs.IsValid() && from.Addr() != p.seenAs:
		return fmt.Errorf("%s saw it from %v, not from %v", p.at.name, from.Addr(), p.seenAs)
	}
	return nil
}

// sendUDP sends three copies a tenth of a second apart, so a first packet
// lost to a handshake cannot pass for a drop.
func (p probe) sendUDP(token string) error {
	var c *net.UDPConn
	err := p.from.in(func() (err error) {
		local := &net.UDPAddr{}
		if p.src.IsValid() {
			local.IP = p.src.AsSlice()
		}
		c, err = net.ListenUDP("udp4", local)
		return err
	})
	if err != nil {
		return err
	}
	defer c.Close()
	for i := range 3 {
		if _, err := c.WriteToUDPAddrPort([]byte(token), p.to); err != nil {
			return err
		}
		if i < 2 {
			time.Sleep(100 * time.Millisecond)
		}
	}
	return nil
}

// exchangeTCP connects and has one line echoed. A probe that must be
// dropped must time out: a reset would show the port to whoever sent it.
// One that must be reset is refused before it could time out.
func (p probe) exchangeTCP(token string) error {
	timeout := quiet
	if p.want {
		timeout = patience
	}
	var c net.Conn
	err := p.from.in(func() (err error) {
		d := net.Dialer{Timeout: timeout}
		if p.src.IsValid() {
			d.LocalAddr = net.TCPAddrFromAddrPort(netip.AddrPortFrom(p.src, 0))
		}
		c, err = d.Dial("tcp4", p.to.String())
		return err
	})
	if !p.want {
		if err == nil {
			_ = c.Close()
			return errors.New("it connected; it must be dropped")
		}
		if p.reset {
			if !errors.Is(err, unix.ECONNREFUSED) {
				return fmt.Errorf("it was not reset at once: %v", err)
			}
			if _, seen := p.at.saw(token, 0); seen {
				return fmt.Errorf("%s saw it; it must be reset", p.at.name)
			}
			return nil
		}
		if !timedOut(err) {
			return fmt.Errorf("it was answered (%v); it must be dropped without an answer", err)
		}
		return nil
	}
	if err != nil {
		return err
	}
	defer c.Close()
	if err := c.SetDeadline(time.Now().Add(patience)); err != nil {
		return err
	}
	if _, err := io.WriteString(c, token+"\n"); err != nil {
		return err
	}
	if line, err := bufio.NewReader(c).ReadString('\n'); err != nil || line != token+"\n" {
		return fmt.Errorf("no echo: %q, %v", line, err)
	}
	return nil
}

func timedOut(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func nonce() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func ipnet(p netip.Prefix) net.IPNet {
	return net.IPNet{IP: p.Addr().AsSlice(), Mask: net.CIDRMask(p.Bits(), p.Addr().BitLen())}
}

// inject writes one UDP datagram from src to dst straight into d's
// WireGuard interface, past the routing that would keep a destination such
// as 127.0.0.1 local.
func (d *device) inject(t *testing.T, src, dst netip.AddrPort, payload string) {
	t.Helper()
	pkt := make([]byte, 28+len(payload))
	pkt[0] = 0x45 // IPv4, twenty bytes of header
	binary.BigEndian.PutUint16(pkt[2:], uint16(len(pkt)))
	pkt[8] = 64 // TTL
	pkt[9] = unix.IPPROTO_UDP
	s, a := src.Addr().As4(), dst.Addr().As4()
	copy(pkt[12:], s[:])
	copy(pkt[16:], a[:])
	var sum uint32
	for i := 0; i < 20; i += 2 {
		sum += uint32(pkt[i])<<8 | uint32(pkt[i+1])
	}
	for sum > 0xffff {
		sum = sum&0xffff + sum>>16
	}
	binary.BigEndian.PutUint16(pkt[10:], ^uint16(sum))
	binary.BigEndian.PutUint16(pkt[20:], src.Port())
	binary.BigEndian.PutUint16(pkt[22:], dst.Port())
	binary.BigEndian.PutUint16(pkt[24:], uint16(8+len(payload))) // no UDP checksum: optional over IPv4
	copy(pkt[28:], payload)

	ip := uint16(unix.ETH_P_IP)
	ip = ip<<8 | ip>>8 // network byte order
	to := &unix.SockaddrLinklayer{Protocol: ip, Ifindex: int(d.ns.index(t, "wg0"))}
	err := d.ns.in(func() error {
		fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, int(ip))
		if err != nil {
			return err
		}
		defer unix.Close(fd)
		return unix.Sendto(fd, pkt, 0, to)
	})
	if err != nil {
		t.Fatalf("%s: writing into its tunnel: %v", d.name, err)
	}
}
