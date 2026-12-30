//go:build linux

package firewall

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"

	"github.com/denyfirst/borte/internal/ceiling"
	"github.com/denyfirst/borte/internal/netd"
)

// kernel skips unless the test runs as root in a network namespace of its
// own, as CI runs it: `sudo unshare --net` with BORTE_KERNEL_TESTS=1. It
// must never touch a real host's firewall.
func kernel(t *testing.T) {
	t.Helper()
	if os.Getenv("BORTE_KERNEL_TESTS") != "1" || os.Geteuid() != 0 {
		t.Skip("kernel tests run only as root in a fresh network namespace (BORTE_KERNEL_TESTS=1)")
	}
}

func listing(t *testing.T) {
	t.Helper()
	if nft, err := exec.LookPath("nft"); err == nil {
		out, _ := exec.Command(nft, "list", "table", "inet", TableName).CombinedOutput() // #nosec G204 -- fixed arguments, test log only.
		t.Logf("nft list table inet %s:\n%s", TableName, out)
	}
}

func elements(t *testing.T, f *Firewall, set string) []nftables.SetElement {
	t.Helper()
	els, err := f.conn.GetSetElements(f.sets[set])
	if err != nil {
		t.Fatalf("reading %s: %v", set, err)
	}
	return els
}

func TestKernelTakesTheTableAndItsChanges(t *testing.T) {
	kernel(t)
	clock := time.Now
	f, err := New(good, clock)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer f.Close()
	listing(t)

	sets, err := f.conn.GetSets(f.table)
	if err != nil || len(sets) != 8 {
		t.Fatalf("sets: %d, %v", len(sets), err)
	}
	chains, err := f.conn.ListChainsOfTableFamily(nftables.TableFamilyINet)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, c := range chains {
		if c.Table.Name == TableName {
			names = append(names, c.Name)
		}
	}
	slices.Sort(names)
	if !slices.Equal(names, []string{"forward", "input", "output", "postrouting", "refused"}) {
		t.Fatalf("chains: %v", names)
	}

	dev := netip.MustParseAddr("10.77.0.10")
	ssh := netd.Change{Op: netd.OpAllow, Addr: dev, Proto: ceiling.TCP, Network: netip.MustParsePrefix("10.20.0.0/16"),
		Ports: []ceiling.PortRange{{First: 22, Last: 22}, {First: 8000, Last: 8099}}, Until: time.Now().Add(time.Hour).Unix()}
	locked := ssh
	locked.NeedsUnlock, locked.Until = true, time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC).Unix()
	changes := []netd.Change{
		ssh, locked,
		{Op: netd.OpUnlock, Addr: dev, Until: time.Now().Add(10 * time.Hour).Unix()},
		{Op: netd.OpAllowBackend, Backend: netip.MustParseAddrPort("10.20.5.10:8080")},
		{Op: netd.OpAllowBackend, Backend: netip.MustParseAddrPort("[fd20:1::5]:443")},
		{Op: netd.OpAdmit, Addr: dev, Until: time.Now().Add(3 * time.Hour).Unix()},
		{Op: netd.OpAdmit, Addr: netip.MustParseAddr("10.77.0.11")}, // no end
		{Op: netd.OpAddPeer, Addr: dev},                             // WireGuard's: ignored here
	}
	if err := f.Apply(changes); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	listing(t)
	if n := len(elements(t, f, setGrants)); n != 2 {
		t.Fatalf("grants: %d elements, want one per port range", n)
	}
	if n := len(elements(t, f, setLocked)); n != 2 {
		t.Fatalf("locked grants: %d elements", n)
	}
	for set, want := range map[string]int{setUnlocked: 1, setBackends4: 1, setBackends6: 1, setAdmins: 2} {
		if n := len(elements(t, f, set)); n != want {
			t.Fatalf("%s: %d elements, want %d", set, n, want)
		}
	}
	for _, e := range elements(t, f, setGrants) {
		if e.Expires <= 0 || e.Expires > time.Hour {
			t.Fatalf("a grant's kernel timeout is %v, want at most an hour", e.Expires)
		}
	}

	// An admin device leaves the set by itself when its enrolment ends; one
	// with no end has no timeout.
	for _, e := range elements(t, f, setAdmins) {
		if ten := netip.MustParseAddr("10.77.0.10").AsSlice(); string(e.Key) == string(ten) && (e.Expires <= 2*time.Hour || e.Expires > 3*time.Hour) {
			t.Fatalf("an admin device's kernel timeout is %v, want about three hours", e.Expires)
		} else if string(e.Key) != string(ten) && e.Expires != 0 {
			t.Fatalf("an admin device with no end has a kernel timeout of %v", e.Expires)
		}
	}

	// A second unlock window replaces the first in one transaction.
	if err := f.Apply([]netd.Change{{Op: netd.OpLock, Addr: dev}, {Op: netd.OpUnlock, Addr: dev, Until: time.Now().Add(time.Hour).Unix()}}); err != nil {
		t.Fatalf("re-unlock: %v", err)
	}
	// Removal, then removal of what is already gone, both succeed.
	gone := ssh
	gone.Op = netd.OpDisallow
	for range 2 {
		if err := f.Apply([]netd.Change{gone, {Op: netd.OpLock, Addr: dev}, {Op: netd.OpUnadmit, Addr: dev}, {Op: netd.OpDisallowBackend, Backend: netip.MustParseAddrPort("10.20.5.10:8080")}}); err != nil {
			t.Fatalf("removal: %v", err)
		}
	}
	if len(elements(t, f, setGrants)) != 0 || len(elements(t, f, setUnlocked)) != 0 || len(elements(t, f, setBackends4)) != 0 || len(elements(t, f, setAdmins)) != 1 {
		t.Fatal("removed elements are still in the kernel")
	}

	// Restarting replaces the table: nothing survives in the sets.
	f2, err := New(good, clock)
	if err != nil {
		t.Fatalf("New again: %v", err)
	}
	defer f2.Close()
	if len(elements(t, f2, setLocked)) != 0 || len(elements(t, f2, setBackends6)) != 0 {
		t.Fatal("a fresh table kept old elements")
	}
}

// TestKernelEndsRefusedConnectionsOnlyOnceToldTo: a fresh table drops what
// it refuses without a word, and answers with a reset only after the change
// that says every grant is in place, once however often it comes. A table
// made anew is quiet again. What the packets then do is the lab's.
func TestKernelEndsRefusedConnectionsOnlyOnceToldTo(t *testing.T) {
	kernel(t)
	resets := func(f *Firewall) (resets, rules int) {
		t.Helper()
		got, err := f.conn.GetRules(f.table, &nftables.Chain{Name: "refused", Table: f.table})
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range got {
			for _, e := range r.Exprs {
				if e, ok := e.(*expr.Reject); ok && e.Type == unix.NFT_REJECT_TCP_RST {
					resets++
				}
			}
		}
		return resets, len(got)
	}
	for range 2 {
		f, err := New(good, time.Now)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.Apply([]netd.Change{{Op: netd.OpAdmit, Addr: netip.MustParseAddr("10.77.0.10")}}); err != nil {
			t.Fatal(err)
		}
		if _, rules := resets(f); rules != 0 {
			t.Fatalf("a table with no grants restored refuses with %d rules, want silence", rules)
		}
		for range 2 {
			if err := f.Apply([]netd.Change{{Op: netd.OpEndRefused}}); err != nil {
				t.Fatal(err)
			}
		}
		if n, rules := resets(f); n != 1 || rules != 1 {
			t.Fatalf("%d resets in %d rules, want one", n, rules)
		}
		listing(t)
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestKernelExpiresGrantsWithoutBorteNetd(t *testing.T) {
	kernel(t)
	f, err := New(good, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	dev := netip.MustParseAddr("10.77.0.10")
	grant := netd.Change{Op: netd.OpAllow, Addr: dev, Proto: ceiling.UDP, Network: netip.MustParsePrefix("10.20.1.0/24"),
		Ports: []ceiling.PortRange{{First: 53, Last: 53}}, Until: time.Now().Add(2 * time.Second).Unix()}
	if err := f.Apply([]netd.Change{grant, {Op: netd.OpUnlock, Addr: dev, Until: grant.Until}}); err != nil {
		t.Fatal(err)
	}
	if len(elements(t, f, setGrants)) != 1 {
		t.Fatal("the grant did not reach the kernel")
	}
	time.Sleep(4 * time.Second) // the kernel's own timeout, with nothing else running
	if len(elements(t, f, setGrants)) != 0 || len(elements(t, f, setUnlocked)) != 0 {
		t.Fatal("the kernel kept a grant past its timeout")
	}
	// Removing what the kernel already expired, as Sweep will, succeeds;
	// granting it again works too.
	grant.Op = netd.OpDisallow
	if err := f.Apply([]netd.Change{grant, {Op: netd.OpLock, Addr: dev}}); err != nil {
		t.Fatalf("removing expired elements: %v", err)
	}
	grant.Op, grant.Until = netd.OpAllow, time.Now().Add(time.Hour).Unix()
	if err := f.Apply([]netd.Change{grant}); err != nil || len(elements(t, f, setGrants)) != 1 {
		t.Fatalf("granting again after expiry: %v", err)
	}
}

// TestKernelTakesEveryGrantAtOnce: a gate that starts brings back all it held
// in one transaction, here an open grant, a locked one and an unlock for each
// of the 4,096 devices Borte keeps at most.
func TestKernelTakesEveryGrantAtOnce(t *testing.T) {
	kernel(t)
	cfg := good
	cfg.Block = netip.MustParsePrefix("10.77.0.0/16")
	f, err := New(cfg, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	const devices = 4096
	var changes []netd.Change
	dev := netip.MustParseAddr("10.77.1.0")
	for range devices {
		dev = dev.Next()
		grant := netd.Change{Op: netd.OpAllow, Addr: dev, Proto: ceiling.TCP, Network: netip.MustParsePrefix("10.20.1.0/24"), Ports: []ceiling.PortRange{{First: 22, Last: 22}}}
		locked := grant
		locked.NeedsUnlock = true
		changes = append(changes, grant, locked, netd.Change{Op: netd.OpUnlock, Addr: dev, Until: time.Now().Add(time.Hour).Unix()})
	}
	if err := f.Apply(changes); err != nil {
		t.Fatal(err)
	}
	for _, set := range []string{setGrants, setLocked, setUnlocked} {
		if n := len(elements(t, f, set)); n != devices {
			t.Errorf("%s holds %d, want %d", set, n, devices)
		}
	}
}

// TestKernelTakesNoOldAnswerForANewOne: when the kernel's answers did not all
// arrive, the change is told as failed, and those left behind answer no later
// change: one the kernel refuses is told as refused.
func TestKernelTakesNoOldAnswerForANewOne(t *testing.T) {
	kernel(t)
	f, err := New(good, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	// A connection with room for a few answers alone.
	f.conn, err = nftables.New(nftables.AsLasting(), nftables.WithSockOptions(func(c *netlink.Conn) error { return c.SetReadBuffer(1) }))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var changes []netd.Change
	dev := netip.MustParseAddr("10.77.0.9")
	for range 50 {
		dev = dev.Next()
		changes = append(changes, netd.Change{Op: netd.OpUnlock, Addr: dev, Until: time.Now().Add(time.Hour).Unix()})
	}
	if err := f.Apply(changes); !errors.Is(err, unix.ENOBUFS) {
		t.Fatalf("a transaction whose answers did not fit: %v, want them told as lost", err)
	}
	other, err := nftables.New()
	if err != nil {
		t.Fatal(err)
	}
	other.DelTable(f.table)
	if err := other.Flush(); err != nil {
		t.Fatal(err)
	}
	if err := f.Apply(changes[:1]); err == nil {
		t.Fatal("a change the kernel refused passed for done")
	}
}

func TestKernelRefusesAGrantOfTheOtherFamily(t *testing.T) {
	kernel(t)
	f, err := New(good, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	wrong := netd.Change{Op: netd.OpAllow, Addr: netip.MustParseAddr("10.77.0.10"), Proto: ceiling.TCP,
		Network: netip.MustParsePrefix("fd20:1::/64"), Ports: []ceiling.PortRange{{First: 22, Last: 22}}}
	if err := f.Apply([]netd.Change{wrong}); err == nil {
		t.Fatal("an IPv6 network was granted to an IPv4 tunnel")
	}
	if len(elements(t, f, setGrants)) != 0 {
		t.Fatal("a refused batch left an element behind")
	}
}

// TestKernelHoldsTCPToTheTunnelsPackets reads the forward chain back: TCP
// being opened from the tunnel and into it is held to the packets' size less
// the headers of the tunnel's own family, before any rule accepts it. The
// packets themselves are the lab's.
func TestKernelHoldsTCPToTheTunnelsPackets(t *testing.T) {
	kernel(t)
	v6 := good
	v6.Block = netip.MustParsePrefix("fd77::/64")
	v6.Pages, v6.Admin, v6.Places = netip.MustParseAddr("fd77::1"), netip.MustParseAddr("fd77::2"), netip.MustParseAddr("fd77::3")
	larger := good
	larger.MTU = 1420
	for _, c := range []struct {
		cfg  Config
		want uint16
	}{{good, 1240}, {larger, 1380}, {v6, 1220}} {
		f, err := New(c.cfg, time.Now)
		if err != nil {
			t.Fatal(err)
		}
		rules, err := f.conn.GetRules(f.table, &nftables.Chain{Name: "forward", Table: f.table})
		_ = f.Close()
		if err != nil {
			t.Fatal(err)
		}
		held := map[expr.MetaKey]uint16{}
		for _, r := range rules {
			var size uint16
			for _, x := range r.Exprs {
				switch x := x.(type) {
				case *expr.Immediate:
					if len(x.Data) == 2 {
						size = binary.BigEndian.Uint16(x.Data)
					}
				case *expr.Exthdr:
					held[r.Exprs[0].(*expr.Meta).Key] = size
				case *expr.Verdict:
					if x.Kind == expr.VerdictAccept && len(held) != 2 {
						t.Fatalf("a rule accepts packets while %d ways are held", len(held))
					}
				}
			}
		}
		if held[expr.MetaKeyIIFNAME] != c.want || held[expr.MetaKeyOIFNAME] != c.want {
			t.Errorf("%v with packets of %d: held to %v, want %d both ways", c.cfg.Block, c.cfg.MTU, held, c.want)
		}
	}
}

// TestKernelForwardsOnlyTunnelTrafficWhenAsked reads the forward chain back:
// with ForwardOnlyTunnel its last rule drops whatever of the tunnel's
// family neither came from nor goes to wg0; without it, that traffic is
// left to the host's own firewall. The packets themselves are the lab's.
func TestKernelForwardsOnlyTunnelTrafficWhenAsked(t *testing.T) {
	kernel(t)
	last := func(cfg Config) (int, []expr.Any) {
		t.Helper()
		f, err := New(cfg, time.Now)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		rules, err := f.conn.GetRules(f.table, &nftables.Chain{Name: "forward", Table: f.table})
		if err != nil || len(rules) == 0 {
			t.Fatalf("forward chain: %d rules, %v", len(rules), err)
		}
		return len(rules), rules[len(rules)-1].Exprs
	}
	open, openLast := last(good)
	only := good
	only.ForwardOnlyTunnel = true
	closed, closedLast := last(only)
	listing(t)
	if closed != open+1 {
		t.Fatalf("forward chain: %d rules with ForwardOnlyTunnel, %d without", closed, open)
	}
	names := func(exprs []expr.Any) (iface bool, family []byte, verdict expr.VerdictKind) {
		for _, e := range exprs {
			switch e := e.(type) {
			case *expr.Meta:
				iface = iface || e.Key == expr.MetaKeyIIFNAME || e.Key == expr.MetaKeyOIFNAME
			case *expr.Cmp:
				family = e.Data
			case *expr.Verdict:
				verdict = e.Kind
			}
		}
		return
	}
	if iface, family, verdict := names(closedLast); iface || !slices.Equal(family, []byte{unix.NFPROTO_IPV4}) || verdict != expr.VerdictDrop {
		t.Fatalf("the last rule is not a drop of every other IPv4 packet: %#v", closedLast)
	}
	if iface, _, _ := names(openLast); !iface {
		t.Fatal("without ForwardOnlyTunnel the chain still ends in a drop of everything")
	}
}

// TestKernelLetsBorteCertdReachOnlyHTTPSAndDNSOnTheInternet sends from
// borte-certd's UID, as its sockets are made, to every kind of address: on
// the internet only TCP 443 and DNS leave, and nothing reaches the gateway
// itself, a network inside or the tunnel's block, except its resolvers' DNS.
// The block here is public, so its own rule is what drops it. Root's
// sockets meet none of this, so the drops are borte-certd's alone.
// internet gives the test's own namespace a link to nowhere with the
// gateway's address 192.0.2.1 and default routes, so a connection to any
// address sends its first packet through the output chain.
func internet(t *testing.T) {
	t.Helper()
	ip, err := exec.LookPath("ip")
	if err != nil {
		t.Fatalf("the test makes its internet with ip: %v", err)
	}
	for _, args := range [][]string{
		{"link", "set", "lo", "up"},
		{"link", "add", "inet0", "type", "dummy"},
		{"address", "add", "192.0.2.1/24", "dev", "inet0"},
		{"-6", "address", "add", "2001:db8:1::1/64", "dev", "inet0", "nodad"},
		{"link", "set", "inet0", "up"},
		{"route", "add", "default", "dev", "inet0"},
		{"-6", "route", "add", "default", "dev", "inet0"},
	} {
		if out, err := exec.Command(ip, args...).CombinedOutput(); err != nil { // #nosec G204 -- fixed arguments, in the test's own namespace.
			t.Fatalf("ip %v: %v: %s", args, err, out)
		}
	}
	t.Cleanup(func() { _ = exec.Command(ip, "link", "del", "inet0").Run() }) // #nosec G204 -- fixed arguments.
}

// borte-proxy's UID reaches the apps of web places, and an app opened for a
// look only until the look's kernel timeout ends. It never reaches the
// gateway itself, whatever a set holds, nor anything over UDP. A second look
// at an open address replaces its element, so the newer timeout holds.
func TestKernelLetsBorteProxyReachItsAppsAndALookForAWhile(t *testing.T) {
	kernel(t)
	internet(t)
	f, err := New(good, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	proxy, root := good.ProxyUID, uint32(0)
	past := pastBortesChain(t, proxy, root)
	ap := netip.MustParseAddrPort
	look4, look6 := ap("203.0.113.20:443"), ap("[2001:db8:7::20]:8443")
	soon := time.Now().Add(3 * time.Second).Unix()
	if err := f.Apply([]netd.Change{
		{Op: netd.OpAllowBackend, Backend: ap("10.20.5.10:8080")},
		{Op: netd.OpAllowBackend, Backend: ap("[fd20:1::5]:443")},
		{Op: netd.OpAllowLook, Backend: look4, Until: soon},
		{Op: netd.OpAllowLook, Backend: look6, Until: soon},
		{Op: netd.OpAllowLook, Backend: ap("192.0.2.1:443"), Until: soon}, // the gateway's own: borte-netd never asks this
	}); err != nil {
		t.Fatal(err)
	}
	listing(t)
	reaches := func(to string, tcp bool) bool {
		t.Helper()
		before := past(root)
		_ = send(t, int(root), to, tcp)
		if past(root) == before {
			t.Fatalf("root to %s (TCP %v) was held; only borte-proxy is", to, tcp)
		}
		before = past(proxy)
		_ = send(t, int(proxy), to, tcp)
		return past(proxy) > before
	}
	check := func(when string, pass ...string) {
		t.Helper()
		for _, c := range []struct {
			to  string
			tcp bool
		}{
			{"10.20.5.10:8080", true}, {"[fd20:1::5]:443", true}, {"203.0.113.20:443", true}, {"[2001:db8:7::20]:8443", true},
			{"10.20.5.10:8081", true}, {"10.20.5.11:8080", true}, {"203.0.113.20:80", true}, {"203.0.113.21:443", true},
			{"[2001:db8:7::20]:443", true}, {"[2001:db8:7::21]:8443", true},
			{"203.0.113.20:443", false}, {"[2001:db8:7::20]:8443", false}, {"10.20.5.10:8080", false},
			{"192.0.2.1:443", true}, {"127.0.0.1:443", true}, {"169.254.169.254:80", true}, {"10.77.0.3:443", true}, {"10.77.0.10:443", true}, {"[::1]:443", true},
		} {
			want := c.tcp && slices.Contains(pass, c.to)
			if got := reaches(c.to, c.tcp); got != want {
				t.Errorf("%s: borte-proxy to %s (TCP %v) left %v, want %v", when, c.to, c.tcp, got, want)
			}
		}
	}
	check("while the looks are open", "10.20.5.10:8080", "[fd20:1::5]:443", "203.0.113.20:443", "[2001:db8:7::20]:8443")

	// A second look at 203.0.113.20:443 replaces its element.
	if err := f.Apply([]netd.Change{{Op: netd.OpAllowLook, Backend: look4, Until: time.Now().Add(6 * time.Second).Unix()}}); err != nil {
		t.Fatalf("a second look: %v", err)
	}
	els := elements(t, f, setLooks4)
	if len(els) != 2 {
		t.Fatalf("looks4 holds %d elements after a second look, want 2", len(els))
	}
	for _, e := range els {
		if string(e.Key) == string(backendKey(look4)) && e.Expires <= 4*time.Second {
			t.Fatalf("a second look kept the first one's timeout: %v left", e.Expires)
		}
	}

	time.Sleep(4 * time.Second) // the first looks' kernel timeout, with nothing else running
	check("once the first looks closed", "10.20.5.10:8080", "[fd20:1::5]:443", "203.0.113.20:443")
	time.Sleep(3 * time.Second)
	check("once every look closed", "10.20.5.10:8080", "[fd20:1::5]:443")
	if n := len(elements(t, f, setLooks4)) + len(elements(t, f, setLooks6)); n != 0 {
		t.Fatalf("%d looks outlived their timeout in the kernel", n)
	}
}

// borte-notice's UID reaches the ports Telegram and mail servers take on the
// internet, and borte-updates' GitHub's alone. Both ask the host's resolvers
// alone for names: not a name server of their own choice, for a query can
// carry something out. Nothing inside takes a word from them, but a resolver
// there.
func TestKernelLetsBorteNoticeAndBorteUpdatesReachOnlyTheirServices(t *testing.T) {
	kernel(t)
	internet(t)
	cfg := good
	cfg.Block = netip.MustParsePrefix("198.51.100.0/24")
	cfg.Pages, cfg.Admin, cfg.Places = netip.MustParseAddr("198.51.100.1"), netip.MustParseAddr("198.51.100.2"), netip.MustParseAddr("198.51.100.3")
	cfg.Resolvers = []netip.AddrPort{netip.MustParseAddrPort("127.0.0.53:53"), netip.MustParseAddrPort("10.0.0.2:5353"),
		netip.MustParseAddrPort("203.0.113.53:53")}
	f, err := New(cfg, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	root := uint32(0)
	past := pastBortesChain(t, cfg.NoticeUID, cfg.UpdatesUID, root)
	for _, c := range []struct {
		to   string
		tcp  bool
		pass bool
	}{
		{"203.0.113.9:443", true, true},
		{"203.0.113.9:465", true, true},
		{"203.0.113.9:587", true, true},
		{"[2606:4700::1111]:443", true, true},
		{"[2606:4700::1111]:465", true, true},
		{"[2606:4700::1111]:587", true, true},
		{"127.0.0.53:53", false, true}, // the host's resolvers, wherever they live
		{"127.0.0.53:53", true, true},
		{"10.0.0.2:5353", false, true},
		{"10.0.0.2:5353", true, true},
		{"203.0.113.53:53", false, true},
		{"203.0.113.9:53", false, false}, // any other name server
		{"203.0.113.9:53", true, false},
		{"203.0.113.53:5353", false, false},
		{"[2606:4700::1111]:53", false, false},
		{"203.0.113.9:25", true, false}, // mail without TLS
		{"203.0.113.9:80", true, false},
		{"203.0.113.9:22", true, false},
		{"203.0.113.9:993", true, false},
		{"203.0.113.9:443", false, false},
		{"203.0.113.9:465", false, false},
		{"203.0.113.9:587", false, false},
		{"127.0.0.1:587", true, false}, // a mail server on the gateway itself
		{"127.0.0.53:443", true, false},
		{"192.0.2.1:465", true, false},
		{"[::1]:587", true, false},
		{"10.0.0.2:465", true, false}, // one inside
		{"172.16.5.5:587", true, false},
		{"169.254.169.254:443", true, false},
		{"[fd00:ec2::254]:443", true, false},
		{"198.51.100.7:443", true, false}, // a device
		{"[64:ff9b::c633:6407]:443", true, false},
		{"[64:ff9b::a00:1]:587", true, false}, // 10.0.0.1 through NAT64
		{"[::ffff:10.0.0.1]:465", true, false},
	} {
		mail := strings.HasSuffix(c.to, ":465") || strings.HasSuffix(c.to, ":587")
		for who, uid := range map[string]uint32{"borte-notice": cfg.NoticeUID, "borte-updates": cfg.UpdatesUID} {
			want := c.pass && !(mail && who == "borte-updates")
			before := past(uid)
			err := send(t, int(uid), c.to, c.tcp)
			if gone := past(uid) > before; gone != want {
				t.Errorf("%s to %s (TCP %v): it left: %v (%v), want %v", who, c.to, c.tcp, gone, err, want)
			}
		}
		before := past(root)
		_ = send(t, int(root), c.to, c.tcp)
		if past(root) == before {
			t.Errorf("root to %s (TCP %v) was held; only Borte's own are", c.to, c.tcp)
		}
	}
}

func TestKernelLetsBorteCertdReachOnlyHTTPSAndDNSOnTheInternet(t *testing.T) {
	kernel(t)
	internet(t)
	cfg := good
	cfg.Block = netip.MustParsePrefix("198.51.100.0/24")
	cfg.Pages, cfg.Admin, cfg.Places = netip.MustParseAddr("198.51.100.1"), netip.MustParseAddr("198.51.100.2"), netip.MustParseAddr("198.51.100.3")
	cfg.Resolvers = []netip.AddrPort{netip.MustParseAddrPort("127.0.0.53:53"), netip.MustParseAddrPort("10.0.0.2:5353"),
		netip.MustParseAddrPort("[fd00::53]:53")}
	f, err := New(cfg, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	listing(t)
	certd, root := cfg.CertdUID, uint32(0)
	past := pastBortesChain(t, certd, root)

	for _, c := range []struct {
		to   string
		tcp  bool
		pass bool
	}{
		{"203.0.113.9:443", true, true},
		{"203.0.113.9:53", false, true},
		{"203.0.113.9:53", true, true},
		{"[2606:4700::1111]:443", true, true},
		{"[2606:4700::1111]:53", false, true},
		{"127.0.0.53:53", false, true}, // its resolver on the gateway itself
		{"127.0.0.53:53", true, true},
		{"10.0.0.2:5353", false, true}, // its resolver inside, on a port of its own
		{"10.0.0.2:5353", true, true},
		{"[fd00::53]:53", false, true},
		{"[fd00::53]:53", true, true},
		{"203.0.113.9:443", false, false}, // HTTPS over UDP, as QUIC sends it
		{"[2606:4700::1111]:443", false, false},
		{"203.0.113.9:80", true, false},
		{"203.0.113.9:22", true, false},
		{"203.0.113.9:5353", false, false},
		{"203.0.113.9:123", false, false},
		{"[2606:4700::1111]:80", true, false},
		{"127.0.0.53:443", true, false},
		{"127.0.0.1:53", false, false},
		{"192.0.2.1:443", true, false}, // the gateway's own address
		{"10.0.0.2:443", true, false},  // its resolver, but not DNS
		{"10.0.0.2:53", false, false},
		{"[fd00::53]:443", true, false},
		{"[fd00::53]:5353", false, false},
		{"10.0.0.3:53", false, false},
		{"172.16.5.5:443", true, false},
		{"192.168.1.1:443", true, false},
		{"100.64.0.1:443", true, false},
		{"169.254.169.254:443", true, false},
		{"198.51.100.7:443", true, false}, // a device
		{"198.51.100.7:53", false, false},
		{"[64:ff9b::c633:6407]:443", true, false}, // the device through NAT64
		{"0.0.0.0:443", true, false},
		{"[::1]:443", true, false},
		{"[fd00:ec2::254]:443", true, false},
		{"[64:ff9b::a00:1]:443", true, false}, // 10.0.0.1 through NAT64
		{"[64:ff9b::a9fe:a9fe]:53", false, false},
		{"[::ffff:10.0.0.1]:443", true, false},
	} {
		before := past(certd)
		err := send(t, int(certd), c.to, c.tcp)
		gone := past(certd) > before
		switch {
		case c.pass && !gone:
			t.Errorf("borte-certd to %s (TCP %v): held (%v); it must leave", c.to, c.tcp, err)
		case !c.pass && gone:
			t.Errorf("borte-certd to %s (TCP %v): it left; it must be dropped", c.to, c.tcp)
		case !c.pass && !c.tcp && !errors.Is(err, unix.EPERM):
			t.Errorf("borte-certd to %s: %v; a dropped datagram says EPERM", c.to, err)
		}
		before = past(root)
		_ = send(t, int(root), c.to, c.tcp)
		if past(root) == before {
			t.Errorf("root to %s (TCP %v) was held; only borte-certd is", c.to, c.tcp)
		}
	}
}

// pastBortesChain adds a table of the test's own whose output chain runs
// after Borte's and counts, per UID, the packets Borte's chain let through:
// a dropped one never reaches it. A SYN is counted as connect sends it,
// whether or not anything answers. It returns a reader of one UID's count.
func pastBortesChain(t *testing.T, uids ...uint32) func(uid uint32) uint64 {
	t.Helper()
	conn, err := nftables.New()
	if err != nil {
		t.Fatal(err)
	}
	table := conn.AddTable(&nftables.Table{Name: "borte_test_past", Family: nftables.TableFamilyINet})
	policy := nftables.ChainPolicyAccept
	chain := conn.AddChain(&nftables.Chain{Name: "output", Table: table, Hooknum: nftables.ChainHookOutput,
		Priority: nftables.ChainPriorityRef(100), Type: nftables.ChainTypeFilter, Policy: &policy})
	for _, uid := range uids {
		conn.AddRule(&nftables.Rule{Table: table, Chain: chain, Exprs: append(skuid(uid), &expr.Counter{})})
	}
	if err := conn.Flush(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.DelTable(table); _ = conn.Flush() })
	return func(uid uint32) uint64 {
		t.Helper()
		rules, err := conn.GetRules(table, chain)
		if err != nil || len(rules) != len(uids) {
			t.Fatalf("the test's own chain: %d rules, %v", len(rules), err)
		}
		for _, e := range rules[slices.Index(uids, uid)].Exprs {
			if c, ok := e.(*expr.Counter); ok {
				return c.Packets
			}
		}
		t.Fatal("the test's own rule has no counter")
		return 0
	}
}

// send makes a socket as uid, on a thread of its own, and sends one UDP
// datagram or starts one TCP connection to to. It returns what the kernel
// said: EPERM for a datagram the output chain dropped. A connection under
// way says the same whether its SYN left or not.
func send(t *testing.T, uid int, to string, tcp bool) error {
	t.Helper()
	ap, err := netip.ParseAddrPort(to)
	if err != nil {
		t.Fatal(err)
	}
	errc := make(chan error, 1)
	go func() {
		// The thread is never unlocked, so it ends with this goroutine and
		// its file-system UID with it.
		runtime.LockOSThread()
		if err := unix.Setfsuid(uid); err != nil {
			errc <- err
			return
		}
		if now, _ := unix.SetfsuidRetUid(-1); now != uid {
			errc <- fmt.Errorf("the thread's file-system UID is %d, not %d", now, uid)
			return
		}
		family, sa := unix.AF_INET6, unix.Sockaddr(nil)
		if ap.Addr().Is4() {
			family, sa = unix.AF_INET, &unix.SockaddrInet4{Port: int(ap.Port()), Addr: ap.Addr().As4()}
		} else {
			sa = &unix.SockaddrInet6{Port: int(ap.Port()), Addr: ap.Addr().As16()}
		}
		kind := unix.SOCK_DGRAM
		if tcp {
			kind = unix.SOCK_STREAM
		}
		fd, err := unix.Socket(family, kind|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			errc <- err
			return
		}
		defer unix.Close(fd)
		if tcp {
			errc <- unix.Connect(fd, sa)
			return
		}
		errc <- unix.Sendto(fd, []byte("borte"), 0, sa)
	}()
	return <-errc
}

func TestKernelLosesOnlyBortesTable(t *testing.T) {
	kernel(t)
	if err := Remove(); err != nil {
		t.Fatalf("with no table to remove: %v", err)
	}
	f, err := New(good, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	other := f.conn.AddTable(&nftables.Table{Name: "borte-not", Family: nftables.TableFamilyINet})
	same := f.conn.AddTable(&nftables.Table{Name: TableName, Family: nftables.TableFamilyIPv4})
	if err := f.conn.Flush(); err != nil {
		t.Fatal(err)
	}
	defer func() { f.conn.DelTable(other); f.conn.DelTable(same); _ = f.conn.Flush() }()
	if err := Remove(); err != nil {
		t.Fatal(err)
	}
	left, err := f.conn.ListTables()
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, l := range left {
		names = append(names, fmt.Sprint(l.Family, l.Name))
	}
	slices.Sort(names)
	if want := []string{fmt.Sprint(nftables.TableFamilyINet, "borte-not"), fmt.Sprint(nftables.TableFamilyIPv4, TableName)}; !slices.Equal(names, slices.Sorted(slices.Values(want))) {
		t.Errorf("left: %v", names)
	}
}
