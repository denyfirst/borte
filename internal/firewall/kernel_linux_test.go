//go:build linux

package firewall

import (
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"testing"
	"time"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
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
	if err != nil || len(sets) != 6 {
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
	if !slices.Equal(names, []string{"forward", "input", "output", "postrouting"}) {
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
