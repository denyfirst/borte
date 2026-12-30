//go:build linux

package firewall

import (
	"net/netip"
	"testing"
	"time"

	"github.com/google/nftables"

	"github.com/denyfirst/borte/internal/ceiling"
	"github.com/denyfirst/borte/internal/netd"
)

// TestKernelIsAskedWhetherTheFirewallStands: what root is told of it is what
// the kernel has, whoever changed that.
func TestKernelIsAskedWhetherTheFirewallStands(t *testing.T) {
	kernel(t)
	is := func(when string, holds, opens bool) {
		t.Helper()
		if h, o, err := Stands(); err != nil || h != holds || o != opens {
			t.Errorf("%s: holds %v and opens %v, %v", when, h, o, err)
		}
	}
	conn, err := nftables.New()
	if err != nil {
		t.Fatal(err)
	}
	conn.FlushRuleset() // what an earlier test left
	if err := conn.Flush(); err != nil {
		t.Fatal(err)
	}
	is("with no table", false, false)
	conn.AddTable(&nftables.Table{Name: "another", Family: nftables.TableFamilyINet})
	if err := conn.Flush(); err != nil {
		t.Fatal(err)
	}
	is("with somebody else's table", false, false) // which stays beside Borte's below

	dev, until := netip.MustParseAddr("10.77.0.10"), time.Now().Add(time.Hour).Unix()
	ssh := netd.Change{Op: netd.OpAllow, Addr: dev, Proto: ceiling.TCP, Network: netip.MustParsePrefix("10.20.0.0/16"),
		Ports: []ceiling.PortRange{{First: 22, Last: 22}}, Until: until}
	locked := ssh
	locked.NeedsUnlock = true
	for name, change := range map[string]netd.Change{
		"a place": ssh, "a place that needs a code": locked,
		"a web place":         {Op: netd.OpAllowBackend, Backend: netip.MustParseAddrPort("10.20.5.10:8080")},
		"a web place at IPv6": {Op: netd.OpAllowBackend, Backend: netip.MustParseAddrPort("[fd20:1::5]:443")},
	} {
		f, err := New(good, time.Now)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.Apply([]netd.Change{{Op: netd.OpAdmit, Addr: dev}}); err != nil {
			t.Fatal(err)
		}
		is("newly made", true, false)
		if err := f.Apply([]netd.Change{change}); err != nil {
			t.Fatal(err)
		}
		is("with "+name, true, true)
		f.Close()
	}

	for _, emptied := range []string{chainForward, chainInput} {
		f, err := New(good, time.Now)
		if err != nil {
			t.Fatal(err)
		}
		f.conn.FlushChain(&nftables.Chain{Name: emptied, Table: f.table})
		if err := f.conn.Flush(); err != nil {
			t.Fatal(err)
		}
		is("with no rule in "+emptied, false, false)
		f.Close()
	}

	conn.FlushRuleset()
	table := conn.AddTable(&nftables.Table{Name: TableName, Family: nftables.TableFamilyINet})
	if err := conn.Flush(); err != nil {
		t.Fatal(err)
	}
	is("with an empty table of its name", false, false)
	conn.AddChain(&nftables.Chain{Name: chainForward, Table: table})
	conn.AddChain(&nftables.Chain{Name: chainInput, Table: table})
	if err := conn.Flush(); err != nil {
		t.Fatal(err)
	}
	is("with chains and no rule", false, false)
}
