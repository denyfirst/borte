//go:build linux

package firewall

import (
	"context"
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/google/nftables"

	"github.com/denyfirst/borte/internal/ceiling"
	"github.com/denyfirst/borte/internal/netd"
)

// kept is a Keep under way.
type kept struct {
	end  context.CancelFunc
	over chan struct{}
	lost bool
	err  error
}

func keeping(t *testing.T, f *Firewall) *kept {
	t.Helper()
	ctx, end := context.WithCancel(t.Context())
	k := &kept{end: end, over: make(chan struct{})}
	go func() {
		defer close(k.over)
		k.lost, k.err = f.Keep(ctx)
	}()
	t.Cleanup(func() { end(); <-k.over })
	return k
}

// says waits for Keep's answer, less long than it goes without looking on
// its own: the kernel's word is what it has to go by.
func (k *kept) says(t *testing.T, when string) (lost bool) {
	t.Helper()
	select {
	case <-k.over:
	case <-time.After(lookAnew / 2):
		t.Fatalf("Keep says nothing %s", when)
	}
	if k.err != nil {
		t.Fatalf("Keep %s: %v", when, k.err)
	}
	return k.lost
}

// rules is how many rules each chain of the kernel's `inet borte` has.
func rules(t *testing.T) map[string]int {
	t.Helper()
	c, err := nftables.New()
	if err != nil {
		t.Fatal(err)
	}
	table := &nftables.Table{Name: TableName, Family: nftables.TableFamilyINet}
	chains, err := c.ListChainsOfTableFamily(table.Family)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]int{}
	for _, chain := range chains {
		if chain.Table.Name != TableName {
			continue
		}
		all, err := c.GetRules(table, chain)
		if err != nil {
			t.Fatal(err)
		}
		out[chain.Name] = len(all)
	}
	return out
}

// TestKernelPutsTheTableBackWhenItIsCleared: whatever takes Borte's table
// away, the kernel holds the same rules again before anything else, with no
// grant and nothing told to end yet, and Keep says it was lost. The table that
// came back takes changes like the first.
func TestKernelPutsTheTableBackWhenItIsCleared(t *testing.T) {
	kernel(t)
	device := netip.MustParseAddr("10.77.0.10")
	grant := netd.Change{Op: netd.OpAllow, Addr: device, Proto: ceiling.TCP, Network: netip.MustParsePrefix("10.20.1.5/32"), Ports: []ceiling.PortRange{{First: 22, Last: 22}}}
	mine := &nftables.Table{Name: TableName, Family: nftables.TableFamilyINet}
	for name, clears := range map[string]func(c *nftables.Conn){
		"nft flush ruleset":             func(c *nftables.Conn) { c.FlushRuleset() },
		"nft delete table inet borte":   func(c *nftables.Conn) { c.DelTable(mine) },
		"another table of the one name": func(c *nftables.Conn) { c.DelTable(mine); c.AddTable(mine) },
	} {
		t.Run(name, func(t *testing.T) {
			f, err := New(good, time.Now)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			whole := rules(t)
			if err := f.Apply([]netd.Change{grant, {Op: netd.OpAdmit, Addr: device}, {Op: netd.OpEndRefused}}); err != nil {
				t.Fatal(err)
			}
			if now := rules(t); len(whole) < 5 || now["refused"] != whole["refused"]+1 {
				t.Fatalf("the test sees no rules to lose: %v, %v", whole, now)
			}
			k := keeping(t, f)

			c, err := nftables.New()
			if err != nil {
				t.Fatal(err)
			}
			clears(c)
			since := time.Now()
			if err := c.Flush(); err != nil {
				t.Fatal(err)
			}
			if !k.says(t, "after "+name) {
				t.Fatal("Keep ended and did not see the table was lost")
			}
			t.Logf("back after %v", time.Since(since))
			now := rules(t)
			for chain, n := range whole {
				if now[chain] != n {
					t.Errorf("%s has %d rules, and had %d when it was new", chain, now[chain], n)
				}
			}
			for _, set := range []string{setGrants, setAdmins} {
				if els := elements(t, f, set); len(els) != 0 {
					t.Errorf("%s came back holding %d elements", set, len(els))
				}
			}
			if err := f.Apply([]netd.Change{grant, {Op: netd.OpEndRefused}}); err != nil {
				t.Fatalf("a change after it: %v", err)
			}
			if els := elements(t, f, setGrants); len(els) == 0 || rules(t)["refused"] != whole["refused"]+1 {
				t.Error("the table that came back takes no change")
			}
		})
	}
}

// TestKernelSeesATableLostBeforeItWasWatched: the table may go before Keep
// has begun, while borte-netd restores its state.
func TestKernelSeesATableLostBeforeItWasWatched(t *testing.T) {
	kernel(t)
	f, err := New(good, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	c, err := nftables.New()
	if err != nil {
		t.Fatal(err)
	}
	c.FlushRuleset()
	if err := c.Flush(); err != nil {
		t.Fatal(err)
	}
	if !keeping(t, f).says(t, "of a table already gone") || rules(t)["forward"] == 0 {
		t.Fatal("Keep left the kernel without the table")
	}
}

// TestKernelKeepsOneTableThroughOtherChanges: Borte's own changes and other
// tables' come and go, and Keep says nothing until it is told to end.
func TestKernelKeepsOneTableThroughOtherChanges(t *testing.T) {
	kernel(t)
	f, err := New(good, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	k := keeping(t, f)
	c, err := nftables.New()
	if err != nil {
		t.Fatal(err)
	}
	for i := range 20 {
		if err := f.Apply([]netd.Change{{Op: netd.OpAdmit, Addr: netip.AddrFrom4([4]byte{10, 77, 0, byte(10 + i)})}}); err != nil {
			t.Fatal(err)
		}
		// The same name in another family is another table.
		for _, other := range []*nftables.Table{{Name: "borte-not", Family: nftables.TableFamilyINet}, {Name: TableName, Family: nftables.TableFamilyIPv4}} {
			c.AddTable(other)
			if err := c.Flush(); err != nil {
				t.Fatal(err)
			}
			c.DelTable(other)
			if err := c.Flush(); err != nil {
				t.Fatal(err)
			}
		}
	}
	select {
	case <-k.over:
		t.Fatalf("Keep ended: lost %v, %v", k.lost, k.err)
	case <-time.After(300 * time.Millisecond):
	}
	if n := len(elements(t, f, setAdmins)); n != 20 {
		t.Errorf("%d admins of 20 are in the table", n)
	}
	k.end()
	if k.says(t, "when told to end") {
		t.Error("Keep says a table was lost that never was")
	}
}

// TestKernelIsAskedWhenItHadTooMuchToTell: with more news of other tables
// than the watch's queue takes, Keep neither ends nor misses that its own
// table went.
func TestKernelIsAskedWhenItHadTooMuchToTell(t *testing.T) {
	kernel(t)
	f, err := New(good, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	c, err := nftables.New()
	if err != nil {
		t.Fatal(err)
	}
	k := keeping(t, f)
	// While the test holds the table, Keep waits and reads nothing.
	floods := func(last func()) {
		t.Helper()
		f.mu.Lock()
		defer f.mu.Unlock()
		for range 60 {
			for i := range 80 {
				other := &nftables.Table{Name: fmt.Sprintf("borte-not-with-a-long-name-%d", i), Family: nftables.TableFamilyINet}
				c.AddTable(other)
				c.DelTable(other)
			}
			if err := c.Flush(); err != nil {
				t.Fatal(err)
			}
		}
		last()
		if err := c.Flush(); err != nil {
			t.Fatal(err)
		}
	}
	for range 3 {
		floods(func() {})
	}
	select {
	case <-k.over:
		t.Fatalf("Keep ended: lost %v, %v", k.lost, k.err)
	case <-time.After(300 * time.Millisecond):
	}
	floods(func() { c.DelTable(f.table) })
	if !k.says(t, "after too much news") || rules(t)["forward"] == 0 {
		t.Fatal("Keep missed that the table went")
	}
}
