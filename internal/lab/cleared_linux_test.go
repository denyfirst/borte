//go:build linux

package lab

import (
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/google/nftables"
)

// rulesAreCleared does to the server what `nft flush ruleset` does, and
// nftables.service whenever it starts, stops or reloads: every table of the
// host's goes, Borte's too. The phone, unlocked as it is, still gets to
// neither end that is open to nobody: the wiki's own port, past borte-proxy,
// and a program of the server's own. A moment later it reaches its places as
// before, with no new code.
func (p *phone) rulesAreCleared(t *testing.T, s *site) {
	t.Helper()
	own, err := net.Listen("tcp4", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	defer own.Close()
	go func() {
		for {
			c, err := own.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	pages := netip.MustParsePrefix(serverBlock).Addr().Next()
	closed := map[string]string{
		"the wiki's own port":           netip.AddrPortFrom(host1, 8080).String(),
		"a program of the server's own": netip.AddrPortFrom(pages, netip.MustParseAddrPort(own.Addr().String()).Port()).String(),
	}
	stays := func(when string) {
		t.Helper()
		for what, at := range closed {
			if err := p.ns.in(func() error {
				c, err := net.DialTimeout("tcp4", at, quiet/4)
				if err == nil {
					_ = c.Close()
				}
				return err
			}); err == nil {
				t.Errorf("%s: %s answered %s", p.name, what, when)
			}
		}
	}
	stays("before the rules were cleared")

	c, err := nftables.New()
	if err != nil {
		t.Fatal(err)
	}
	c.FlushRuleset()
	if err := c.Flush(); err != nil {
		t.Fatal(err)
	}
	since := time.Now()
	for back := false; !back; {
		tables, err := c.ListTablesOfFamily(nftables.TableFamilyINet)
		if err != nil {
			t.Fatal(err)
		}
		for _, table := range tables {
			back = back || table.Name == "borte"
		}
		if !back && time.Since(since) > quiet {
			t.Fatal("the server's rules were cleared, and Borte's did not come back: the kernel forwards whatever a device sends")
		}
	}
	t.Logf("Borte's rules stand again %v after they were cleared", time.Since(since))
	for time.Since(since) < 4*time.Second { // borte-netd starts anew within it
		stays("after the rules were cleared")
	}
	p.reachesPlaces(t, s)
}
