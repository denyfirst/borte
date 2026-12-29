package firewall

import (
	"bytes"
	"errors"
	"net/netip"
	"slices"
	"testing"

	"github.com/denyfirst/borte/internal/ceiling"
)

var good = Config{
	Interface:  "wg0",
	MTU:        1280,
	Block:      netip.MustParsePrefix("10.77.0.0/24"),
	Pages:      netip.MustParseAddr("10.77.0.1"),
	Admin:      netip.MustParseAddr("10.77.0.2"),
	Places:     netip.MustParseAddr("10.77.0.3"),
	ProxyUID:   981,
	CertdUID:   983,
	NoticeUID:  984,
	UpdatesUID: 985,
	Resolvers:  []netip.AddrPort{netip.MustParseAddrPort("127.0.0.53:53"), netip.MustParseAddrPort("[2001:db8::53]:53")},
}

func TestFirewallConfigRefusesWhatCouldMisdirectARule(t *testing.T) {
	if err := good.check(); err != nil {
		t.Fatalf("a sound configuration: %v", err)
	}
	for name, mutate := range map[string]func(*Config){
		"no interface":                 func(c *Config) { c.Interface = "" },
		"an interface too long":        func(c *Config) { c.Interface = "wg0123456789abcd" },
		"a space in the name":          func(c *Config) { c.Interface = "wg 0" },
		"a slash in the name":          func(c *Config) { c.Interface = "wg/0" },
		"a NUL in the name":            func(c *Config) { c.Interface = "wg\x000" },
		"root as the proxy":            func(c *Config) { c.ProxyUID = 0 },
		"no block":                     func(c *Config) { c.Block = netip.Prefix{} },
		"host bits in the block":       func(c *Config) { c.Block = netip.PrefixFrom(netip.MustParseAddr("10.77.0.5"), 24) },
		"no packets' size":             func(c *Config) { c.MTU = 0 },
		"packets IPv6 forbids":         func(c *Config) { c.MTU = 1279 },
		"packets too large":            func(c *Config) { c.MTU = 9001 },
		"pages outside":                func(c *Config) { c.Pages = netip.MustParseAddr("10.78.0.1") },
		"places on the first":          func(c *Config) { c.Places = netip.MustParseAddr("10.77.0.0") },
		"one address twice":            func(c *Config) { c.Admin = c.Pages },
		"no admin address":             func(c *Config) { c.Admin = netip.Addr{} },
		"root as borte-certd":          func(c *Config) { c.CertdUID = 0 },
		"borte-certd as the proxy":     func(c *Config) { c.CertdUID = c.ProxyUID },
		"no borte-notice":              func(c *Config) { c.NoticeUID = 0 },
		"the proxy as a sender":        func(c *Config) { c.NoticeUID = c.ProxyUID },
		"borte-certd as a sender":      func(c *Config) { c.NoticeUID = c.CertdUID },
		"no borte-updates":             func(c *Config) { c.UpdatesUID = 0 },
		"one user that asks and sends": func(c *Config) { c.UpdatesUID = c.NoticeUID },
		"the proxy asks":               func(c *Config) { c.UpdatesUID = c.ProxyUID },
		"four resolvers": func(c *Config) {
			c.Resolvers = append(slices.Clone(c.Resolvers), netip.MustParseAddrPort("192.0.2.1:53"), netip.MustParseAddrPort("192.0.2.2:53"))
		},
		"a resolver twice":       func(c *Config) { c.Resolvers = []netip.AddrPort{c.Resolvers[0], c.Resolvers[0]} },
		"a resolver on port 0":   func(c *Config) { c.Resolvers = []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:0")} },
		"every address resolves": func(c *Config) { c.Resolvers = []netip.AddrPort{netip.MustParseAddrPort("0.0.0.0:53")} },
		"a mapped resolver":      func(c *Config) { c.Resolvers = []netip.AddrPort{netip.MustParseAddrPort("[::ffff:192.0.2.1]:53")} },
		"a multicast resolver":   func(c *Config) { c.Resolvers = []netip.AddrPort{netip.MustParseAddrPort("224.0.0.251:5353")} },
		"no resolver address":    func(c *Config) { c.Resolvers = []netip.AddrPort{{}} },
	} {
		c := good
		mutate(&c)
		if !errors.Is(c.check(), ErrConfig) {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestSetElementsMatchTheKernelsLayout(t *testing.T) {
	key, end := grantKeys(netip.MustParseAddr("10.77.0.10"), ceiling.TCP, netip.MustParsePrefix("10.20.0.0/16"), ceiling.PortRange{First: 22, Last: 443})
	wantKey := []byte{10, 77, 0, 10, 6, 0, 0, 0, 10, 20, 0, 0, 0, 22, 0, 0}
	wantEnd := []byte{10, 77, 0, 10, 6, 0, 0, 0, 10, 20, 255, 255, 1, 187, 0, 0}
	if !bytes.Equal(key, wantKey) || !bytes.Equal(end, wantEnd) {
		t.Fatalf("IPv4 grant:\n key %v\nwant %v\n end %v\nwant %v", key, wantKey, end, wantEnd)
	}
	key, end = grantKeys(netip.MustParseAddr("fd77::a"), ceiling.UDP, netip.MustParsePrefix("fd20:1::/64"), ceiling.PortRange{First: 53, Last: 53})
	if len(key) != 16+4+16+4 || len(end) != len(key) || key[16] != 17 || key[38] != 0 || key[37] != 53 || end[37] != 53 {
		t.Fatalf("IPv6 grant: %v / %v", key, end)
	}
	if !bytes.Equal(end[20:28], []byte{0xfd, 0x20, 0, 1, 0, 0, 0, 0}) || !bytes.Equal(end[28:36], bytes.Repeat([]byte{0xff}, 8)) {
		t.Fatalf("IPv6 grant end address: %v", end[20:36])
	}
	if got := backendKey(netip.MustParseAddrPort("10.20.5.10:8080")); !bytes.Equal(got, []byte{10, 20, 5, 10, 0x1f, 0x90, 0, 0}) {
		t.Fatalf("backend: %v", got)
	}
	if got := ifname("wg0"); len(got) != 16 || !bytes.Equal(got[:4], []byte("wg0\x00")) {
		t.Fatalf("ifname: %q", got)
	}
}

func TestPrefixMaskSetsOnlyTheNetworkBits(t *testing.T) {
	for p, want := range map[string][]byte{
		"10.77.0.0/24":    {255, 255, 255, 0},
		"100.64.0.0/10":   {255, 192, 0, 0},
		"10.0.0.0/8":      {255, 0, 0, 0},
		"fd77:1::/64":     append(bytes.Repeat([]byte{255}, 8), make([]byte, 8)...),
		"fd77:1:2:3::/63": append(append(bytes.Repeat([]byte{255}, 7), 254), make([]byte, 8)...),
	} {
		if got := prefixMask(netip.MustParsePrefix(p)); !bytes.Equal(got, want) {
			t.Errorf("%s: %v, want %v", p, got, want)
		}
	}
}
