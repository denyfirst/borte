package inside

import (
	"net/netip"
	"slices"
	"testing"
)

// isInside reports whether a is in one of Networks.
func isInside(a netip.Addr) bool {
	return slices.ContainsFunc(Networks(), func(p netip.Prefix) bool { return p.Contains(a) })
}

// TestEveryNetworkInsideIsListed: the host, private networks, a cloud's
// metadata service, multicast and the rest are inside, in every form a
// socket could name them; the public internet is not.
func TestEveryNetworkInsideIsListed(t *testing.T) {
	for _, a := range []string{
		"0.0.0.0", "0.1.2.3", "10.0.0.1", "10.255.255.255", "100.64.0.1", "100.127.255.254", "127.0.0.1", "127.0.0.53",
		"169.254.169.254", "172.16.0.1", "172.31.255.255", "192.0.0.170", "192.168.83.10", "198.18.0.1", "198.19.255.255",
		"224.0.0.251", "239.255.255.250", "240.0.0.1", "255.255.255.255",
		"::", "::1", "::ffff:127.0.0.1", "::ffff:10.0.0.1", "64:ff9b:1::a00:1", "100::1",
		"fc00::1", "fd00:ec2::254", "fe80::1", "fec0::1", "ff02::1",
		// IPv4 inside networks through the well-known NAT64 prefix.
		"64:ff9b::a00:1", "64:ff9b::7f00:1", "64:ff9b::a9fe:a9fe", "64:ff9b::c0a8:5301", "64:ff9b::ac10:1", "64:ff9b::6440:1",
	} {
		if !isInside(netip.MustParseAddr(a)) {
			t.Errorf("%s is not inside", a)
		}
	}
	for _, a := range []string{
		"1.1.1.1", "8.8.8.8", "9.255.255.255", "11.0.0.0", "100.63.255.255", "100.128.0.0", "126.255.255.255", "128.0.0.1",
		"169.253.255.255", "172.15.255.255", "172.32.0.0", "172.65.32.248", "192.0.1.255", "192.167.255.255", "192.169.0.0",
		"198.17.255.255", "198.20.0.0", "223.255.255.255",
		"203.0.113.2", "198.51.100.1", "192.0.2.1", // documentation: a lab's internet
		"2606:4700:60:0:f53d:5624:85c7:3a2c", "2a01:4f8::1", "2001:db8::1", "64:ff9b::808:808", "64:ff9b::ac41:20f8", "fbff::1", "fe00::1",
	} {
		if isInside(netip.MustParseAddr(a)) {
			t.Errorf("%s, on the internet, is inside", a)
		}
	}
}

// TestEachIPv4NetworkComesAgainThroughNAT64: every IPv4 network is listed
// once as itself and once in its NAT64 form, and nothing else is IPv4.
func TestEachIPv4NetworkComesAgainThroughNAT64(t *testing.T) {
	all := Networks()
	var four []netip.Prefix
	for _, p := range all {
		if !p.IsValid() || p.Masked() != p {
			t.Errorf("%s is not a canonical network", p)
		}
		if p.Addr().Is4() {
			four = append(four, p)
		}
	}
	if len(four) == 0 || len(all) != 2*len(four)+len(v6) {
		t.Fatalf("%d networks, %d of them IPv4", len(all), len(four))
	}
	for _, p := range four {
		n, a := NAT64(p), p.Addr().As4()
		first := netip.AddrFrom16([16]byte{0, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0, a[0], a[1], a[2], a[3]})
		if !slices.Contains(all, n) || n.Bits() != 96+p.Bits() || n.Addr() != first {
			t.Errorf("%s has no NAT64 form %s in the list", p, n)
		}
	}
	if got := NAT64(netip.MustParsePrefix("10.0.0.0/8")); got != netip.MustParsePrefix("64:ff9b::a00:0/104") {
		t.Fatalf("NAT64 of 10.0.0.0/8: %s", got)
	}
	if p := netip.MustParsePrefix("fc00::/7"); NAT64(p) != p {
		t.Fatal("an IPv6 network changed")
	}
	all[0] = netip.Prefix{}
	if !Networks()[0].IsValid() {
		t.Fatal("a caller changed the list itself")
	}
}
