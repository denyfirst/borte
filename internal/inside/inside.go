// Package inside names the networks that are not the public internet.
//
// borte-certd, borte-notice and borte-updates are the three Borte processes that
// talk to the internet beyond the host's resolvers, and they must never reach
// anything inside: not the host, not the networks behind the gate, not a
// cloud's metadata service, not the tunnel. Both fences of each take this one
// list, systemd's IPAddressDeny and borte-netd's output chain, so neither can
// drift from the other.
package inside

import "net/netip"

// nat64 is the well-known NAT64 prefix (RFC 6052). An IPv4 network is
// also reached as this prefix followed by its address, through a NAT64
// gateway, so each IPv4 network below is listed in that form too.
var nat64 = netip.MustParsePrefix("64:ff9b::/96")

// v4 are the IPv4 networks that are not the public internet. The
// documentation networks are left out: nothing real uses them, and a
// lab's internet does.
var v4 = [...]netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),      // this network: 0.0.0.0 reaches the host itself
	netip.MustParsePrefix("10.0.0.0/8"),     // private
	netip.MustParsePrefix("100.64.0.0/10"),  // shared address space, behind a carrier's NAT
	netip.MustParsePrefix("127.0.0.0/8"),    // loopback
	netip.MustParsePrefix("169.254.0.0/16"), // link-local, where clouds keep their metadata service
	netip.MustParsePrefix("172.16.0.0/12"),  // private
	netip.MustParsePrefix("192.0.0.0/24"),   // IETF protocol assignments
	netip.MustParsePrefix("192.168.0.0/16"), // private
	netip.MustParsePrefix("198.18.0.0/15"),  // benchmarking
	netip.MustParsePrefix("224.0.0.0/3"),    // multicast, reserved, and broadcast
}

// v6 are the IPv6 networks that are not the public internet, before the
// NAT64 forms of v4.
var v6 = [...]netip.Prefix{
	netip.MustParsePrefix("::/128"),         // unspecified: reaches the host itself
	netip.MustParsePrefix("::1/128"),        // loopback
	netip.MustParsePrefix("::ffff:0:0/96"),  // IPv4-mapped
	netip.MustParsePrefix("64:ff9b:1::/48"), // local-use NAT64 (RFC 8215), which may map private IPv4 addresses
	netip.MustParsePrefix("100::/64"),       // discard-only
	netip.MustParsePrefix("fc00::/7"),       // unique local
	netip.MustParsePrefix("fe80::/10"),      // link-local
	netip.MustParsePrefix("fec0::/10"),      // site-local, deprecated but still routable on old networks
	netip.MustParsePrefix("ff00::/8"),       // multicast
}

// Networks returns every network that is not the public internet: the
// IPv4 ones, then the IPv6 ones, then the IPv4 ones again in their NAT64
// form. The caller may change the slice.
func Networks() []netip.Prefix {
	out := make([]netip.Prefix, 0, 2*len(v4)+len(v6))
	out = append(out, v4[:]...)
	out = append(out, v6[:]...)
	for _, p := range v4 {
		out = append(out, NAT64(p))
	}
	return out
}

// NAT64 returns an IPv4 network in its well-known NAT64 form. Any other
// network comes back as it is.
func NAT64(p netip.Prefix) netip.Prefix {
	if !p.IsValid() || !p.Addr().Is4() {
		return p
	}
	b := nat64.Addr().As16()
	a := p.Addr().As4()
	copy(b[12:], a[:])
	return netip.PrefixFrom(netip.AddrFrom16(b), nat64.Bits()+p.Bits())
}
