// Package firewall keeps Borte's own nftables table, `inet borte`, the
// kernel half of the ceiling.
//
// It never touches the host's other tables. Its chains run just before the
// usual filter priority, and every drop in them is final, so the host
// firewall can only narrow what Borte allows, never widen it:
//
//	forward:     device to device: drop
//	             TCP being opened, either way: neither side is asked for more
//	             than one of the tunnel's packets holds
//	             device . proto . address . port in @grants: accept
//	             unlocked device and in @grants_locked: accept
//	             anything else from a device: refused, then drop
//	             to a device, a reply (ct established) to what the device may
//	             still send, by the same sets: accept; an ICMP error about
//	             its traffic (ct related): accept; any other reply: refused,
//	             then drop; anything else: drop
//	             a tunnel address arriving on another interface: drop
//	             with ForwardOnlyTunnel, anything else forwarded: drop
//	input:       to a tunnel address, or from one, on another interface: drop
//	             from a device: DNS and the unlock page on the pages
//	             address, 80 and 443 on the places address, 443 on the admin
//	             address for devices in @admins; anything else: drop
//	output:      from the admin address into the tunnel: only from 443, and only
//	             to devices in @admins, so leaving the set ends an open
//	             connection both ways; anything else from it: drop
//	             borte-proxy's UID: any address of the gateway itself: drop;
//	             a backend in @backends4 or @backends6: accept; an app
//	             opened for a look in @looks4 or @looks6: accept; else: drop
//	             borte-certd's UID, borte-notice's and borte-updates': DNS to
//	             the host's resolvers: accept; any address of the gateway
//	             itself, any network inside (package inside) and the tunnel
//	             block (an IPv4 one in its NAT64 form too): drop; for
//	             borte-certd TCP 443 and DNS on UDP or TCP 53, for
//	             borte-notice TCP 443, 465 and 587, for borte-updates TCP 443:
//	             accept; anything else: drop, with no rule for replies
//	postrouting: from the tunnel to elsewhere: masquerade
//	refused:     TCP: answer the sender with a reset, so both sides of a
//	             connection whose access has ended learn it when they send.
//	             Empty in a fresh table, until netd.OpEndRefused says that
//	             every grant is in place: a restart of borte-netd only makes
//	             open connections wait
//
// Set elements carry the end of their grant, their unlock window, their
// admin device's enrolment or their look as a kernel timeout, so access ends
// on time even if borte-netd is not running. The kernel is programmed over netlink; no
// nft command or file is written.
package firewall

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"slices"

	"github.com/denyfirst/borte/internal/ceiling"
	"github.com/denyfirst/borte/internal/lookup"
)

// Config is what the table is built from.
type Config struct {
	Interface  string       // the WireGuard interface, "wg0"
	MTU        int          // its packets' size, which TCP through it is held to
	Block      netip.Prefix // devices' addresses
	Pages      netip.Addr   // DNS and the unlock page
	Admin      netip.Addr   // the admin page, for @admins only
	Places     netip.Addr   // borte-proxy's web places
	ProxyUID   uint32       // borte-proxy's UID, held by the output chain
	CertdUID   uint32       // borte-certd's UID, held by the output chain to the internet
	NoticeUID  uint32       // borte-notice's UID, held to it too
	UpdatesUID uint32       // borte-updates' UID, held to it too
	// Resolvers are the host's, which borte-certd, borte-notice and
	// borte-updates may ask even where they live on the gateway itself or
	// inside.
	Resolvers []netip.AddrPort
	// ForwardOnlyTunnel drops every forwarded packet that neither comes from
	// nor goes to the tunnel. The installer sets it when the host forwarded
	// nothing before Borte, so turning forwarding on for devices does not
	// make the host a router between its other networks.
	ForwardOnlyTunnel bool
}

// Names in the kernel.
const (
	TableName     = "borte"
	chainForward  = "forward"
	chainInput    = "input"
	setGrants     = "grants"
	setLocked     = "grants_locked"
	setUnlocked   = "unlocked"
	setAdmins     = "admins"
	setBackends4  = "backends4"
	setBackends6  = "backends6"
	setLooks4     = "looks4"
	setLooks6     = "looks6"
	maxIfnameSize = 16 // IFNAMSIZ, including the terminating NUL
)

// ErrConfig is returned for a configuration New refuses.
var ErrConfig = errors.New("invalid firewall configuration")

func (c Config) check() error {
	b := c.Block
	if c.Interface == "" || len(c.Interface) >= maxIfnameSize || c.MTU < 1280 || c.MTU > 9000 ||
		!Apart(c.ProxyUID, c.CertdUID, c.NoticeUID, c.UpdatesUID) || len(c.Resolvers) > lookup.MaxUpstreams ||
		!b.IsValid() || b.Masked() != b || b.Addr().Is4In6() {
		return ErrConfig
	}
	for i, r := range c.Resolvers {
		if !lookup.ValidUpstream(r) || slices.Contains(c.Resolvers[:i], r) {
			return ErrConfig
		}
	}
	for _, r := range c.Interface {
		if r <= ' ' || r > '~' || r == '/' {
			return ErrConfig
		}
	}
	for _, a := range []netip.Addr{c.Pages, c.Admin, c.Places} {
		if !b.Contains(a) || a == b.Addr() {
			return ErrConfig
		}
	}
	if c.Pages == c.Admin || c.Pages == c.Places || c.Admin == c.Places {
		return ErrConfig
	}
	return nil
}

// Apart reports whether uids are each a user of its own, and none is root.
func Apart(uids ...uint32) bool {
	for i, u := range uids {
		if u == 0 || slices.Contains(uids[:i], u) {
			return false
		}
	}
	return true
}

// ifname is an interface name as the kernel compares it: NUL-padded.
func ifname(name string) []byte {
	b := make([]byte, maxIfnameSize)
	copy(b, name)
	return b
}

// The kernel stores each part of a concatenated key in whole 32-bit
// registers, so every part is padded to a multiple of four bytes.
func pad4(b []byte) []byte {
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	return b
}

func lastAddr(p netip.Prefix) netip.Addr {
	raw := p.Addr().AsSlice()
	for i := range raw {
		hostBits := min(max(8*(i+1)-p.Bits(), 0), 8)
		raw[i] |= byte(1<<hostBits - 1)
	}
	a, _ := netip.AddrFromSlice(raw)
	return a
}

func port(p uint16) []byte { return binary.BigEndian.AppendUint16(nil, p) }

// grantKeys returns the interval element for one port range of a grant:
// device . protocol . network . ports, from the first address and port to
// the last.
func grantKeys(device netip.Addr, proto ceiling.Proto, network netip.Prefix, ports ceiling.PortRange) (key, keyEnd []byte) {
	build := func(addr netip.Addr, p uint16) []byte {
		var b []byte
		b = append(b, pad4(device.AsSlice())...)
		b = append(b, pad4([]byte{byte(proto)})...)
		b = append(b, pad4(addr.AsSlice())...)
		return append(b, pad4(port(p))...)
	}
	return build(network.Addr(), ports.First), build(lastAddr(network), ports.Last)
}

// backendKey returns the element for one web place backend: address . port.
func backendKey(b netip.AddrPort) []byte {
	return append(pad4(b.Addr().AsSlice()), pad4(port(b.Port()))...)
}

// prefixMask is the network mask of a prefix: its leading bits set, the
// rest clear, as long as its address.
func prefixMask(p netip.Prefix) []byte {
	m := make([]byte, p.Addr().BitLen()/8)
	for i := range p.Bits() {
		m[i/8] |= 0x80 >> (i % 8)
	}
	return m
}
