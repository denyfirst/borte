// Package devices holds what root's CLI decides about devices before and
// after it asks borte-netd: which address a new device takes, which device
// an address names, and what the device's owner types or scans.
//
// It reads borte-netd's saved state, which root can read, instead of a
// second list of its own: the helper's state is what the kernel holds.
package devices

import (
	"encoding/base64"
	"errors"
	"net/netip"
	"slices"

	"github.com/denyfirst/borte/internal/install"
	"github.com/denyfirst/borte/internal/netd"
	"github.com/denyfirst/borte/internal/wgconf"
)

// ErrKey is returned for text that is not a WireGuard public key. It does
// not repeat the text, which could be a private key pasted by mistake.
var ErrKey = errors.New("not a WireGuard public key (44 characters of base64)")

// ErrFull is returned when every address in the block is taken or held.
var ErrFull = errors.New("devices: no address is free in the tunnel block")

// Addr reports whether a may be a device's address in block, by
// install.DeviceAddr's rule.
func Addr(block netip.Prefix, a netip.Addr) bool { return install.DeviceAddr(block, a) }

// Free returns the lowest address a new device may take: a device address
// no device holds and no revocation still holds in quarantine at now.
func Free(block netip.Prefix, s netd.Snapshot, now int64) (netip.Addr, error) {
	taken := make(map[netip.Addr]bool, len(s.Peers)+len(s.Quarantine))
	for _, p := range s.Peers {
		taken[p.Addr] = true
	}
	for _, q := range s.Quarantine {
		if q.Until > now {
			taken[q.Addr] = true
		}
	}
	for a := range install.DeviceAddrs(block) {
		if !taken[a] {
			return a, nil
		}
	}
	return netip.Addr{}, ErrFull
}

// Find returns the public key of the device at a.
func Find(s netd.Snapshot, a netip.Addr) ([32]byte, bool) {
	for _, p := range s.Peers {
		if p.Addr == a {
			return [32]byte(p.Key), true
		}
	}
	return [32]byte{}, false
}

// Row is one device as the list shows it. It holds no preshared key.
type Row struct {
	Addr  netip.Addr
	Key   string // the public key, as the WireGuard app shows it
	Until int64  // 0: no end
}

// List returns the enrolled devices in address order.
func List(s netd.Snapshot) []Row {
	rows := make([]Row, 0, len(s.Peers))
	for _, p := range s.Peers {
		rows = append(rows, Row{Addr: p.Addr, Key: base64.StdEncoding.EncodeToString(p.Key[:]), Until: p.Until})
	}
	slices.SortFunc(rows, func(a, b Row) int { return a.Addr.Compare(b.Addr) })
	return rows
}

// Endpoint is the gateway's name or address and its port, as a device's
// configuration takes it: an IPv6 address in brackets.
func Endpoint(s install.Settings) string { return s.Peer() }

// Config is the configuration a device scans: its own key pair's private
// half, its address, borted's resolver on the pages address, the gateway's
// key, a preshared key and the networks it routes into the tunnel.
func Config(s install.Settings, a netip.Addr, private, server, psk [32]byte) (string, error) {
	return wgconf.Device{
		PrivateKey: private, Address: a, DNS: s.Pages, ServerKey: server, PSK: psk, HasPSK: true,
		Endpoint: Endpoint(s), AllowedIPs: s.AllowedIPs,
	}.Text()
}

// Remote is what the owner of a device enrolled by its public key types
// into the WireGuard app. It carries no secret: the private key never left
// the device, and no preshared key is made for it.
func Remote(s install.Settings, a netip.Addr, server [32]byte) (string, error) {
	return wgconf.Device{Address: a, DNS: s.Pages, ServerKey: server, Endpoint: Endpoint(s), AllowedIPs: s.AllowedIPs}.Remote()
}

// ParseKey reads a public key as the WireGuard app shows it: canonical
// base64 of 32 bytes, not zero.
func ParseKey(text string) ([32]byte, error) {
	var k netd.Key32
	if err := k.UnmarshalText([]byte(text)); err != nil {
		return [32]byte{}, ErrKey
	}
	return [32]byte(k), nil
}
