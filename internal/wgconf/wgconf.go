// Package wgconf writes a device's WireGuard configuration: the text the
// official apps import from a QR code or a file.
//
// Every value is checked before it is written, so nothing can add a line
// to the configuration: no PreUp, PostUp or other command, no second peer.
// The endpoint is a DNS name or an IP literal and a port; addresses and
// networks are canonical; keys are 32 bytes and not zero.
package wgconf

import (
	"encoding/base64"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// Device is one device's configuration.
type Device struct {
	PrivateKey [32]byte       // the device's, made at enrolment and shown once
	Address    netip.Addr     // the device's tunnel address
	DNS        netip.Addr     // the gateway's resolver; zero for none
	ServerKey  [32]byte       // the gateway's public key
	PSK        [32]byte       // the device's preshared key, if HasPSK
	HasPSK     bool           //
	Endpoint   string         // the gateway's public name or address and its UDP port
	AllowedIPs []netip.Prefix // what the device routes into the tunnel
}

// MaxAllowedIPs bounds the networks one configuration routes.
const MaxAllowedIPs = 64

// Keepalive is how often, in seconds, a device whose tunnel is on sends
// the gate a packet when it has nothing else to send: the interval wg(8)
// calls sensible behind most firewalls. It keeps the device's NAT mapping
// open, and lets the gate see a tunnel that is on but idle (ADR 0003).
const Keepalive = 25

// MTU is the size of the tunnel's packets, on the gate and on every device:
// the least IPv6 allows, and what the phones' apps take by themselves. With
// WireGuard's own part a packet is 1,360 bytes on the way at most. A network
// that carries less than a packet and drops its fragments loses every large
// one, and only those (ADR 0017).
const MTU = 1280

// ErrDevice is returned for a configuration Text refuses to write.
var ErrDevice = errors.New("wgconf: a value cannot be written into a configuration")

// Text writes the configuration.
func (d Device) Text() (string, error) {
	if d.PrivateKey == [32]byte{} || d.ServerKey == [32]byte{} || d.HasPSK && d.PSK == [32]byte{} || !d.HasPSK && d.PSK != [32]byte{} {
		return "", ErrDevice
	}
	if !unicast(d.Address) || d.DNS.IsValid() && !unicast(d.DNS) || !validEndpoint(d.Endpoint) {
		return "", ErrDevice
	}
	if len(d.AllowedIPs) == 0 || len(d.AllowedIPs) > MaxAllowedIPs {
		return "", ErrDevice
	}
	allowed := make([]string, len(d.AllowedIPs))
	for i, p := range d.AllowedIPs {
		if !p.IsValid() || p.Masked() != p || p.Addr().Zone() != "" || p.Addr().Is4In6() || slices.Contains(d.AllowedIPs[:i], p) {
			return "", ErrDevice
		}
		allowed[i] = p.String()
	}
	key := func(k [32]byte) string { return base64.StdEncoding.EncodeToString(k[:]) }
	var b strings.Builder
	b.WriteString("[Interface]\n")
	b.WriteString("PrivateKey = " + key(d.PrivateKey) + "\n")
	b.WriteString("Address = " + netip.PrefixFrom(d.Address, d.Address.BitLen()).String() + "\n")
	if d.DNS.IsValid() {
		b.WriteString("DNS = " + d.DNS.String() + "\n")
	}
	b.WriteString("MTU = " + strconv.Itoa(MTU) + "\n")
	b.WriteString("\n[Peer]\n")
	b.WriteString("PublicKey = " + key(d.ServerKey) + "\n")
	if d.HasPSK {
		b.WriteString("PresharedKey = " + key(d.PSK) + "\n")
	}
	b.WriteString("Endpoint = " + d.Endpoint + "\n")
	b.WriteString("AllowedIPs = " + strings.Join(allowed, ", ") + "\n")
	b.WriteString("PersistentKeepalive = " + strconv.Itoa(Keepalive) + "\n")
	return b.String(), nil
}

// Remote writes what the owner of a device enrolled by its public key types
// into the WireGuard app, one setting a line. It carries no secret: the
// private key never left the device, and no preshared key is made for it,
// so a configuration holding either is refused. Text refuses a preshared
// key without its flag.
func (d Device) Remote() (string, error) {
	if d.PrivateKey != [32]byte{} || d.HasPSK {
		return "", ErrDevice
	}
	// Text checks every other value; a stand-in key only lets it.
	d.PrivateKey[0] = 1
	if _, err := d.Text(); err != nil {
		return "", err
	}
	nets := make([]string, len(d.AllowedIPs))
	for i, p := range d.AllowedIPs {
		nets[i] = p.String()
	}
	var b strings.Builder
	b.WriteString("  Address       " + netip.PrefixFrom(d.Address, d.Address.BitLen()).String() + "\n")
	if d.DNS.IsValid() {
		b.WriteString("  DNS servers   " + d.DNS.String() + "\n")
	}
	b.WriteString("  MTU           " + strconv.Itoa(MTU) + "\n")
	b.WriteString("  Peer key      " + base64.StdEncoding.EncodeToString(d.ServerKey[:]) + "\n")
	b.WriteString("  Endpoint      " + d.Endpoint + "\n")
	b.WriteString("  Allowed IPs   " + strings.Join(nets, ", ") + "\n")
	b.WriteString("  Keepalive     " + strconv.Itoa(Keepalive) + "\n")
	return b.String(), nil
}

func unicast(a netip.Addr) bool {
	return a.IsValid() && a.Zone() == "" && !a.Is4In6() && a.IsGlobalUnicast()
}

// validEndpoint accepts host:port where host is an IP literal (IPv6 in
// brackets) or a DNS name of letters, digits and hyphens, and port is 1 to
// 65535 written plainly.
func validEndpoint(endpoint string) bool {
	host, port, err := net.SplitHostPort(endpoint)
	if err != nil || len(endpoint) > 260 {
		return false
	}
	if p, err := strconv.Atoi(port); err != nil || p < 1 || p > 65535 || strconv.Itoa(p) != port {
		return false
	}
	if a, err := netip.ParseAddr(host); err == nil {
		bracketed := strings.HasPrefix(endpoint, "[")
		return unicast(a) && bracketed == a.Is6()
	}
	return dnsName(host)
}

func dnsName(host string) bool {
	if host == "" || len(host) > 253 {
		return false
	}
	labels := strings.Split(host, ".")
	for _, l := range labels {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for _, r := range l {
			if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-') {
				return false
			}
		}
	}
	// A name of digits and dots alone would read as a malformed address.
	last := labels[len(labels)-1]
	return strings.ContainsFunc(last, func(r rune) bool { return r < '0' || r > '9' })
}
