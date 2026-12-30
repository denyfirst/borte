//go:build linux

package wireguard

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync"

	"github.com/jsimonetti/rtnetlink/v2"
	"github.com/ti-mo/conntrack"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/denyfirst/borte/internal/netd"
)

// Device is the WireGuard interface borte-netd keeps.
type Device struct {
	mu    sync.Mutex
	cfg   Config
	owner uint32
	wg    *wgctrl.Client
	rt    *rtnetlink.Conn
	ct    *conntrack.Conn
	key   wgtypes.Key
	index uint32
}

// Open makes the interface match cfg: it creates it if missing, refuses an
// interface of that name that is not WireGuard, sets the MTU and exactly
// the gateway's addresses, loads the server key and listens on the one
// port. It keeps the peers it finds, and their sessions, so a restart of
// borte-netd makes no device shake hands again: the engine's restore then
// removes every peer its saved state does not hold. It brings the
// interface up last.
func Open(cfg Config) (*Device, error) {
	if err := cfg.check(); err != nil {
		return nil, err
	}
	owner := uint32(os.Geteuid()) // #nosec G115 -- a Linux UID fits in uint32.
	key, err := loadOrCreateKey(cfg.KeyDir, owner)
	if err != nil {
		return nil, err
	}
	d := &Device{cfg: cfg, owner: owner, key: key}
	if d.rt, err = rtnetlink.Dial(nil); err != nil {
		return nil, err
	}
	if d.wg, err = wgctrl.New(); err != nil {
		d.Close()
		return nil, err
	}
	if d.ct, err = conntrack.Dial(nil); err != nil {
		d.Close()
		return nil, err
	}
	if err := d.setup(); err != nil {
		d.Close()
		return nil, err
	}
	return d, nil
}

// Close ends the netlink connections. The interface stays.
func (d *Device) Close() {
	for _, c := range []interface{ Close() error }{d.rt, d.wg, d.ct} {
		if c != nil {
			_ = c.Close()
		}
	}
}

// Down ends the tunnel until the next Open: no packet comes out of it or goes
// into it.
func (d *Device) Down() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.rt.Link.Set(&rtnetlink.LinkMessage{Family: unix.AF_UNSPEC, Index: d.index, Change: unix.IFF_UP})
}

// PublicKey is the server's public key, for devices' configurations.
func (d *Device) PublicKey() [32]byte {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.key.PublicKey()
}

func (d *Device) setup() error {
	idx, err := d.ensureLink()
	if err != nil {
		return err
	}
	d.index = idx
	if err := d.ensureAddresses(); err != nil {
		return err
	}
	port := d.cfg.ListenPort
	// No ReplacePeers: the kernel keeps the last run's peers with their
	// sessions. It skips a key and a port that have not changed; a new key
	// ends every session.
	if err := d.wg.ConfigureDevice(d.cfg.Interface, wgtypes.Config{PrivateKey: &d.key, ListenPort: &port}); err != nil {
		return err
	}
	return d.rt.Link.Set(&rtnetlink.LinkMessage{Family: unix.AF_UNSPEC, Index: idx, Flags: unix.IFF_UP, Change: unix.IFF_UP})
}

func (d *Device) find() (rtnetlink.LinkMessage, bool, error) {
	links, err := d.rt.Link.List()
	if err != nil {
		return rtnetlink.LinkMessage{}, false, err
	}
	for _, l := range links {
		if l.Attributes != nil && l.Attributes.Name == d.cfg.Interface {
			return l, true, nil
		}
	}
	return rtnetlink.LinkMessage{}, false, nil
}

func (d *Device) ensureLink() (uint32, error) {
	l, found, err := d.find()
	if err != nil {
		return 0, err
	}
	mtu := uint32(d.cfg.MTU) // #nosec G115 -- check bounds it to 1280..9000.
	if !found {
		err := d.rt.Link.New(&rtnetlink.LinkMessage{Family: unix.AF_UNSPEC, Attributes: &rtnetlink.LinkAttributes{
			Name: d.cfg.Interface, MTU: mtu, Info: &rtnetlink.LinkInfo{Kind: "wireguard"}}})
		if err != nil {
			return 0, err
		}
		if l, found, err = d.find(); err != nil || !found {
			return 0, errors.Join(err, errors.New("wireguard: the new interface did not appear"))
		}
	}
	if l.Attributes.Info == nil || l.Attributes.Info.Kind != "wireguard" {
		return 0, fmt.Errorf("wireguard: %s exists and is not a WireGuard interface", d.cfg.Interface)
	}
	if l.Attributes.MTU != mtu {
		if err := d.rt.Link.Set(&rtnetlink.LinkMessage{Family: unix.AF_UNSPEC, Index: l.Index, Attributes: &rtnetlink.LinkAttributes{MTU: mtu}}); err != nil {
			return 0, err
		}
	}
	return l.Index, nil
}

// wanted is the interface's addresses: the first carries the block's
// prefix, and so its route; the others are host addresses.
func (d *Device) wanted() []netip.Prefix {
	out := []netip.Prefix{netip.PrefixFrom(d.cfg.Addresses[0], d.cfg.Block.Bits())}
	for _, a := range d.cfg.Addresses[1:] {
		out = append(out, netip.PrefixFrom(a, a.BitLen()))
	}
	return out
}

func (d *Device) ensureAddresses() error {
	all, err := d.rt.Address.List()
	if err != nil {
		return err
	}
	want := d.wanted()
	var have []netip.Prefix
	for _, m := range all {
		if m.Index != d.index || m.Attributes == nil {
			continue
		}
		a, ok := netip.AddrFromSlice(m.Attributes.Address)
		if !ok {
			continue
		}
		p := netip.PrefixFrom(a.Unmap(), int(m.PrefixLength))
		if slices.Contains(want, p) {
			have = append(have, p)
			continue
		}
		// An address that is not ours: remove it, so the tunnel holds
		// exactly what the firewall's rules were written for.
		if err := d.rt.Address.Delete(&m); err != nil {
			return err
		}
	}
	for _, p := range want {
		if slices.Contains(have, p) {
			continue
		}
		family := uint8(unix.AF_INET)
		if p.Addr().Is6() {
			family = unix.AF_INET6
		}
		ip := net.IP(p.Addr().AsSlice())
		err := d.rt.Address.New(&rtnetlink.AddressMessage{Family: family, PrefixLength: uint8(p.Bits()), Index: d.index, // #nosec G115 -- 0..128.
			Attributes: &rtnetlink.AddressAttributes{Address: ip, Local: ip}})
		if err != nil {
			return err
		}
	}
	return nil
}

// ApplyPeers makes the peer part of the changes: peers added with their
// preshared keys and one tunnel address each, and peers removed. Firewall
// and conntrack changes are applied separately, in that order.
func (d *Device) ApplyPeers(changes []netd.Change) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	var peers []wgtypes.PeerConfig
	for _, c := range changes {
		switch c.Op {
		case netd.OpAddPeer:
			if !d.cfg.Block.Contains(c.Addr) {
				return fmt.Errorf("wireguard: a peer address outside the tunnel")
			}
			// The preshared key is always set, the zero one for none, so a
			// peer the kernel kept from the last run gets exactly the saved
			// one. Setting it, like the address, keeps the peer's session.
			var psk wgtypes.Key
			if c.HasPSK {
				psk = wgtypes.Key(c.PSK)
			}
			peers = append(peers, wgtypes.PeerConfig{PublicKey: c.Key, PresharedKey: &psk, ReplaceAllowedIPs: true,
				AllowedIPs: []net.IPNet{{IP: net.IP(c.Addr.AsSlice()), Mask: net.CIDRMask(c.Addr.BitLen(), c.Addr.BitLen())}}})
		case netd.OpRemovePeer:
			peers = append(peers, wgtypes.PeerConfig{PublicKey: c.Key, Remove: true})
		}
	}
	if len(peers) > 0 {
		return d.wg.ConfigureDevice(d.cfg.Interface, wgtypes.Config{Peers: peers})
	}
	return nil
}

// RemovePeers removes every peer. borte-netd does this when it cannot
// restore its saved state: a gate that cannot say who may be inside lets
// no one in.
func (d *Device) RemovePeers() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.wg.ConfigureDevice(d.cfg.Interface, wgtypes.Config{ReplacePeers: true})
}

// DropConnections deletes every conntrack entry whose original source is a
// revoked device, so nothing of its connections, NAT entries included, can
// reach whoever gets its address after quarantine.
func (d *Device) DropConnections(changes []netd.Change) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	var addrs []netip.Addr
	for _, c := range changes {
		if c.Op == netd.OpDropConnections {
			addrs = append(addrs, c.Addr)
		}
	}
	if len(addrs) == 0 {
		return nil
	}
	flows, err := d.ct.Dump(nil)
	if err != nil {
		return err
	}
	for _, f := range flows {
		if !slices.Contains(addrs, f.TupleOrig.IP.SourceAddress.Unmap()) {
			continue
		}
		if err := d.ct.Delete(f); err != nil && !errors.Is(err, unix.ENOENT) {
			return err
		}
	}
	return nil
}

// RotateServerKey replaces the server's key on disk and in the kernel. The
// engine has already removed every peer: their configurations name the old
// key, and every device enrols again.
func (d *Device) RotateServerKey() ([32]byte, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	k, err := rotateKey(d.cfg.KeyDir, d.owner)
	if err != nil {
		return [32]byte{}, err
	}
	if err := d.wg.ConfigureDevice(d.cfg.Interface, wgtypes.Config{PrivateKey: &k}); err != nil {
		return [32]byte{}, err
	}
	d.key = k
	return k.PublicKey(), nil
}

// Stats reads what WireGuard knows of each peer's traffic: the latest
// handshake, the bytes each way and the endpoint. It reads no key but the
// public ones that name the peers.
func (d *Device) Stats() (map[[32]byte]netd.PeerStats, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	dev, err := d.wg.Device(d.cfg.Interface)
	if err != nil {
		return nil, err
	}
	out := make(map[[32]byte]netd.PeerStats, len(dev.Peers))
	for _, p := range dev.Peers {
		s := netd.PeerStats{Received: uint64(max(p.ReceiveBytes, 0)), Sent: uint64(max(p.TransmitBytes, 0))} // #nosec G115 -- never negative.
		if !p.LastHandshakeTime.IsZero() {
			s.Handshake = p.LastHandshakeTime.Unix()
		}
		if p.Endpoint != nil {
			s.Endpoint = p.Endpoint.AddrPort()
		}
		out[p.PublicKey] = s
	}
	return out, nil
}

// Remove takes the WireGuard interface of that name out of the kernel, with
// its peers. An interface that is not WireGuard is not Borte's and stays.
// With none of that name it does nothing.
func Remove(name string) error {
	d := &Device{cfg: Config{Interface: name}}
	var err error
	if d.rt, err = rtnetlink.Dial(nil); err != nil {
		return err
	}
	defer d.rt.Close()
	l, found, err := d.find()
	if err != nil || !found {
		return err
	}
	if l.Attributes.Info == nil || l.Attributes.Info.Kind != "wireguard" {
		return fmt.Errorf("wireguard: %s is not a WireGuard interface", name)
	}
	return d.rt.Link.Delete(l.Index)
}

// Listens returns the UDP port the WireGuard interface of that name listens
// on, or 0 when there is none, or it is down.
func Listens(name string) (int, error) {
	link, err := net.InterfaceByName(name)
	if err != nil || link.Flags&net.FlagUp == 0 {
		return 0, nil // the kernel closes the port of one that is down
	}
	wg, err := wgctrl.New()
	if err != nil {
		return 0, err
	}
	defer wg.Close()
	dev, err := wg.Device(name)
	if err != nil {
		return 0, err
	}
	return dev.ListenPort, nil
}
