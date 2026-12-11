//go:build linux

// Package kernel joins the two kernel layers behind borte-netd's engine:
// WireGuard and the `inet borte` firewall.
package kernel

import (
	"github.com/denyfirst/borte/internal/firewall"
	"github.com/denyfirst/borte/internal/netd"
	"github.com/denyfirst/borte/internal/wireguard"
)

// Kernel implements netd.Applier.
type Kernel struct {
	Firewall  *firewall.Firewall
	WireGuard *wireguard.Device
}

// Apply runs the revocation order for every batch: WireGuard peers, then
// the firewall, then conntrack. A revoked device is cut off first: once its
// peer is gone no packet of it is accepted, whatever happens to the rest.
// If a later step fails, the engine keeps its old state and borted retries;
// removing what is already gone is harmless, so the retry converges.
func (k *Kernel) Apply(changes []netd.Change) error {
	if err := k.WireGuard.ApplyPeers(changes); err != nil {
		return err
	}
	if err := k.Firewall.Apply(changes); err != nil {
		return err
	}
	return k.WireGuard.DropConnections(changes)
}

// RotateServerKey replaces the WireGuard server key.
func (k *Kernel) RotateServerKey() ([32]byte, error) { return k.WireGuard.RotateServerKey() }

// RemovePeers removes every WireGuard peer.
func (k *Kernel) RemovePeers() error { return k.WireGuard.RemovePeers() }

// Stats reads WireGuard's counters for every peer.
func (k *Kernel) Stats() (map[[32]byte]netd.PeerStats, error) { return k.WireGuard.Stats() }
