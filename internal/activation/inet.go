package activation

import (
	"net/netip"
)

// Kind is what an internet socket systemd passes must be.
type Kind uint8

const (
	// TCP is a listening TCP socket.
	TCP Kind = iota + 1
	// UDP is a bound, unconnected UDP socket.
	UDP
)

// Want names one internet socket a service asks systemd for: its
// FileDescriptorName, its kind, and the one address and port it must be
// bound to.
type Want struct {
	Name string
	Kind Kind
	At   netip.AddrPort
}

// checkWants refuses a request that could not be met safely: no socket, a
// name asked for twice, an unknown kind, or an address that is not one
// plain address, such as every address of the host.
func checkWants(want []Want) ([]string, error) {
	if len(want) == 0 || len(want) > maxFDs {
		return nil, ErrActivation
	}
	names := make([]string, 0, len(want))
	seen := make(map[string]bool, len(want))
	for _, w := range want {
		a := w.At.Addr()
		if w.Name == "" || seen[w.Name] || (w.Kind != TCP && w.Kind != UDP) || !w.At.IsValid() || w.At.Port() == 0 ||
			a.IsUnspecified() || a.Is4In6() || a.Zone() != "" {
			return nil, ErrActivation
		}
		seen[w.Name] = true
		names = append(names, w.Name)
	}
	return names, nil
}

// boundTo reports whether a socket's local address is exactly the one
// wanted. A 4-in-6 form of the same IPv4 address is the same address.
func boundTo(local, want netip.AddrPort) bool {
	return local.IsValid() && local.Addr().Unmap() == want.Addr() && local.Addr().Zone() == "" && local.Port() == want.Port()
}
