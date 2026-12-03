package activation

import (
	"net/netip"
	"path"
	"strings"
)

// Kind is what a socket systemd passes must be.
type Kind uint8

const (
	// TCP is a listening TCP socket.
	TCP Kind = iota + 1
	// UDP is a bound, unconnected UDP socket.
	UDP
	// Seqpacket is a listening Unix seqpacket socket.
	Seqpacket
)

// Want names one socket a service asks systemd for: its
// FileDescriptorName, its kind, and the one address and port an internet
// socket must be bound to, or the one path a Unix socket must be bound to.
type Want struct {
	Name string
	Kind Kind
	At   netip.AddrPort // TCP and UDP
	Path string         // Seqpacket
}

// checkWants refuses a request that could not be met safely: no socket, a
// name asked for twice, an unknown kind, an address that is not one plain
// address, such as every address of the host, or a path that is not one
// absolute, clean path.
func checkWants(want []Want) ([]string, error) {
	if len(want) == 0 || len(want) > maxFDs {
		return nil, ErrActivation
	}
	names := make([]string, 0, len(want))
	seen := make(map[string]bool, len(want))
	for _, w := range want {
		if w.Name == "" || seen[w.Name] {
			return nil, ErrActivation
		}
		switch w.Kind {
		case TCP, UDP:
			a := w.At.Addr()
			if w.Path != "" || !w.At.IsValid() || w.At.Port() == 0 || a.IsUnspecified() || a.Is4In6() || a.Zone() != "" {
				return nil, ErrActivation
			}
		case Seqpacket:
			if w.At.IsValid() || !strings.HasPrefix(w.Path, "/") || path.Clean(w.Path) != w.Path || w.Path == "/" {
				return nil, ErrActivation
			}
		default:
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
