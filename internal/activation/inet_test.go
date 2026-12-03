package activation

import (
	"errors"
	"net/netip"
	"strings"
	"testing"
)

// A service may ask only for named sockets of a known kind, each bound to
// one plain address, never every address of the host, or one plain path.
func TestWantsAreOnePlainAddressOrPathEach(t *testing.T) {
	at := netip.MustParseAddrPort("10.77.0.3:443")
	good := []Want{{Name: "admin", Kind: TCP, At: at}, {Name: "dns", Kind: UDP, At: netip.MustParseAddrPort("10.77.0.2:53")},
		{Name: "v6", Kind: TCP, At: netip.MustParseAddrPort("[fd77::3]:443")}, {Name: "root", Kind: Seqpacket, Path: "/run/borted/root.sock"}}
	if names, err := checkWants(good); err != nil || strings.Join(names, ",") != "admin,dns,v6,root" {
		t.Fatalf("checkWants(good) = %v, %v", names, err)
	}
	for name, w := range map[string][]Want{
		"nothing":            nil,
		"a name twice":       {{Name: "admin", Kind: TCP, At: at}, {Name: "admin", Kind: UDP, At: at}},
		"no name":            {{Name: "", Kind: TCP, At: at}},
		"no kind":            {{Name: "admin", Kind: 0, At: at}},
		"an unknown kind":    {{Name: "admin", Kind: 9, At: at}},
		"TCP with a path":    {{Name: "admin", Kind: TCP, At: at, Path: "/run/borted/root.sock"}},
		"a path and address": {{Name: "root", Kind: Seqpacket, At: at, Path: "/run/borted/root.sock"}},
		"no path":            {{Name: "root", Kind: Seqpacket}},
		"a relative path":    {{Name: "root", Kind: Seqpacket, Path: "run/borted/root.sock"}},
		"an unclean path":    {{Name: "root", Kind: Seqpacket, Path: "/run//borted/root.sock"}},
		"a path that climbs": {{Name: "root", Kind: Seqpacket, Path: "/run/borted/../root.sock"}},
		"the root directory": {{Name: "root", Kind: Seqpacket, Path: "/"}},
		"no address":         {{Name: "admin", Kind: TCP, At: netip.AddrPort{}}},
		"port zero":          {{Name: "admin", Kind: TCP, At: netip.MustParseAddrPort("10.77.0.3:0")}},
		"every IPv4 address": {{Name: "admin", Kind: TCP, At: netip.MustParseAddrPort("0.0.0.0:443")}},
		"every IPv6 address": {{Name: "admin", Kind: TCP, At: netip.MustParseAddrPort("[::]:443")}},
		"a mapped address":   {{Name: "admin", Kind: TCP, At: netip.MustParseAddrPort("[::ffff:10.77.0.3]:443")}},
		"a zone":             {{Name: "admin", Kind: TCP, At: netip.AddrPortFrom(netip.MustParseAddr("fe80::1%wg0"), 443)}},
		"too many":           make([]Want, maxFDs+1),
	} {
		if _, err := checkWants(w); !errors.Is(err, ErrActivation) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestBoundToIsTheExactAddressAndPort(t *testing.T) {
	want := netip.MustParseAddrPort("10.77.0.3:443")
	for local, ok := range map[string]bool{
		"10.77.0.3:443":           true,
		"[::ffff:10.77.0.3]:443":  true, // a dual-stack socket reports the IPv4 address this way
		"10.77.0.3:444":           false,
		"10.77.0.2:443":           false,
		"0.0.0.0:443":             false,
		"[::]:443":                false,
		"[fd77::3]:443":           false,
		"[fe80::1%wg0]:443":       false,
		"[::ffff:10.77.0.2]:443":  false,
		"[::ffff:10.77.0.3]:8443": false,
	} {
		if got := boundTo(netip.MustParseAddrPort(local), want); got != ok {
			t.Errorf("boundTo(%s) = %v", local, got)
		}
	}
	if boundTo(netip.AddrPort{}, want) {
		t.Error("a socket with no address was taken")
	}
}
