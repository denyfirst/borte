package activation

import (
	"errors"
	"net/netip"
	"strings"
	"testing"
)

// A service may ask only for named sockets of a known kind, each bound to
// one plain address: never every address of the host.
func TestInetWantsAreOnePlainAddressEach(t *testing.T) {
	at := netip.MustParseAddrPort("10.77.0.3:443")
	good := []Want{{"admin", TCP, at}, {"dns", UDP, netip.MustParseAddrPort("10.77.0.2:53")}, {"v6", TCP, netip.MustParseAddrPort("[fd77::3]:443")}}
	if names, err := checkWants(good); err != nil || strings.Join(names, ",") != "admin,dns,v6" {
		t.Fatalf("checkWants(good) = %v, %v", names, err)
	}
	for name, w := range map[string][]Want{
		"nothing":            nil,
		"a name twice":       {{"admin", TCP, at}, {"admin", UDP, at}},
		"no name":            {{"", TCP, at}},
		"no kind":            {{"admin", 0, at}},
		"an unknown kind":    {{"admin", 3, at}},
		"no address":         {{"admin", TCP, netip.AddrPort{}}},
		"port zero":          {{"admin", TCP, netip.MustParseAddrPort("10.77.0.3:0")}},
		"every IPv4 address": {{"admin", TCP, netip.MustParseAddrPort("0.0.0.0:443")}},
		"every IPv6 address": {{"admin", TCP, netip.MustParseAddrPort("[::]:443")}},
		"a mapped address":   {{"admin", TCP, netip.MustParseAddrPort("[::ffff:10.77.0.3]:443")}},
		"a zone":             {{"admin", TCP, netip.AddrPortFrom(netip.MustParseAddr("fe80::1%wg0"), 443)}},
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
