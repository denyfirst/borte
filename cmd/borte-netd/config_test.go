package main

import (
	"errors"
	"io"
	"net/netip"
	"strings"
	"testing"
)

var goodArgs = []string{"-port", "51820", "-block", "10.77.0.0/24", "-pages", "10.77.0.1", "-admin", "10.77.0.2",
	"-places", "10.77.0.3", "-borted-uid", "981", "-proxy-uid", "982"}

func TestNetdConfigTakesOnlyWhatRootMeant(t *testing.T) {
	c, err := parseConfig(goodArgs, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if c.Interface != "wg0" || c.MTU != 1420 || c.SweepPeriod != 1 || c.StateDir != "/var/lib/borte-netd" ||
		c.Block != netip.MustParsePrefix("10.77.0.0/24") || c.BortedUID != 981 || c.ProxyUID != 982 || c.ListenPort != 51820 ||
		c.ForwardOnlyTunnel {
		t.Fatalf("parsed %+v", c)
	}
	if c, err := parseConfig(append(append([]string(nil), goodArgs...), "-forward-only-tunnel"), io.Discard); err != nil || !c.ForwardOnlyTunnel {
		t.Fatalf("-forward-only-tunnel: %+v, %v", c, err)
	}
	replace := func(flag, value string) []string {
		out := append([]string(nil), goodArgs...)
		for i := range out {
			if out[i] == flag {
				out[i+1] = value
			}
		}
		return out
	}
	for name, args := range map[string][]string{
		"host bits in the block": replace("-block", "10.77.0.5/24"),
		"no block":               replace("-block", ""),
		"a zoned address":        replace("-pages", "fe80::1%eth0"),
		"a hostname":             replace("-admin", "gate.example"),
		"borted as root":         replace("-borted-uid", "0"),
		"a negative UID":         replace("-proxy-uid", "-5"),
		"a UID with a plus":      replace("-proxy-uid", "+982"),
		"a UID with a zero":      replace("-proxy-uid", "0982"),
		"a UID too big":          replace("-proxy-uid", "4294967296"),
		"one user for both":      replace("-proxy-uid", "981"),
		"no sweep":               append(append([]string(nil), goodArgs...), "-sweep", "0"),
		"a slow sweep":           append(append([]string(nil), goodArgs...), "-sweep", "61"),
		"an unknown flag":        append(append([]string(nil), goodArgs...), "-ceiling", "/tmp/c"),
		"a stray argument":       append(append([]string(nil), goodArgs...), "extra"),
		"no borted UID":          goodArgs[:len(goodArgs)-4],
	} {
		if _, err := parseConfig(args, io.Discard); !errors.Is(err, errUsage) {
			t.Errorf("%s: %v, want refused", name, err)
		}
	}
	// The ceiling's path is fixed; no flag can point borte-netd elsewhere.
	var help strings.Builder
	_, _ = parseConfig([]string{"-h"}, &help)
	if strings.Contains(help.String(), "ceiling") {
		t.Fatal("a flag mentions the ceiling's path")
	}
}
