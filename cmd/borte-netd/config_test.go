package main

import (
	"errors"
	"io"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

var goodArgs = []string{"-port", "51820", "-block", "10.77.0.0/24", "-pages", "10.77.0.1", "-admin", "10.77.0.2",
	"-places", "10.77.0.3", "-certd-uid", "983", "-resolver", "127.0.0.53:53", "-resolver", "[2001:db8::53]:53",
	"-notice-uid", "984", "-updates-uid", "985", "-borted-uid", "981", "-proxy-uid", "982"}

func TestNetdConfigTakesOnlyWhatRootMeant(t *testing.T) {
	c, err := parseConfig(goodArgs, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if c.Interface != "wg0" || c.MTU != 1280 || c.SweepPeriod != 1 || c.StateDir != "/var/lib/borte-netd" ||
		c.Block != netip.MustParsePrefix("10.77.0.0/24") || c.BortedUID != 981 || c.ProxyUID != 982 || c.ListenPort != 51820 ||
		c.ForwardOnlyTunnel || c.CertdUID != 983 || c.NoticeUID != 984 || c.UpdatesUID != 985 ||
		!slices.Equal(c.Resolvers, resolvers{netip.MustParseAddrPort("127.0.0.53:53"), netip.MustParseAddrPort("[2001:db8::53]:53")}) {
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
	without := func(flag string) []string {
		i := slices.Index(goodArgs, flag)
		return slices.Delete(slices.Clone(goodArgs), i, i+2)
	}
	more := func(args ...string) []string { return append(slices.Clone(goodArgs), args...) }
	// first changes the first resolver alone, so the second cannot be the
	// reason one is refused.
	first := func(value string) []string {
		out := slices.Clone(goodArgs)
		out[slices.Index(out, "-resolver")+1] = value
		return out
	}
	for name, args := range map[string][]string{
		"host bits in the block":  replace("-block", "10.77.0.5/24"),
		"no block":                replace("-block", ""),
		"a zoned address":         replace("-pages", "fe80::1%eth0"),
		"a hostname":              replace("-admin", "gate.example"),
		"borted as root":          replace("-borted-uid", "0"),
		"a negative UID":          replace("-proxy-uid", "-5"),
		"a UID with a plus":       replace("-proxy-uid", "+982"),
		"a UID with a zero":       replace("-proxy-uid", "0982"),
		"a UID too big":           replace("-proxy-uid", "4294967296"),
		"one user for both":       replace("-proxy-uid", "981"),
		"no sweep":                append(append([]string(nil), goodArgs...), "-sweep", "0"),
		"a slow sweep":            append(append([]string(nil), goodArgs...), "-sweep", "61"),
		"an unknown flag":         append(append([]string(nil), goodArgs...), "-ceiling", "/tmp/c"),
		"a stray argument":        append(append([]string(nil), goodArgs...), "extra"),
		"no borted UID":           goodArgs[:len(goodArgs)-4],
		"borte-certd as root":     replace("-certd-uid", "0"),
		"borte-certd as borted":   replace("-certd-uid", "981"),
		"borte-certd as proxy":    replace("-certd-uid", "982"),
		"no borte-certd UID":      without("-certd-uid"),
		"borte-notice as root":    replace("-notice-uid", "0"),
		"borte-notice as borted":  replace("-notice-uid", "981"),
		"borte-notice as proxy":   replace("-notice-uid", "982"),
		"borte-notice as certd":   replace("-notice-uid", "983"),
		"no borte-notice UID":     without("-notice-uid"),
		"borte-updates as root":   replace("-updates-uid", "0"),
		"borte-updates as borted": replace("-updates-uid", "981"),
		"borte-updates as proxy":  replace("-updates-uid", "982"),
		"borte-updates as certd":  replace("-updates-uid", "983"),
		"borte-updates as notice": replace("-updates-uid", "984"),
		"no borte-updates UID":    without("-updates-uid"),
		"a resolver twice":        more("-resolver", "127.0.0.53:53"),
		"four resolvers":          more("-resolver", "192.0.2.1:53", "-resolver", "192.0.2.2:53"),
		"a resolver on port 0":    first("192.0.2.1:0"),
		"a resolver, no port":     first("192.0.2.1"),
		"every address resolves":  first("0.0.0.0:53"),
		"a mapped resolver":       first("[::ffff:192.0.2.1]:53"),
		"a zoned resolver":        first("[fe80::1%eth0]:53"),
		"a resolver by name":      first("dns.example:53"),
		"a multicast resolver":    first("[ff02::1]:53"),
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
