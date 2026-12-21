package main

import (
	"errors"
	"io"
	"net/netip"
	"slices"
	"testing"
)

var goodArgs = []string{"-borted-uid", "990", "-name", "gate.example.org", "-places", "10.77.0.3"}

func TestTheProxysConfigurationIsReadWhole(t *testing.T) {
	c, err := parseConfig(goodArgs, io.Discard)
	want := config{BortedUID: 990, Name: "gate.example.org", Places: netip.MustParseAddr("10.77.0.3"), Borted: "/run/borte-proxy/borted.sock",
		Netd: "/run/borte-netd/question.sock", Certd: "/run/borte-certd/places.sock", StateDir: "/var/lib/borte-proxy"}
	if err != nil || c != want {
		t.Fatalf("got %+v, %v", c, err)
	}
	c, err = parseConfig(append(slices.Clone(goodArgs), "-places", "fd77::3", "-borted", "/a", "-netd", "/b", "-certd", "/c", "-state-dir", "/d"), io.Discard)
	if err != nil || c.Places != netip.MustParseAddr("fd77::3") || c.Borted != "/a" || c.Netd != "/b" || c.Certd != "/c" || c.StateDir != "/d" {
		t.Fatalf("got %+v, %v", c, err)
	}
}

func TestTheProxyRefusesAnUnusableConfiguration(t *testing.T) {
	for what, args := range map[string][]string{
		"no flags":             {},
		"an argument":          append(slices.Clone(goodArgs), "more"),
		"an unknown flag":      append(slices.Clone(goodArgs), "-lab-roots", "/x"),
		"borted as root":       append(slices.Clone(goodArgs), "-borted-uid", "0"),
		"a UID not plain":      append(slices.Clone(goodArgs), "-borted-uid", "0990"),
		"a UID too large":      append(slices.Clone(goodArgs), "-borted-uid", "4294967296"),
		"a name of one label":  append(slices.Clone(goodArgs), "-name", "gate"),
		"a name in capitals":   append(slices.Clone(goodArgs), "-name", "Gate.example.org"),
		"a wildcard":           append(slices.Clone(goodArgs), "-name", "*.example.org"),
		"no address":           append(slices.Clone(goodArgs), "-places", ""),
		"every address":        append(slices.Clone(goodArgs), "-places", "0.0.0.0"),
		"every IPv6 address":   append(slices.Clone(goodArgs), "-places", "::"),
		"an address with zone": append(slices.Clone(goodArgs), "-places", "fe80::3%eth0"),
		"a mapped address":     append(slices.Clone(goodArgs), "-places", "::ffff:10.77.0.3"),
		"a relative directory": append(slices.Clone(goodArgs), "-state-dir", "borte"),
		"a path not clean":     append(slices.Clone(goodArgs), "-netd", "/run/../x"),
		"one socket twice":     append(slices.Clone(goodArgs), "-netd", "/x", "-certd", "/x"),
		"borted's as netd's":   append(slices.Clone(goodArgs), "-netd", "/run/borte-proxy/borted.sock"),
		"borted's as certd's":  append(slices.Clone(goodArgs), "-certd", "/run/borte-proxy/borted.sock"),
	} {
		if c, err := parseConfig(args, io.Discard); !errors.Is(err, errUsage) || c != (config{}) {
			t.Errorf("%s: %+v, %v", what, c, err)
		}
	}
}
