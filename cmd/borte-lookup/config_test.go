package main

import (
	"errors"
	"io"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func TestConfigTakesBortedsUIDAndTheResolvers(t *testing.T) {
	cfg, err := parseConfig([]string{"-borted-uid", "991", "-upstream", "127.0.0.53:53", "-upstream", "[2001:db8::1]:53"}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	want := []netip.AddrPort{netip.MustParseAddrPort("127.0.0.53:53"), netip.MustParseAddrPort("[2001:db8::1]:53")}
	if cfg.BortedUID != 991 || !slices.Equal(cfg.Upstreams, want) {
		t.Errorf("read %+v", cfg)
	}
}

func TestConfigRefusesWhatCannotBeServed(t *testing.T) {
	up := []string{"-upstream", "127.0.0.53:53"}
	for _, args := range [][]string{
		up,
		append([]string{"-borted-uid", "0"}, up...),
		append([]string{"-borted-uid", "-5"}, up...),
		append([]string{"-borted-uid", "+991"}, up...),
		append([]string{"-borted-uid", "0991"}, up...),
		append([]string{"-borted-uid", "4294967296"}, up...),
		append([]string{"-borted-uid", "borted"}, up...),
		{"-borted-uid", "991"},
		{"-borted-uid", "991", "-upstream", "127.0.0.53"},
		{"-borted-uid", "991", "-upstream", "0.0.0.0:53"},
		{"-borted-uid", "991", "-upstream", "127.0.0.53:0"},
		{"-borted-uid", "991", "-upstream", "[fe80::1%eth0]:53"},
		{"-borted-uid", "991", "-upstream", "224.0.0.251:5353"},
		{"-borted-uid", "991", "-upstream", "[::ffff:127.0.0.53]:53"},
		{"-borted-uid", "991", "-upstream", "resolver.example:53"},
		{"-borted-uid", "991", "-upstream", "127.0.0.53:53", "-upstream", "127.0.0.53:53"},
		{"-borted-uid", "991", "-upstream", "192.0.2.1:53", "-upstream", "192.0.2.2:53", "-upstream", "192.0.2.3:53", "-upstream", "192.0.2.4:53"},
		append(append([]string{"-borted-uid", "991"}, up...), "extra"),
		append([]string{"-borted-uid", "991", "-other", "x"}, up...),
	} {
		if _, err := parseConfig(args, io.Discard); !errors.Is(err, errUsage) {
			t.Errorf("%s: taken (%v)", strings.Join(args, " "), err)
		}
	}
}
