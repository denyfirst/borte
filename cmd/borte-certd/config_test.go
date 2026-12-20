package main

import (
	"errors"
	"io"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/denyfirst/borte/internal/desec"
)

const le = "https://acme-v02.api.letsencrypt.org/directory"

func base(extra ...string) []string {
	return append([]string{"-borted-uid", "991", "-proxy-uid", "992", "-name", "gate.borte.test", "-directory", le, "-resolver", "127.0.0.53:53"}, extra...)
}

func TestConfigTakesWhatRootsUnitSays(t *testing.T) {
	cfg, err := parseConfig(base("-resolver", "[2001:db8::53]:53"), io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	want := config{BortedUID: 991, ProxyUID: 992, Name: "gate.borte.test", Directory: le,
		Resolvers: []netip.AddrPort{netip.MustParseAddrPort("127.0.0.53:53"), netip.MustParseAddrPort("[2001:db8::53]:53")},
		DeSEC:     desec.Endpoint, StateDir: "/var/lib/borte-certd"}
	if !slices.Equal(cfg.Resolvers, want.Resolvers) || cfg.BortedUID != want.BortedUID || cfg.ProxyUID != want.ProxyUID || cfg.Name != want.Name ||
		cfg.Directory != want.Directory || cfg.DeSEC != want.DeSEC || cfg.StateDir != want.StateDir || cfg.LabRoots != "" {
		t.Errorf("read %+v", cfg)
	}
	lab, err := parseConfig(base("-desec", "https://desec.lab.test:8443/api/v1/", "-lab-roots", "/root/lab/roots.pem",
		"-state-dir", "/var/lib/borte-certd-lab"), io.Discard)
	if err != nil || lab.DeSEC != "https://desec.lab.test:8443/api/v1/" || lab.LabRoots != "/root/lab/roots.pem" || lab.StateDir != "/var/lib/borte-certd-lab" {
		t.Errorf("a lab's: %+v, %v", lab, err)
	}
}

func TestConfigRefusesWhatCannotBeServed(t *testing.T) {
	without := func(flag string) []string {
		args := base()
		i := slices.Index(args, flag)
		return slices.Delete(args, i, i+2)
	}
	with := func(flag, value string) []string {
		args := base()
		i := slices.Index(args, flag)
		if i < 0 {
			return append(args, flag, value)
		}
		args[i+1] = value
		return args
	}
	for _, args := range [][]string{
		without("-borted-uid"),
		with("-borted-uid", "0"),
		with("-borted-uid", "+991"),
		with("-borted-uid", "0991"),
		with("-borted-uid", "4294967296"),
		without("-proxy-uid"),
		with("-proxy-uid", "0"),
		with("-proxy-uid", "-992"),
		with("-proxy-uid", "0992"),
		with("-proxy-uid", "4294967296"),
		with("-proxy-uid", "991"), // borted's
		without("-name"),
		with("-name", "*.borte.test"),
		with("-name", "Gate.borte.test"),
		with("-name", "10.77.0.1"),
		with("-name", "gate.borte.test."),
		without("-directory"),
		with("-directory", "http://acme.test/directory"),
		with("-directory", "https://user@acme.test/directory"),
		with("-directory", "acme.test/directory"),
		without("-resolver"),
		with("-resolver", "0.0.0.0:53"),
		with("-resolver", "resolver.example:53"),
		base("-resolver", "127.0.0.53:53"),
		base("-resolver", "192.0.2.1:53", "-resolver", "192.0.2.2:53", "-resolver", "192.0.2.3:53"),
		with("-desec", "http://desec.io/api/v1/"),
		with("-desec", "https://desec.io/api/v1"),
		with("-desec", "https://desec.io/api/v1/?x=1"),
		with("-desec", "https://desec.io/api/v1/?"),
		with("-lab-roots", "roots.pem"),
		with("-lab-roots", "/root/lab/../roots.pem"),
		with("-state-dir", "var/lib/borte-certd"),
		with("-state-dir", "/var/lib/borte-certd/"),
		with("-state-dir", ""),
		base("extra"),
		base("-token", "x"),
	} {
		if _, err := parseConfig(args, io.Discard); !errors.Is(err, errUsage) {
			t.Errorf("%s: taken (%v)", strings.Join(args, " "), err)
		}
	}
}
