//go:build linux

package main

import (
	"io"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/denyfirst/borte/internal/ceiling"
	"github.com/denyfirst/borte/internal/install"
)

// unitValues returns the values of a unit's key= lines.
func unitValues(t *testing.T, files []install.File, unit, key string) []string {
	t.Helper()
	i := slices.IndexFunc(files, func(f install.File) bool { return f.Path == install.UnitDir+"/"+unit })
	if i < 0 {
		t.Fatalf("the installation has no %s", unit)
	}
	var out []string
	for _, line := range strings.Split(files[i].Content, "\n") {
		if v, ok := strings.CutPrefix(line, key+"="); ok {
			out = append(out, v)
		}
	}
	return out
}

// TestTheInstallersUnitsAreOnesBortedTakes: the command line the installer
// writes is one borted accepts as it is, and each socket it declares is the
// one borted asks systemd for, by name and by address, so an installed
// borted never refuses its own sockets.
func TestTheInstallersUnitsAreOnesBortedTakes(t *testing.T) {
	for _, block := range []string{"10.77.0.0/24", "fd77:1::/64"} {
		a := install.Answers{
			Endpoint: "gate.example.com", Name: "borte.example.org", Port: 51820,
			Ceiling: []ceiling.Rule{{Network: netip.MustParsePrefix("10.20.0.0/16"), Proto: ceiling.TCP,
				Ports: []ceiling.PortRange{{First: 22, Last: 22}}}},
			Block: netip.MustParsePrefix(block), BortedUID: 981, ProxyUID: 982,
			Binary: "/usr/local/bin/borte-netd", Borted: "/usr/local/bin/borted", Kill: "/usr/bin/kill", Sysctl: "/usr/sbin/sysctl",
		}
		files, err := install.Plan(a)
		if err != nil {
			t.Fatal(err)
		}
		exec := unitValues(t, files, install.BortedUnit, "ExecStart")
		if len(exec) != 1 {
			t.Fatalf("%d ExecStart lines", len(exec))
		}
		args := strings.Fields(exec[0])
		if args[0] != a.Borted {
			t.Fatalf("the unit runs %s", args[0])
		}
		cfg, err := parseConfig(args[1:], io.Discard)
		if err != nil {
			t.Fatalf("%s: borted refuses the installer's command line: %v", block, err)
		}
		pagesAddr, admin, _ := install.Gateway(a.Block)
		if cfg.Name != a.Name || cfg.Admin != admin || cfg.Pages != pagesAddr ||
			cfg.StateDir != install.BortedDir || cfg.Netd != install.MainSocket {
			t.Fatalf("%s: borted would run with %+v", block, cfg)
		}
		for _, l := range []struct {
			unit, name string
			at         netip.Addr
		}{
			{"borted-admin.socket", install.AdminListener, cfg.Admin},
			{"borted-pages.socket", install.PagesListener, cfg.Pages},
		} {
			want := netip.AddrPortFrom(l.at, httpsPort).String()
			if got := unitValues(t, files, l.unit, "ListenStream"); !slices.Equal(got, []string{want}) {
				t.Errorf("%s: %s listens on %v; borted asks for %s", block, l.unit, got, want)
			}
			if got := unitValues(t, files, l.unit, "FileDescriptorName"); !slices.Equal(got, []string{l.name}) {
				t.Errorf("%s: %s names its socket %v; borted asks for %q", block, l.unit, got, l.name)
			}
			if got := unitValues(t, files, l.unit, "Service"); !slices.Equal(got, []string{install.BortedUnit}) {
				t.Errorf("%s: %s is passed to %v", block, l.unit, got)
			}
		}
	}
}
