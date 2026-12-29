package main

import (
	"io"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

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
	for line := range strings.Lines(files[i].Content) {
		if v, ok := strings.CutPrefix(strings.TrimSuffix(line, "\n"), key+"="); ok {
			out = append(out, v)
		}
	}
	return out
}

// TestTheInstallersUnitsAreOnesBorteProxyTakes: the command line the
// installer writes is one borte-proxy accepts as it is, and each socket it
// declares is the one borte-proxy asks systemd for, by name and by address
// or path. The two it asks on are the ones borte-netd's and borte-certd's
// units make, and the one borted asks on is the one borted's command line
// names, so an installed borte-proxy never refuses its own sockets and
// never asks where no one answers.
func TestTheInstallersUnitsAreOnesBorteProxyTakes(t *testing.T) {
	for _, block := range []string{"10.77.0.0/24", "fd77:1::/64"} {
		a := install.Answers{
			Endpoint: "gate.example.com", Name: "borte.example.org", Port: 51820,
			Ceiling: []ceiling.Rule{{Network: netip.MustParsePrefix("10.20.0.0/16"), Proto: ceiling.TCP,
				Ports: []ceiling.PortRange{{First: 443, Last: 443}}}},
			Block: netip.MustParsePrefix(block), BortedUID: 981, ProxyUID: 982, CertdUID: 983, NoticeUID: 984, UpdatesUID: 985,
			Binary: "/usr/local/bin/borte-netd", Borted: "/usr/local/bin/borted", Kill: "/usr/bin/kill", Sysctl: "/usr/sbin/sysctl",
			Lookup: "/usr/local/bin/borte-lookup", Certd: "/usr/local/bin/borte-certd", Notice: "/usr/local/bin/borte-notice", Log: "/usr/local/bin/borte-log", Updates: "/usr/local/bin/borte-updates", Proxy: "/usr/local/bin/borte-proxy", Borte: "/usr/local/bin/borte",
			Directory: install.LetsEncrypt, Upstreams: []netip.AddrPort{netip.MustParseAddrPort("127.0.0.53:53")},
			Installed: time.Date(2026, 12, 22, 9, 41, 7, 0, time.UTC),
		}
		files, err := install.Plan(a)
		if err != nil {
			t.Fatal(err)
		}
		exec := unitValues(t, files, install.ProxyUnit, "ExecStart")
		if len(exec) != 1 {
			t.Fatalf("%d ExecStart lines", len(exec))
		}
		args := strings.Fields(exec[0])
		if args[0] != a.Proxy {
			t.Fatalf("the unit runs %s", args[0])
		}
		cfg, err := parseConfig(args[1:], io.Discard)
		if err != nil {
			t.Fatalf("%s: borte-proxy refuses the installer's command line: %v", block, err)
		}
		_, _, places := install.Gateway(a.Block)
		if want := (config{BortedUID: a.BortedUID, Name: a.Name, Places: places, Borted: install.ProxySocket, Netd: install.QuestionSock,
			Certd: install.CertdPlacesSocket, StateDir: install.ProxyDir}); cfg != want {
			t.Fatalf("%s: borte-proxy would run with %+v, want %+v", block, cfg, want)
		}
		for _, l := range []struct{ unit, listen, at, name string }{
			{install.ProxyHTTPSUnit, "ListenStream", netip.AddrPortFrom(cfg.Places, install.HTTPSPort).String(), install.ProxyHTTPSListener},
			{install.ProxyHTTPUnit, "ListenStream", netip.AddrPortFrom(cfg.Places, install.HTTPPort).String(), install.ProxyHTTPListener},
			{install.ProxyBortedUnit, "ListenSequentialPacket", cfg.Borted, install.ProxyBortedListener},
		} {
			for key, want := range map[string]string{l.listen: l.at, "FileDescriptorName": l.name, "Service": install.ProxyUnit} {
				if got := unitValues(t, files, l.unit, key); !slices.Equal(got, []string{want}) {
					t.Errorf("%s: %s has %s=%v; borte-proxy asks for %s", block, l.unit, key, got, want)
				}
			}
		}
		// Where borte-proxy asks, and where borted asks it.
		for unit, path := range map[string]string{"borte-netd-question.socket": cfg.Netd, install.CertdPlacesSocketUnit: cfg.Certd} {
			if got := unitValues(t, files, unit, "ListenSequentialPacket"); !slices.Equal(got, []string{path}) ||
				!slices.Equal(unitValues(t, files, unit, "SocketGroup"), []string{"borte-proxy"}) {
				t.Errorf("%s: %s is at %v; borte-proxy asks at %s", block, unit, got, path)
			}
		}
		if borted := unitValues(t, files, install.BortedUnit, "ExecStart"); len(borted) != 1 || !strings.HasSuffix(borted[0], " -proxy "+cfg.Borted) {
			t.Errorf("%s: borted runs as %v, not asking at %s", block, borted, cfg.Borted)
		}
		// Its directory is the one systemd keeps for it.
		if got := unitValues(t, files, install.ProxyUnit, "StateDirectory"); len(got) != 1 || "/var/lib/"+got[0] != cfg.StateDir {
			t.Errorf("%s: systemd keeps %v; borte-proxy writes in %s", block, got, cfg.StateDir)
		}
	}
}
