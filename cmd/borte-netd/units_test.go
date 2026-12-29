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

// TestTheInstallersUnitIsOneBorteNetdTakes: the command line the installer
// writes is one borte-netd accepts as it is, with the four other users' UIDs
// and the resolvers two of them may ask, so the output chain holds the UIDs
// borte-certd, borte-notice and borte-updates really run as.
func TestTheInstallersUnitIsOneBorteNetdTakes(t *testing.T) {
	a := install.Answers{
		Endpoint: "gate.example.com", Name: "borte.example.org", Port: 51820,
		Ceiling: []ceiling.Rule{{Network: netip.MustParsePrefix("10.20.0.0/16"), Proto: ceiling.TCP,
			Ports: []ceiling.PortRange{{First: 22, Last: 22}}}},
		Block: netip.MustParsePrefix("10.77.0.0/24"), BortedUID: 981, ProxyUID: 982, CertdUID: 983, NoticeUID: 984, UpdatesUID: 985,
		Binary: "/usr/local/bin/borte-netd", Borted: "/usr/local/bin/borted", Kill: "/usr/bin/kill", Sysctl: "/usr/sbin/sysctl",
		Lookup: "/usr/local/bin/borte-lookup", Certd: "/usr/local/bin/borte-certd", Notice: "/usr/local/bin/borte-notice", Log: "/usr/local/bin/borte-log", Updates: "/usr/local/bin/borte-updates", Proxy: "/usr/local/bin/borte-proxy", Borte: "/usr/local/bin/borte", Directory: install.LetsEncrypt,
		Upstreams: []netip.AddrPort{netip.MustParseAddrPort("[2001:db8::53]:53"), netip.MustParseAddrPort("127.0.0.53:53")},
		Installed: time.Date(2026, 12, 9, 9, 41, 7, 0, time.UTC), ForwardOnlyTunnel: true,
	}
	files, err := install.Plan(a)
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(files, func(f install.File) bool { return f.Path == install.UnitDir+"/borte-netd.service" })
	if i < 0 {
		t.Fatal("the installation has no borte-netd.service")
	}
	var exec []string
	for line := range strings.Lines(files[i].Content) {
		if v, ok := strings.CutPrefix(strings.TrimSuffix(line, "\n"), "ExecStart="); ok {
			exec = append(exec, v)
		}
	}
	if len(exec) != 1 {
		t.Fatalf("%d ExecStart lines", len(exec))
	}
	args := strings.Fields(exec[0])
	if args[0] != a.Binary {
		t.Fatalf("the unit runs %s", args[0])
	}
	cfg, err := parseConfig(args[1:], io.Discard)
	if err != nil {
		t.Fatalf("borte-netd refuses the installer's command line: %v", err)
	}
	pages, admin, places := install.Gateway(a.Block)
	if cfg.BortedUID != a.BortedUID || cfg.ProxyUID != a.ProxyUID || cfg.CertdUID != a.CertdUID || cfg.NoticeUID != a.NoticeUID || cfg.UpdatesUID != a.UpdatesUID ||
		!slices.Equal(cfg.Resolvers, a.Upstreams) || cfg.Block != a.Block || cfg.Pages != pages || cfg.Admin != admin ||
		cfg.Places != places || cfg.ListenPort != a.Port || cfg.StateDir != install.NetdStateDir || !cfg.ForwardOnlyTunnel {
		t.Fatalf("borte-netd would run with %+v", cfg)
	}
}
