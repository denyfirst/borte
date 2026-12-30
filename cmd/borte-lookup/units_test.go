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

// TestTheInstallersUnitsAreOnesBorteLookupTakes: the command line the
// installer writes is one borte-lookup accepts as it is, with borted's UID
// and the resolvers in their order, and its socket is the one borte-lookup
// asks systemd for and borted dials.
func TestTheInstallersUnitsAreOnesBorteLookupTakes(t *testing.T) {
	a := install.Answers{
		Endpoint: "gate.example.com", Name: "borte.example.org", Port: 51820,
		Ceiling: []ceiling.Rule{{Network: netip.MustParsePrefix("10.20.0.0/16"), Proto: ceiling.TCP,
			Ports: []ceiling.PortRange{{First: 22, Last: 22}}}},
		Block: netip.MustParsePrefix("10.77.0.0/24"), BortedUID: 981, ProxyUID: 982,
		Binary: "/usr/local/bin/borte-netd", Borted: "/usr/local/bin/borted", Kill: "/usr/bin/kill", Sysctl: "/usr/sbin/sysctl",
		Lookup: "/usr/local/bin/borte-lookup", Certd: "/usr/local/bin/borte-certd", Notice: "/usr/local/bin/borte-notice", Log: "/usr/local/bin/borte-log", Updates: "/usr/local/bin/borte-updates", Proxy: "/usr/local/bin/borte-proxy", Borte: "/usr/local/bin/borte", CertdUID: 983, NoticeUID: 984, UpdatesUID: 985, Directory: install.LetsEncrypt,
		Upstreams: []netip.AddrPort{netip.MustParseAddrPort("[2001:db8::53]:53"), netip.MustParseAddrPort("127.0.0.53:53"),
			netip.MustParseAddrPort("192.0.2.53:5353")},
		Installed: time.Date(2026, 11, 30, 9, 41, 7, 0, time.UTC),
	}
	files, err := install.Plan(a)
	if err != nil {
		t.Fatal(err)
	}
	exec := unitValues(t, files, install.LookupUnit, "ExecStart")
	if len(exec) != 1 {
		t.Fatalf("%d ExecStart lines", len(exec))
	}
	args := strings.Fields(exec[0])
	if args[0] != a.Lookup {
		t.Fatalf("the unit runs %s", args[0])
	}
	cfg, err := parseConfig(args[1:], io.Discard)
	if err != nil {
		t.Fatalf("borte-lookup refuses the installer's command line: %v", err)
	}
	if cfg.BortedUID != a.BortedUID || !slices.Equal(cfg.Upstreams, a.Upstreams) {
		t.Fatalf("borte-lookup would run with %+v", cfg)
	}
	for key, want := range map[string]string{
		"ListenSequentialPacket": install.LookupSocket,
		"FileDescriptorName":     install.LookupListener,
		"Service":                install.LookupUnit,
	} {
		if got := unitValues(t, files, "borte-lookup.socket", key); !slices.Equal(got, []string{want}) {
			t.Errorf("the socket's %s is %v; want %s", key, got, want)
		}
	}
}
