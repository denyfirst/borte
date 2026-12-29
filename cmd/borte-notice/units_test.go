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

// The command line the installer writes is one borte-notice takes as it is,
// and its sockets and credentials are those borte-notice asks systemd for.
func TestTheInstallersUnitsAreOnesBorteNoticeTakes(t *testing.T) {
	a := install.Answers{
		Endpoint: "gate.example.com", Name: "borte.example.org", Port: 51820,
		Ceiling: []ceiling.Rule{{Network: netip.MustParsePrefix("10.20.0.0/16"), Proto: ceiling.TCP,
			Ports: []ceiling.PortRange{{First: 22, Last: 22}}}},
		Block: netip.MustParsePrefix("10.77.0.0/24"), BortedUID: 981, ProxyUID: 982, CertdUID: 983, NoticeUID: 984, UpdatesUID: 985,
		Binary: "/usr/local/bin/borte-netd", Borted: "/usr/local/bin/borted", Kill: "/usr/bin/kill", Sysctl: "/usr/sbin/sysctl",
		Lookup: "/usr/local/bin/borte-lookup", Certd: "/usr/local/bin/borte-certd", Notice: "/usr/local/bin/borte-notice", Log: "/usr/local/bin/borte-log", Updates: "/usr/local/bin/borte-updates",
		Proxy: "/usr/local/bin/borte-proxy", Borte: "/usr/local/bin/borte", Directory: install.LetsEncrypt,
		Upstreams: []netip.AddrPort{netip.MustParseAddrPort("127.0.0.53:53")},
		Installed: time.Date(2026, 12, 28, 9, 41, 7, 0, time.UTC),
	}
	files, err := install.Plan(a)
	if err != nil {
		t.Fatal(err)
	}
	values := func(unit, key string) (out []string) {
		t.Helper()
		i := slices.IndexFunc(files, func(f install.File) bool { return f.Path == install.UnitDir+"/"+unit })
		if i < 0 {
			t.Fatalf("the installation has no %s", unit)
		}
		for line := range strings.Lines(files[i].Content) {
			if v, ok := strings.CutPrefix(strings.TrimSuffix(line, "\n"), key+"="); ok {
				out = append(out, v)
			}
		}
		return out
	}
	exec := values(install.NoticeUnit, "ExecStart")
	if len(exec) != 1 {
		t.Fatalf("%d ExecStart lines", len(exec))
	}
	args := strings.Fields(exec[0])
	cfg, err := parseConfig(args[1:], io.Discard)
	if err != nil {
		t.Fatalf("borte-notice refuses the installer's command line: %v", err)
	}
	if want := (config{BortedUID: a.BortedUID, Name: a.Name}); args[0] != a.Notice || cfg != want {
		t.Errorf("%s would run with %+v", args[0], cfg)
	}
	for unit, want := range map[string][2]string{
		install.NoticeSocketUnit:     {install.NoticeSocket, install.NoticeListener},
		install.NoticeRootSocketUnit: {install.NoticeRootSocket, install.NoticeRootListener},
	} {
		if at, name := values(unit, "ListenSequentialPacket"), values(unit, "FileDescriptorName"); !slices.Equal(at, want[:1]) || !slices.Equal(name, want[1:]) {
			t.Errorf("%s: %v as %v", unit, at, name)
		}
	}
	if got := values(install.NoticeUnit, "LoadCredentialEncrypted"); !slices.Equal(got, []string{install.TelegramCredential, install.MailCredential}) {
		t.Errorf("borte-notice is handed %v", got)
	}
}
