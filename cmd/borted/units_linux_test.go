//go:build linux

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
	"github.com/denyfirst/borte/internal/seal"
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
// one borted asks systemd for, by name and by address or path, and the
// sealing key is the credential borted reads, so an installed
// borted never refuses its own sockets.
func TestTheInstallersUnitsAreOnesBortedTakes(t *testing.T) {
	for _, block := range []string{"10.77.0.0/24", "fd77:1::/64"} {
		a := install.Answers{
			Endpoint: "gate.example.com", Name: "borte.example.org", Port: 51820,
			Ceiling: []ceiling.Rule{{Network: netip.MustParsePrefix("10.20.0.0/16"), Proto: ceiling.TCP,
				Ports: []ceiling.PortRange{{First: 22, Last: 22}}}},
			Block: netip.MustParsePrefix(block), BortedUID: 981, ProxyUID: 982,
			Binary: "/usr/local/bin/borte-netd", Borted: "/usr/local/bin/borted", Kill: "/usr/bin/kill", Sysctl: "/usr/sbin/sysctl",
			Lookup: "/usr/local/bin/borte-lookup", Upstreams: []netip.AddrPort{netip.MustParseAddrPort("127.0.0.53:53")},
			Certd: "/usr/local/bin/borte-certd", Notice: "/usr/local/bin/borte-notice", Log: "/usr/local/bin/borte-log", Updates: "/usr/local/bin/borte-updates", Proxy: "/usr/local/bin/borte-proxy", Borte: "/usr/local/bin/borte", CertdUID: 983, NoticeUID: 984, UpdatesUID: 985, Directory: install.LetsEncrypt,
			Installed: time.Date(2026, 11, 30, 9, 41, 7, 0, time.UTC),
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
		pagesAddr, admin, places := install.Gateway(a.Block)
		if cfg.Name != a.Name || cfg.Admin != admin || cfg.Pages != pagesAddr || cfg.Places != places || cfg.Block != a.Block ||
			cfg.StateDir != install.BortedDir || cfg.Netd != install.MainSocket || cfg.Lookup != install.LookupSocket || cfg.Root != install.RootSocket ||
			cfg.Certd != install.CertdSocket || cfg.Proxy != install.ProxySocket {
			t.Fatalf("%s: borted would run with %+v", block, cfg)
		}
		for _, l := range []struct {
			unit, listen, name string
			at                 netip.AddrPort
		}{
			{"borted-admin.socket", "ListenStream", install.AdminListener, netip.AddrPortFrom(cfg.Admin, httpsPort)},
			{"borted-pages.socket", "ListenStream", install.PagesListener, netip.AddrPortFrom(cfg.Pages, httpsPort)},
			{"borted-dns-udp.socket", "ListenDatagram", install.DNSDatagram, netip.AddrPortFrom(cfg.Pages, dnsPort)},
			{"borted-dns-tcp.socket", "ListenStream", install.DNSStream, netip.AddrPortFrom(cfg.Pages, dnsPort)},
		} {
			want := l.at.String()
			if got := unitValues(t, files, l.unit, l.listen); !slices.Equal(got, []string{want}) {
				t.Errorf("%s: %s listens on %v; borted asks for %s", block, l.unit, got, want)
			}
			if got := unitValues(t, files, l.unit, "FileDescriptorName"); !slices.Equal(got, []string{l.name}) {
				t.Errorf("%s: %s names its socket %v; borted asks for %q", block, l.unit, got, l.name)
			}
			if got := unitValues(t, files, l.unit, "Service"); !slices.Equal(got, []string{install.BortedUnit}) {
				t.Errorf("%s: %s is passed to %v", block, l.unit, got)
			}
		}
		// Root's socket is a path, and the sealing key is the credential
		// borted reads.
		for key, want := range map[string]string{
			"ListenSequentialPacket": cfg.Root,
			"FileDescriptorName":     install.RootListener,
			"Service":                install.BortedUnit,
		} {
			if got := unitValues(t, files, "borted-root.socket", key); !slices.Equal(got, []string{want}) {
				t.Errorf("%s: borted-root.socket has %s=%v; borted asks for %s", block, key, got, want)
			}
		}
		if got := unitValues(t, files, install.BortedUnit, "LoadCredentialEncrypted"); !slices.Equal(got, []string{seal.Credential + ":" + install.SealCredential}) {
			t.Errorf("%s: borted's unit loads %v; borted reads the credential %q", block, got, seal.Credential)
		}
		if got := unitValues(t, files, install.BortedUnit, "LoadCredential"); !slices.Equal(got, []string{ceiling.Credential + ":" + ceiling.Path, install.SettingsCredential + ":" + install.SettingsPath}) {
			t.Errorf("%s: borted's unit loads %v; borted reads the ceiling as %q from %s", block, got, ceiling.Credential, ceiling.Path)
		}
	}
}
