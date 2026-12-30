package main

import (
	"io"
	"net/netip"
	"reflect"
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

// TestTheInstallersUnitsAreOnesBorteCertdTakes: the command line the
// installer writes is one borte-certd accepts as it is, with borted's and
// borte-proxy's UIDs, the pages' name, Let's Encrypt and the resolvers in
// their order, and its sockets are the two borte-certd asks systemd for,
// the one borted dials and the one borte-proxy will. With the staging
// drop-in, only the CA changes, to Let's Encrypt's staging service.
func TestTheInstallersUnitsAreOnesBorteCertdTakes(t *testing.T) {
	a := install.Answers{
		Endpoint: "gate.example.com", Name: "borte.example.org", Port: 51820,
		Ceiling: []ceiling.Rule{{Network: netip.MustParsePrefix("10.20.0.0/16"), Proto: ceiling.TCP,
			Ports: []ceiling.PortRange{{First: 22, Last: 22}}}},
		Block: netip.MustParsePrefix("10.77.0.0/24"), BortedUID: 981, ProxyUID: 982, CertdUID: 983, NoticeUID: 984, UpdatesUID: 985,
		Binary: "/usr/local/bin/borte-netd", Borted: "/usr/local/bin/borted", Kill: "/usr/bin/kill", Sysctl: "/usr/sbin/sysctl",
		Lookup: "/usr/local/bin/borte-lookup", Certd: "/usr/local/bin/borte-certd", Notice: "/usr/local/bin/borte-notice", Log: "/usr/local/bin/borte-log", Updates: "/usr/local/bin/borte-updates", Proxy: "/usr/local/bin/borte-proxy", Borte: "/usr/local/bin/borte", Directory: install.LetsEncrypt,
		Upstreams: []netip.AddrPort{netip.MustParseAddrPort("[2001:db8::53]:53"), netip.MustParseAddrPort("127.0.0.53:53"),
			netip.MustParseAddrPort("192.0.2.53:5353")},
		Installed: time.Date(2026, 12, 9, 9, 41, 7, 0, time.UTC),
	}
	files, err := install.Plan(a)
	if err != nil {
		t.Fatal(err)
	}
	exec := unitValues(t, files, install.CertdUnit, "ExecStart")
	if len(exec) != 1 {
		t.Fatalf("%d ExecStart lines", len(exec))
	}
	args := strings.Fields(exec[0])
	if args[0] != a.Certd {
		t.Fatalf("the unit runs %s", args[0])
	}
	// systemd puts each ${NAME} of the command line as one word: the unit's
	// value, or the staging drop-in's, which is read after the unit.
	env := map[string]string{}
	setFrom := func(lines []string) {
		for _, e := range lines {
			k, v, ok := strings.Cut(e, "=")
			if !ok {
				t.Fatalf("Environment=%s", e)
			}
			env[k] = v
		}
	}
	run := func() config {
		t.Helper()
		given := slices.Clone(args[1:])
		for i, w := range given {
			if name, ok := strings.CutPrefix(w, "${"); ok {
				v, set := env[strings.TrimSuffix(name, "}")]
				if !set || !strings.HasSuffix(name, "}") {
					t.Fatalf("%s is not set", w)
				}
				given[i] = v
			}
		}
		cfg, err := parseConfig(given, io.Discard)
		if err != nil {
			t.Fatalf("borte-certd refuses the installer's command line: %v", err)
		}
		return cfg
	}
	setFrom(unitValues(t, files, install.CertdUnit, "Environment"))
	cfg := run()
	if cfg.BortedUID != a.BortedUID || cfg.ProxyUID != a.ProxyUID || cfg.Name != a.Name || cfg.Directory != a.Directory || !slices.Equal(cfg.Resolvers, a.Upstreams) ||
		cfg.StateDir != install.CertdDir || cfg.LabRoots != "" {
		t.Fatalf("borte-certd would run with %+v", cfg)
	}
	// systemd takes Environment= from the drop-in's [Service] section alone.
	var staging []string
	section := ""
	for line := range strings.Lines(install.Staging()) {
		line = strings.TrimSuffix(line, "\n")
		if strings.HasPrefix(line, "[") {
			section = line
		}
		if v, ok := strings.CutPrefix(line, "Environment="); ok && section == "[Service]" {
			staging = append(staging, v)
		}
	}
	setFrom(staging)
	staged := run()
	want := cfg
	want.Directory = install.LetsEncryptStaging
	if !reflect.DeepEqual(staged, want) {
		t.Fatalf("with the staging drop-in, borte-certd would run with %+v", staged)
	}
	for unit, keys := range map[string]map[string]string{
		install.CertdSocketUnit: {
			"ListenSequentialPacket": install.CertdSocket,
			"FileDescriptorName":     install.CertdListener,
			"Service":                install.CertdUnit,
		},
		install.CertdPlacesSocketUnit: {
			"ListenSequentialPacket": install.CertdPlacesSocket,
			"FileDescriptorName":     install.CertdPlacesListener,
			"Service":                install.CertdUnit,
		},
	} {
		for key, want := range keys {
			if got := unitValues(t, files, unit, key); !slices.Equal(got, []string{want}) {
				t.Errorf("%s's %s is %v; want %s", unit, key, got, want)
			}
		}
	}
	if got := unitValues(t, files, install.CertdUnit, "LoadCredentialEncrypted"); !slices.Equal(got, []string{install.TokenCredential}) {
		t.Errorf("the token is loaded as %v; borte-certd reads %s", got, install.TokenCredential)
	}
}
