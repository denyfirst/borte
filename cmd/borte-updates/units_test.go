package main

import (
	"io"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/denyfirst/borte/internal/ceiling"
	"github.com/denyfirst/borte/internal/install"
)

// The command line the installer writes is one borte-updates takes as it is,
// and its socket is the one borte-updates asks systemd for.
func TestTheInstallersUnitsAreOnesBorteUpdatesTakes(t *testing.T) {
	a := install.Answers{
		Endpoint: "gate.example.com", Name: "borte.example.org", Port: 51820,
		Ceiling: []ceiling.Rule{{Network: netip.MustParsePrefix("10.20.0.0/16"), Proto: ceiling.TCP,
			Ports: []ceiling.PortRange{{First: 22, Last: 22}}}},
		Block: netip.MustParsePrefix("10.77.0.0/24"), BortedUID: 981, ProxyUID: 982, CertdUID: 983, NoticeUID: 984, UpdatesUID: 985,
		Binary: "/usr/local/bin/borte-netd", Borted: "/usr/local/bin/borted", Kill: "/usr/bin/kill", Sysctl: "/usr/sbin/sysctl",
		Lookup: "/usr/local/bin/borte-lookup", Certd: "/usr/local/bin/borte-certd", Notice: "/usr/local/bin/borte-notice",
		Log: "/usr/local/bin/borte-log", Updates: "/usr/local/bin/borte-updates",
		Proxy: "/usr/local/bin/borte-proxy", Borte: "/usr/local/bin/borte", Directory: install.LetsEncrypt,
		Upstreams: []netip.AddrPort{netip.MustParseAddrPort("127.0.0.53:53")},
		Installed: time.Date(2026, 12, 29, 9, 41, 7, 0, time.UTC),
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
	exec := values(install.UpdatesUnit, "ExecStart")
	if len(exec) != 1 {
		t.Fatalf("%d ExecStart lines", len(exec))
	}
	args := strings.Fields(exec[0])
	cfg, err := parseConfig(args[1:], io.Discard)
	if err != nil {
		t.Fatalf("borte-updates refuses the installer's command line: %v", err)
	}
	if args[0] != a.Updates || cfg != (config{BortedUID: a.BortedUID}) {
		t.Errorf("%s would run with %+v", args[0], cfg)
	}
	if at, name := values(install.UpdatesSocketUnit, "ListenSequentialPacket"), values(install.UpdatesSocketUnit, "FileDescriptorName"); !slices.Equal(at, []string{install.UpdatesSocket}) || !slices.Equal(name, []string{install.UpdatesListener}) {
		t.Errorf("the socket: %v as %v", at, name)
	}
}

// No other program of Borte's can ask GitHub: what does is in this one alone.
func TestOnlyBorteUpdatesAsksGitHub(t *testing.T) {
	var asks []string
	for _, top := range []string{"../../cmd", "../../internal", "../../web"} {
		if err := filepath.WalkDir(top, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") {
				return err
			}
			b, err := os.ReadFile(path) // #nosec G304 G122 -- the repository's own.
			if strings.Contains(string(b), "\n\t\"github.com/denyfirst/borte/internal/github\"\n") {
				asks = append(asks, filepath.ToSlash(path))
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	if want := []string{"../../cmd/borte-updates/main_linux.go"}; !slices.Equal(asks, want) {
		t.Errorf("internal/github is in %q, not in %q alone", asks, want)
	}
}
