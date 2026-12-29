package main

import (
	"crypto/sha256"
	"io"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/denyfirst/borte/internal/appcert"
	"github.com/denyfirst/borte/internal/ceiling"
	"github.com/denyfirst/borte/internal/install"
	"github.com/denyfirst/borte/internal/logserver"
)

// The command line the installer writes, with the log server root's command
// puts beside it, is one borte-log takes as it is, and its socket is the one
// it asks systemd for. Without root's file it does not start.
func TestTheInstallersUnitsAreOnesBorteLogTakes(t *testing.T) {
	a := install.Answers{
		Endpoint: "gate.example.com", Name: "borte.example.org", Port: 51820,
		Ceiling: []ceiling.Rule{{Network: netip.MustParsePrefix("10.20.0.0/16"), Proto: ceiling.TCP,
			Ports: []ceiling.PortRange{{First: 22, Last: 22}}}},
		Block: netip.MustParsePrefix("10.77.0.0/24"), BortedUID: 981, ProxyUID: 982, CertdUID: 983, NoticeUID: 984, UpdatesUID: 985,
		Binary: "/usr/local/bin/borte-netd", Borted: "/usr/local/bin/borted", Kill: "/usr/bin/kill", Sysctl: "/usr/sbin/sysctl",
		Lookup: "/usr/local/bin/borte-lookup", Certd: "/usr/local/bin/borte-certd", Notice: "/usr/local/bin/borte-notice",
		Log: "/usr/local/bin/borte-log", Updates: "/usr/local/bin/borte-updates", Proxy: "/usr/local/bin/borte-proxy", Borte: "/usr/local/bin/borte", Directory: install.LetsEncrypt,
		Upstreams: []netip.AddrPort{netip.MustParseAddrPort("127.0.0.53:53")},
		Installed: time.Date(2026, 12, 29, 9, 41, 7, 0, time.UTC),
	}
	files, err := install.Plan(a)
	if err != nil {
		t.Fatal(err)
	}
	values := func(path, key string) (out []string) {
		t.Helper()
		i := slices.IndexFunc(files, func(f install.File) bool { return f.Path == path })
		if i < 0 {
			t.Fatalf("there is no %s", path)
		}
		for line := range strings.Lines(files[i].Content) {
			if v, ok := strings.CutPrefix(strings.TrimSuffix(line, "\n"), key+"="); ok {
				out = append(out, v)
			}
		}
		return out
	}
	unit := install.UnitDir + "/" + install.LogUnit
	exec := values(unit, "ExecStart")
	if len(exec) != 1 {
		t.Fatalf("%d ExecStart lines", len(exec))
	}
	args := strings.Fields(exec[0])
	if _, err := parseConfig(args[1:], "", io.Discard); err == nil {
		t.Error("borte-log starts without a log server")
	}
	for _, server := range []logserver.Server{
		{At: netip.MustParseAddrPort("10.20.0.9:6514"), Name: "logs.example.org", Cert: appcert.Cert{Name: "*.example.org"}},
		{At: netip.MustParseAddrPort("[2001:db8::9]:6514"), Name: "2001:db8::9", Cert: appcert.Cert{SHA256: sha256.Sum256([]byte("one")), Until: 1830000000}},
	} {
		f, err := install.LogTo(server)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files[:len(files):len(files)], f)
		env := values(install.LogDropIn, "Environment")
		if len(env) != 1 {
			t.Fatalf("%d variables", len(env))
		}
		key, value, _ := strings.Cut(env[0], "=")
		cfg, err := parseConfig(args[1:], value, io.Discard)
		if err != nil {
			t.Fatalf("borte-log refuses what root's files say: %v", err)
		}
		if want := (config{BortedUID: a.BortedUID, Name: a.Name, Server: server}); args[0] != a.Log || key != install.LogServerVariable || cfg != want {
			t.Errorf("%s would run with %+v from %s", args[0], cfg, key)
		}
		files = files[:len(files)-1]
	}
	socket := install.UnitDir + "/" + install.LogSocketUnit
	for key, want := range map[string]string{
		"ListenSequentialPacket": install.LogSocket, "FileDescriptorName": install.LogListener, "Service": install.LogUnit,
	} {
		if got := values(socket, key); !slices.Equal(got, []string{want}) {
			t.Errorf("the socket's %s is %v; want %s", key, got, want)
		}
	}
}
