package install

import (
	"crypto/sha256"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/denyfirst/borte/internal/appcert"
	"github.com/denyfirst/borte/internal/logserver"
)

// borte-log runs in borte-lookup's sandbox, as a user systemd makes for it
// alone, and by itself it has no network at all.
func TestBorteLogRunsWithNothingAndReachesNothing(t *testing.T) {
	files, err := Plan(answers())
	if err != nil {
		t.Fatal(err)
	}
	u, lookup := file(t, files, UnitDir+"/"+LogUnit).Content, file(t, files, UnitDir+"/"+LookupUnit).Content
	for _, line := range []string{
		"DynamicUser=yes", "CapabilityBoundingSet=", "ProtectSystem=strict",
		"ExecStart=/usr/local/bin/borte-log -borted-uid 981 -name borte.example.org",
		"Requires=borte-log.socket", "After=borte-log.socket network-online.target",
		"RestrictAddressFamilies=AF_UNIX", "IPAddressDeny=any",
		// It may start as often as root changes the server, but does not try
		// again and again without one.
		"StartLimitIntervalSec=0", "RestartPreventExitStatus=2",
	} {
		if !strings.Contains(u, "\n"+line+"\n") {
			t.Errorf("borte-log's unit lacks %q:\n%s", line, u)
		}
	}
	own := []string{"Description=", "StartLimitIntervalSec=", "Requires=", "After=", "Wants=", "ExecStart=", "RestrictAddressFamilies=", "IPAddress", "RestartPreventExitStatus=", "\n", "[Install]", "WantedBy="}
	rest := func(unit string) (out []string) {
		for line := range strings.Lines(unit) {
			if !slices.ContainsFunc(own, func(k string) bool { return strings.HasPrefix(line, k) }) {
				out = append(out, line)
			}
		}
		return out
	}
	if got, want := rest(u), rest(lookup); !slices.Equal(got, want) {
		t.Errorf("borte-log's unit is not borte-lookup's:\n%q\n%q", got, want)
	}
	for _, never := range []string{"IPAddressAllow", "Environment", "User=borte", "StateDirectory", "ReadWritePaths", "LoadCredential", "[Install]", "ExecStartPre"} {
		if strings.Contains(u, never) {
			t.Errorf("borte-log's unit holds %q", never)
		}
	}
	if len(unitLines(u, "ExecStart")) != 1 || slices.Contains(Users, "borte-log") {
		t.Errorf("borte-log's unit:\n%s", u)
	}
	s := file(t, files, UnitDir+"/"+LogSocketUnit).Content
	for _, line := range []string{"ListenSequentialPacket=/run/borte-log/log.sock", "FileDescriptorName=log", "SocketUser=root", "SocketGroup=borted",
		"SocketMode=0660", "DirectoryMode=0755", "RemoveOnStop=yes", "Service=borte-log.service", "WantedBy=sockets.target"} {
		if !strings.Contains(s, "\n"+line+"\n") {
			t.Errorf("borte-log's socket lacks %q:\n%s", line, s)
		}
	}
	if strings.Count(s, "Listen") != 1 || strings.Count(s, "SocketGroup=") != 1 || strings.Count(s, "SocketMode=") != 1 {
		t.Errorf("borte-log's socket is for more than borted:\n%s", s)
	}
	// Root turns it on: the installation does not.
	if !slices.Contains(Optional, LogSocketUnit) || !slices.Contains(Started, LogUnit) || slices.Contains(Units, LogSocketUnit) || slices.Contains(Units, LogUnit) {
		t.Error("borte-log starts by itself")
	}
	brought, _ := Brought()
	for _, path := range []string{LogDropIn, UnitDir + "/" + LogUnit, UnitDir + "/" + LogSocketUnit} {
		if !slices.Contains(brought, path) {
			t.Errorf("a removal leaves %s", path)
		}
	}
	for _, f := range files {
		if f.Path == LogDropIn {
			t.Error("an installation names a log server")
		}
	}
}

// The file root's command writes lets borte-log reach the log server and
// nothing else, and names that server to it.
func TestTheDropInNamesOneLogServerAndLetsBorteLogReachIt(t *testing.T) {
	own := appcert.Cert{SHA256: sha256.Sum256([]byte("a certificate")), Until: 1830000000}
	for _, c := range []struct {
		server        logserver.Server
		family, reach string
	}{
		{logserver.Server{At: netip.MustParseAddrPort("10.20.0.9:6514"), Name: "logs.example.org", Cert: appcert.Cert{Name: "*.example.org"}}, "AF_INET", "10.20.0.9"},
		{logserver.Server{At: netip.MustParseAddrPort("[2001:db8::9]:7000"), Name: "2001:db8::9", Cert: own}, "AF_INET6", "2001:db8::9"},
	} {
		f, err := LogTo(c.server)
		if err != nil {
			t.Fatal(err)
		}
		if f.Path != "/etc/systemd/system/borte-log.service.d/server.conf" || f.Owner != "root" || f.Group != "root" || f.Mode != 0o644 {
			t.Errorf("%s %s:%s %o", f.Path, f.Owner, f.Group, f.Mode)
		}
		var lines []string
		for line := range strings.Lines(f.Content) {
			if !strings.HasPrefix(line, "#") {
				lines = append(lines, strings.TrimSuffix(line, "\n"))
			}
		}
		if want := []string{"[Service]", "Environment=BORTE_LOG_SERVER=" + c.server.String(), "RestrictAddressFamilies=" + c.family, "IPAddressAllow=" + c.reach}; !slices.Equal(lines, want) {
			t.Errorf("%q\nwant %q", lines, want)
		}
		// systemd takes the value as it stands: nothing in it is quoted, a
		// word's end or one of systemd's own signs.
		if strings.ContainsAny(c.server.String(), " \t\n\"'\\%$;#") {
			t.Errorf("systemd would read %q otherwise", c.server)
		}
	}
	for name, s := range map[string]logserver.Server{
		"none":             {},
		"no certificate":   {At: netip.MustParseAddrPort("10.20.0.9:6514"), Name: "logs.example.org"},
		"every address":    {At: netip.MustParseAddrPort("0.0.0.0:6514"), Name: "logs.example.org", Cert: own},
		"a line of a unit": {At: netip.MustParseAddrPort("10.20.0.9:6514"), Name: "logs.example.org\nIPAddressAllow=any", Cert: own},
	} {
		if f, err := LogTo(s); !errors.Is(err, logserver.ErrServer) || f != (File{}) {
			t.Errorf("%s: %q (%v)", name, f.Content, err)
		}
	}
}

func TestPlanRefusesABorteLogThatCouldMisdirect(t *testing.T) {
	for name, program := range map[string]string{
		"no program": "", "a relative program": "bin/borte-log", "a program with a space": "/usr/local/bin/borte log", "borted": "/usr/local/bin/borted",
	} {
		a := answers()
		a.Log = program
		if files, err := Plan(a); !errors.Is(err, ErrAnswers) || files != nil {
			t.Errorf("%s: planned %d files (%v)", name, len(files), err)
		}
	}
}
