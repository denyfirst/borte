package install

import (
	"errors"
	"net/netip"
	"strings"
	"testing"
)

// unitLines returns a unit's lines that start with key=.
func unitLines(unit, key string) []string {
	var out []string
	for _, line := range strings.Split(unit, "\n") {
		if v, ok := strings.CutPrefix(line, key+"="); ok {
			out = append(out, v)
		}
	}
	return out
}

// TestBortedRunsWithNoPrivilegeInASandbox: borted runs as its own user
// with no capability at all, in user and network namespaces of its own,
// with its state directory its only writable place and AF_UNIX its only
// socket family. Its command line is fixed at install.
func TestBortedRunsWithNoPrivilegeInASandbox(t *testing.T) {
	files, err := Plan(answers())
	if err != nil {
		t.Fatal(err)
	}
	u := file(t, files, UnitDir+"/"+BortedUnit).Content
	for _, line := range []string{
		"Type=notify", "NotifyAccess=main", "User=borted", "Group=borted",
		"ExecStart=/usr/local/bin/borted -name borte.example.org -admin 10.77.0.2 -pages 10.77.0.1 -state-dir /var/lib/borted -netd /run/borte-netd/main.sock",
		"ExecReload=/usr/bin/kill -HUP $MAINPID",
		"CapabilityBoundingSet=", "AmbientCapabilities=", "NoNewPrivileges=yes",
		"StateDirectory=borted", "StateDirectoryMode=0700", "UMask=0077",
		"PrivateUsers=yes", "PrivateNetwork=yes",
		"ProtectSystem=strict", "ProtectHome=yes", "PrivateTmp=yes", "PrivateDevices=yes",
		"ProtectKernelTunables=yes", "ProtectKernelModules=yes", "ProtectKernelLogs=yes", "ProtectControlGroups=yes",
		"ProtectClock=yes", "ProtectHostname=yes", "RestrictNamespaces=yes", "RestrictRealtime=yes", "RestrictSUIDSGID=yes",
		"LockPersonality=yes", "MemoryDenyWriteExecute=yes", "RemoveIPC=yes", "PrivateIPC=yes",
		"ProtectProc=invisible", "ProcSubset=pid",
		"RestrictAddressFamilies=AF_UNIX", "IPAddressDeny=any",
		"SystemCallArchitectures=native", "SystemCallFilter=@system-service", "SystemCallFilter=~@privileged @resources",
		"Requires=borted-admin.socket borted-pages.socket",
		"WantedBy=multi-user.target",
	} {
		if !strings.Contains(u, "\n"+line+"\n") {
			t.Errorf("borted's unit lacks %q", line)
		}
	}
	for _, never := range []string{"CAP_", "User=root", "DynamicUser", "AF_INET", "AF_NETLINK", "IPAddressAllow",
		"ExecStartPre", "PermissionsStartOnly", "ReadWritePaths", "-ceiling", "Sockets="} {
		if strings.Contains(u, never) {
			t.Errorf("borted's unit holds %q", never)
		}
	}
	if len(unitLines(u, "ExecStart")) != 1 || len(unitLines(u, "ExecReload")) != 1 || len(unitLines(u, "User")) != 1 {
		t.Fatalf("borted's unit runs more than its one command:\n%s", u)
	}
	// borted and borte-netd are two users: borte-netd admits borted's UID
	// alone, so neither unit may run as the other.
	if strings.Contains(file(t, files, UnitDir+"/borte-netd.service").Content, "User=borted") {
		t.Fatal("borte-netd runs as borted")
	}
}

// TestBortedListensOnlyOnItsTunnelAddresses: each of borted's listeners
// is one TCP socket on its own tunnel address at 443, bound before the
// address exists, admitting connections from devices' addresses only, and
// passed to borted alone under the name borted asks for.
func TestBortedListensOnlyOnItsTunnelAddresses(t *testing.T) {
	for _, c := range []struct {
		block, pages, admin string
	}{
		{"10.77.0.0/24", "10.77.0.1:443", "10.77.0.2:443"},
		{"fd77:1::/64", "[fd77:1::1]:443", "[fd77:1::2]:443"},
	} {
		a := answers()
		a.Block = netip.MustParsePrefix(c.block)
		files, err := Plan(a)
		if err != nil {
			t.Fatal(err)
		}
		for _, l := range []struct{ unit, name, at string }{
			{"borted-admin.socket", AdminListener, c.admin},
			{"borted-pages.socket", PagesListener, c.pages},
		} {
			u := file(t, files, UnitDir+"/"+l.unit).Content
			for _, line := range []string{
				"ListenStream=" + l.at, "FileDescriptorName=" + l.name, "FreeBind=yes",
				"IPAddressAllow=" + c.block, "IPAddressDeny=any", "Service=" + BortedUnit, "WantedBy=sockets.target",
			} {
				if !strings.Contains(u, "\n"+line+"\n") {
					t.Errorf("%s %s lacks %q:\n%s", c.block, l.unit, line, u)
				}
			}
			if strings.Count(u, "Listen") != 1 || len(unitLines(u, "IPAddressAllow")) != 1 ||
				strings.Contains(u, "0.0.0.0") || strings.Contains(u, "[::]") || strings.Contains(u, "Accept=yes") {
				t.Errorf("%s %s listens on more than its address:\n%s", c.block, l.unit, u)
			}
		}
	}
}

func TestPlanRefusesAPagesNameOrProgramThatCouldMisdirect(t *testing.T) {
	for name, mutate := range map[string]func(*Answers){
		"no pages' name":             func(a *Answers) { a.Name = "" },
		"a pages' name in capitals":  func(a *Answers) { a.Name = "Borte.example.org" },
		"a pages' name of one label": func(a *Answers) { a.Name = "borte" },
		"an address for a name":      func(a *Answers) { a.Name = "10.77.0.1" },
		"a pages' name with a line":  func(a *Answers) { a.Name = "borte.example.org\nExecStartPre=/bin/sh" },
		"a pages' name with a space": func(a *Answers) { a.Name = "borte.example.org -state-dir /tmp" },
		"a wildcard pages' name":     func(a *Answers) { a.Name = "*.example.org" },
		"no borted":                  func(a *Answers) { a.Borted = "" },
		"a relative borted":          func(a *Answers) { a.Borted = "borted" },
		"a borted with an argument":  func(a *Answers) { a.Borted = "/usr/local/bin/borted -state-dir /tmp" },
		"borted as borte-netd":       func(a *Answers) { a.Borted = a.Binary },
		"a relative kill":            func(a *Answers) { a.Kill = "kill" },
		"a kill with an argument":    func(a *Answers) { a.Kill = "/usr/bin/kill -9 1;" },
	} {
		a := answers()
		mutate(&a)
		if files, err := Plan(a); !errors.Is(err, ErrAnswers) || files != nil {
			t.Errorf("%s: planned %d files (%v)", name, len(files), err)
		}
	}
}

func TestSettingsKeepThePagesName(t *testing.T) {
	files, err := Plan(answers())
	if err != nil {
		t.Fatal(err)
	}
	good := file(t, files, SettingsPath).Content
	s, err := DecodeSettings([]byte(good))
	if err != nil || s.Name != "borte.example.org" {
		t.Fatalf("decoded %+v, %v", s, err)
	}
	for name, text := range map[string]string{
		"no name":            strings.Replace(good, `  "name": "borte.example.org",`+"\n", "", 1),
		"a name in capitals": strings.Replace(good, `"borte.example.org"`, `"Borte.example.org"`, 1),
		"a name with a line": strings.Replace(good, `"borte.example.org"`, `"borte.example.org\nx"`, 1),
		"an address":         strings.Replace(good, `"borte.example.org"`, `"10.77.0.1"`, 1),
	} {
		if text == good {
			t.Fatalf("%s: the case changes nothing", name)
		}
		if _, err := DecodeSettings([]byte(text)); !errors.Is(err, ErrSettings) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
